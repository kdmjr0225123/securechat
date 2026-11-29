// RPC interface definition shared by client and server.
//
// proc_id  name          args                        result                         idempotent?
//   1      Login         username, password          token(32B), user id, ttl s     no  (creates a session)
//   2      ListGroups    -                           [(id, name, member_count)]     yes (read-only)
//   3      CreateGroup   name                        group id                       no  (retry -> ALREADY_EXISTS)
//   4      JoinGroup     group id                    recent history                 effectively yes (set insert)
//   5      SendMessage   group id, text              message id, timestamp          NO  (retry = duplicate post)
//   6      LeaveGroup    group id                    status                         effectively yes
//   7      AskBot        group id, prompt            message id (answer via PUSH)   no  (costs API quota)
//   8      SetRole       group id, username, role    status                         yes (sets, not toggles)
//
// After Login, every request payload starts with the 32-byte session token,
// followed by the arguments above. The server applies at-most-once duplicate
// suppression to EVERY request.
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "chat/marshal.h"

namespace chat::rpc {

enum Proc : uint16_t {
  LOGIN = 1,
  LIST_GROUPS = 2,
  CREATE_GROUP = 3,
  JOIN_GROUP = 4,
  SEND_MESSAGE = 5,
  LEAVE_GROUP = 6,
  ASK_BOT = 7,
  SET_ROLE = 8,
};

// proc_id values used in PUSH frames (server -> client, request_id = 0).
enum Push : uint16_t {
  PUSH_NEW_MESSAGE = 100,
  PUSH_MEMBER_EVENT = 101,
  PUSH_BOT_PRIVATE = 102,  // /summarize result, delivered only to the asker
};

// Log service (separate process, Unix socket, same RPC library).
enum LogProc : uint16_t {
  LOG_EVENT = 200,   // u64 ts_ms, u32 user_id, str ip, str action, str detail -> u8
  LOG_READ = 201,    // u32 max_lines -> [str]
  LOG_ROTATE = 202,  // - -> u8
};

enum class ErrorCode : uint16_t {
  OK = 0,
  UNKNOWN_PROC = 1,
  BAD_REQUEST = 2,
  NOT_AUTHENTICATED = 3,
  NOT_FOUND = 4,
  NOT_MEMBER = 5,
  ALREADY_EXISTS = 6,
  NOT_IMPLEMENTED = 7,
  BUSY = 8,
  INTERNAL = 9,
  FORBIDDEN = 10,        // ACL denied
  RATE_LIMITED = 11,     // token bucket empty / account locked
  REPLAY_REJECTED = 12,  // seq_num not greater than last accepted
  INTEGRITY = 13,        // MAC missing or invalid
  TIMEOUT = 100,          // client-side only
  CONNECTION_LOST = 101,  // client-side only
};

const char* to_string(ErrorCode c);
const char* proc_name(uint16_t proc);

struct RpcError : std::runtime_error {
  ErrorCode code;
  RpcError(ErrorCode c, const std::string& msg) : std::runtime_error(msg), code(c) {}
};

// ---- access control: per-group role -> permission bitmask ----
enum Perm : uint8_t { READ = 1, WRITE = 2, INVITE = 4, KICK = 8, ADMIN = 16 };
enum class Role : uint8_t { BANNED = 0, MUTED = 1, MEMBER = 2, MODERATOR = 3, OWNER = 4 };
inline uint8_t perms_of(Role r) {
  switch (r) {
    case Role::BANNED: return 0;
    case Role::MUTED: return READ;
    case Role::MEMBER: return READ | WRITE;
    case Role::MODERATOR: return READ | WRITE | INVITE | KICK;
    case Role::OWNER: return READ | WRITE | INVITE | KICK | ADMIN;
  }
  return 0;
}
const char* role_name(Role r);
bool parse_role(const std::string& s, Role& out);

// ---- shared value types ----
struct GroupInfo {
  uint32_t id = 0;
  std::string name;
  uint32_t member_count = 0;
};

struct ChatMessage {
  uint64_t msg_id = 0;
  uint64_t timestamp_ms = 0;  // unix epoch ms
  uint32_t group_id = 0;
  uint32_t sender_id = 0;     // 0 = bot / system
  std::string sender_name;
  std::string text;
};

struct MemberEvent {
  uint32_t group_id = 0;
  std::string username;
  uint8_t joined = 0;  // 1 = joined, 0 = left / removed
};

constexpr size_t MAX_NAME_LEN = 32;
constexpr size_t MAX_TEXT_LEN = 4096;
constexpr size_t MAX_PASSWORD_LEN = 256;

inline void put(Writer& w, const GroupInfo& g) { w.putU32(g.id).putString(g.name).putU32(g.member_count); }
inline GroupInfo getGroupInfo(Reader& r) {
  GroupInfo g;
  g.id = r.getU32();
  g.name = r.getString(MAX_NAME_LEN);
  g.member_count = r.getU32();
  return g;
}
inline void put(Writer& w, const ChatMessage& m) {
  w.putU64(m.msg_id).putU64(m.timestamp_ms).putU32(m.group_id).putU32(m.sender_id)
      .putString(m.sender_name).putString(m.text);
}
inline ChatMessage getChatMessage(Reader& r) {
  ChatMessage m;
  m.msg_id = r.getU64();
  m.timestamp_ms = r.getU64();
  m.group_id = r.getU32();
  m.sender_id = r.getU32();
  m.sender_name = r.getString(MAX_NAME_LEN);
  m.text = r.getString(MAX_TEXT_LEN);
  return m;
}
inline void put(Writer& w, const MemberEvent& e) { w.putU32(e.group_id).putString(e.username).putU8(e.joined); }
inline MemberEvent getMemberEvent(Reader& r) {
  MemberEvent e;
  e.group_id = r.getU32();
  e.username = r.getString(MAX_NAME_LEN);
  e.joined = r.getU8();
  return e;
}

// ERROR frame payload: u16 code + string message.
inline std::vector<uint8_t> encodeError(ErrorCode c, const std::string& msg) {
  Writer w;
  w.putU16(static_cast<uint16_t>(c)).putString(msg);
  return w.take();
}

}  // namespace chat::rpc
