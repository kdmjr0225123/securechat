#include "chat/chat_client.h"

#include <cstring>

#include "chat/logger.h"

namespace chat {

void ChatClient::connect(const std::string& host, uint16_t port, std::shared_ptr<TlsContext> tls) {
  install_push_router();
  rpc_.connect(host, port, std::move(tls));
}

void ChatClient::connect_unix(const std::string& path) {
  install_push_router();
  rpc_.connect_unix(path);
}

void ChatClient::install_push_router() {
  rpc_.set_push_handler([this](const proto::Frame& f) {
    try {
      Reader r(f.payload);
      if (f.header.proc_id == rpc::PUSH_NEW_MESSAGE) {
        auto m = rpc::getChatMessage(r);
        if (on_msg_) on_msg_(m);
      } else if (f.header.proc_id == rpc::PUSH_BOT_PRIVATE) {
        auto m = rpc::getChatMessage(r);
        if (on_private_) on_private_(m);
        else if (on_msg_) on_msg_(m);
      } else if (f.header.proc_id == rpc::PUSH_MEMBER_EVENT) {
        auto e = rpc::getMemberEvent(r);
        if (on_member_) on_member_(e);
      }
    } catch (const MarshalError& e) {
      LOG_WARN("bad push payload: " << e.what());
    }
  });
}

void ChatClient::onMessage(std::function<void(const rpc::ChatMessage&)> f) { on_msg_ = std::move(f); }
void ChatClient::onMemberEvent(std::function<void(const rpc::MemberEvent&)> f) { on_member_ = std::move(f); }
void ChatClient::onBotPrivate(std::function<void(const rpc::ChatMessage&)> f) { on_private_ = std::move(f); }

ChatClient::LoginResult ChatClient::login(const std::string& username, const std::string& password) {
  Writer w;
  w.putString(username).putString(password);
  auto res = rpc_.call(rpc::LOGIN, w.bytes());
  Reader r(res);
  LoginResult out;
  std::string tok = r.getString(64);
  if (tok.size() != sec::TOKEN_BYTES) throw rpc::RpcError(rpc::ErrorCode::BAD_REQUEST, "bad token length");
  std::memcpy(out.token.data(), tok.data(), sec::TOKEN_BYTES);
  out.user_id = r.getU32();
  out.ttl_s = r.getU32();
  rpc_.set_session(out.token);  // from now on: token on every call + MAC on every frame
  return out;
}

std::vector<rpc::GroupInfo> ChatClient::listGroups() {
  auto res = rpc_.call(rpc::LIST_GROUPS, {});
  Reader r(res);
  return r.getVector<rpc::GroupInfo>([](Reader& rr) { return rpc::getGroupInfo(rr); });
}

uint32_t ChatClient::createGroup(const std::string& name) {
  Writer w;
  w.putString(name);
  auto res = rpc_.call(rpc::CREATE_GROUP, w.bytes());
  Reader r(res);
  return r.getU32();
}

std::vector<rpc::ChatMessage> ChatClient::joinGroup(uint32_t group_id) {
  Writer w;
  w.putU32(group_id);
  auto res = rpc_.call(rpc::JOIN_GROUP, w.bytes());
  Reader r(res);
  return r.getVector<rpc::ChatMessage>([](Reader& rr) { return rpc::getChatMessage(rr); });
}

ChatClient::SendResult ChatClient::sendMessage(uint32_t group_id, const std::string& text) {
  Writer w;
  w.putU32(group_id).putString(text);
  auto res = rpc_.call(rpc::SEND_MESSAGE, w.bytes());
  Reader r(res);
  SendResult out;
  out.msg_id = r.getU64();
  out.timestamp_ms = r.getU64();
  return out;
}

void ChatClient::leaveGroup(uint32_t group_id) {
  Writer w;
  w.putU32(group_id);
  auto res = rpc_.call(rpc::LEAVE_GROUP, w.bytes());
  Reader r(res);
  (void)r.getU8();
}

uint64_t ChatClient::askBot(uint32_t group_id, const std::string& prompt) {
  Writer w;
  w.putU32(group_id).putString(prompt);
  auto res = rpc_.call(rpc::ASK_BOT, w.bytes());
  Reader r(res);
  return r.getU64();
}

void ChatClient::setRole(uint32_t group_id, const std::string& username, rpc::Role role) {
  Writer w;
  w.putU32(group_id).putString(username).putU8(static_cast<uint8_t>(role));
  auto res = rpc_.call(rpc::SET_ROLE, w.bytes());
  Reader r(res);
  (void)r.getU8();
}

}  // namespace chat
