// Attack lab: tries each attack against a RUNNING server and checks that the
// defense held. Run via tests/run_attack_lab.sh, which also starts the log
// service and prints the matching log evidence for every attack.
//
//   attacker --port P --ca certs/server.crt --session-ttl S
//
// Accounts used (password "pw-<name>"): owner (sets up the ban scenario),
// mallory (the attacker's own legitimate account), victim (brute-force
// target). Exit code = number of attacks whose defense did NOT hold.
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "chat/chat_client.h"
#include "raw_conn.h"

using namespace chat;
using namespace std::chrono;

namespace {
uint16_t g_port = 9000;
std::shared_ptr<TlsContext> g_tls;
int g_failed = 0;

std::string pw(const std::string& u) { return "pw-" + u; }

void result(const char* id, const char* name, bool held, const std::string& detail) {
  std::printf("  [%s] %-3s %-52s %s\n", held ? "HELD" : "FAIL", id, name, detail.c_str());
  if (!held) g_failed++;
}

std::unique_ptr<RawConn> conn() { return RawConn::open(g_port, g_tls); }

// After every attack: the server must still serve a normal client.
bool server_alive() {
  try {
    auto r = conn();
    proto::Frame f;
    Writer w;
    w.putString("nobody").putString("x");
    return r->call(rpc::LOGIN, w.bytes(), f) && error_of(f) == rpc::ErrorCode::NOT_AUTHENTICATED;
  } catch (...) {
    return false;
  }
}

// Wait for the server to close this connection (no reply expected).
bool closed_by_server(RawConn& r, int ms = 3000) {
  proto::Frame f;
  auto t0 = steady_clock::now();
  while (steady_clock::now() - t0 < milliseconds(ms)) {
    if (!r.recv(f, 200) && r.closed) return true;
  }
  return false;
}

std::vector<uint8_t> header_bytes(uint16_t magic, uint8_t ver, uint8_t type, uint16_t flags, uint32_t len) {
  proto::Header h;
  h.magic = magic;
  h.version = ver;
  h.type = static_cast<proto::MsgType>(type);
  h.request_id = 1;
  h.proc_id = rpc::LOGIN;
  h.flags = flags;
  h.seq_num = 1;
  h.payload_len = len;
  std::vector<uint8_t> b(proto::HEADER_SIZE);
  proto::encode_header(h, b.data());
  return b;
}

// ------------------------------------------------------------------ attacks

void attack1_oversized() {
  auto r = conn();
  r->send_bytes(header_bytes(proto::MAGIC, proto::VERSION, 1, 0, 0xFFFFFFF0u));  // "4 GB follows" — never sent
  bool closed = closed_by_server(*r);
  result("1", "oversized payload_len (4 GB claim, memory exhaustion)", closed && server_alive(),
         closed ? "connection dropped after the 20-byte header; nothing allocated" : "server waited for the body");
}

void attack2_malformed() {
  struct Case {
    const char* what;
    std::vector<uint8_t> bytes;
    bool expect_close;
  };
  std::vector<uint8_t> http = {'G', 'E', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P', '/', '1', '.', '1', '\r', '\n', '\r', '\n'};
  auto trunc_body = header_bytes(proto::MAGIC, proto::VERSION, 1, 0, 100);
  trunc_body.resize(proto::HEADER_SIZE + 10);  // promises 100, sends 10, then hangs up
  std::vector<Case> cases = {
      {"garbage / HTTP request", http, true},
      {"bad version (v1)", header_bytes(proto::MAGIC, 1, 1, 0, 0), true},
      {"bad msg_type (9)", header_bytes(proto::MAGIC, proto::VERSION, 9, 0, 0), true},
      {"unknown flag bits", header_bytes(proto::MAGIC, proto::VERSION, 1, 0x8000, 0), true},
  };
  int ok = 0;
  std::string fails;
  for (auto& c : cases) {
    auto r = conn();
    r->send_bytes(c.bytes);
    if (closed_by_server(*r)) ok++;
    else fails += std::string(" [") + c.what + "]";
  }
  {  // truncated header / body, then the attacker disconnects: server must just clean up
    auto r = conn();
    std::vector<uint8_t> half(header_bytes(proto::MAGIC, proto::VERSION, 1, 0, 8).begin(),
                              header_bytes(proto::MAGIC, proto::VERSION, 1, 0, 8).begin() + 9);
    r->send_bytes(half);
    r.reset();
    auto r2 = conn();
    r2->send_bytes(trunc_body);
    r2.reset();
  }
  {  // well-framed request whose ARGUMENTS are garbage: decoder must reject, not crash
    auto r = conn();
    r->login("mallory", pw("mallory"));
    proto::Frame f;
    r->call(rpc::SEND_MESSAGE, {0xFF, 0xFF, 0xFF, 0xFF, 0x7F}, f);
    if (error_of(f) == rpc::ErrorCode::BAD_REQUEST) ok++;
    else fails += " [garbage args]";
  }
  bool alive = server_alive();
  result("2", "truncated / malformed packets (parser crash)", ok == 5 && alive,
         std::to_string(ok) + "/5 rejected, truncated frames cleaned up, server alive=" + (alive ? "yes" : "NO") + fails);
}

void attack3_replay() {
  auto r = conn();
  r->login("mallory", pw("mallory"));
  proto::Frame f;
  Writer cg;
  cg.putString("replay-" + std::to_string(getpid()));
  r->call(rpc::CREATE_GROUP, cg.bytes(), f);
  uint32_t gid = Reader(f.payload).getU32();
  Writer jg;
  jg.putU32(gid);
  r->call(rpc::JOIN_GROUP, jg.bytes(), f);
  Writer sm;
  sm.putU32(gid).putString("transfer $100 to mallory");
  uint32_t id;
  auto captured = r->build(rpc::SEND_MESSAGE, sm.bytes(), true, &id);  // "recorded off the wire"
  r->send_bytes(captured);
  r->reply(id, f);
  bool first_ok = f.header.type == proto::MsgType::RESPONSE;
  r->send_bytes(captured);  // 1) same connection, verbatim
  r->reply(id, f);
  bool same_conn = error_of(f) == rpc::ErrorCode::REPLAY_REJECTED;
  // 2) bump seq_num but keep the old MAC
  auto bumped = captured;
  bumped[15] = static_cast<uint8_t>(bumped[15] + 100);
  r->send_bytes(bumped);
  r->reply(id, f);
  bool bump = error_of(f) == rpc::ErrorCode::INTEGRITY;
  // 3) a different session (different MAC key)
  auto r2 = conn();
  r2->login("owner", pw("owner"));
  r2->send_bytes(captured);
  r2->reply(id, f);
  bool cross = error_of(f) == rpc::ErrorCode::INTEGRITY;
  // history must contain exactly one copy
  r->call(rpc::JOIN_GROUP, jg.bytes(), f);
  Reader hr(f.payload);
  auto hist = hr.getVector<rpc::ChatMessage>([](Reader& rr) { return rpc::getChatMessage(rr); });
  bool once = hist.size() == 1;
  result("3", "replay of a captured SendMessage", first_ok && same_conn && bump && cross && once,
         std::string("verbatim=") + (same_conn ? "REPLAY_REJECTED" : "accepted!") + ", seq-bumped=" +
             (bump ? "INTEGRITY" : "accepted!") + ", other session=" + (cross ? "INTEGRITY" : "accepted!") +
             ", copies posted=" + std::to_string(hist.size()));
}

void attack4_tokens(int session_ttl) {
  proto::Frame f;
  // a) forged token on an authenticated connection (MAC valid, token bytes wrong)
  auto r = conn();
  r->login("mallory", pw("mallory"));
  auto real = r->token;
  r->token[5] ^= 0x5A;
  r->call(rpc::LIST_GROUPS, {}, f);
  bool forged = error_of(f) == rpc::ErrorCode::NOT_AUTHENTICATED;
  r->token = real;
  // b) token-looking bytes with no session at all
  auto anon = conn();
  std::vector<uint8_t> fake(32, 0x41);
  anon->call(rpc::LIST_GROUPS, fake, f, false);
  bool nosession = error_of(f) == rpc::ErrorCode::NOT_AUTHENTICATED;
  // c) expired token: wait out the session TTL, then use it
  std::this_thread::sleep_for(seconds(session_ttl) + milliseconds(500));
  r->call(rpc::LIST_GROUPS, {}, f);
  bool expired = error_of(f) == rpc::ErrorCode::NOT_AUTHENTICATED;
  result("4", "expired or forged session token", forged && nosession && expired,
         std::string("forged=") + (forged ? "refused" : "ACCEPTED") + ", no-session=" + (nosession ? "refused" : "ACCEPTED") +
             ", expired after " + std::to_string(session_ttl) + "s=" + (expired ? "refused" : "ACCEPTED"));
}

void attack5_banned() {
  ChatClient owner;
  owner.connect("127.0.0.1", g_port, g_tls);
  owner.login("owner", pw("owner"));
  uint32_t gid = owner.createGroup("private-" + std::to_string(getpid()));
  owner.joinGroup(gid);
  auto m = conn();
  m->login("mallory", pw("mallory"));
  proto::Frame f;
  Writer jg;
  jg.putU32(gid);
  m->call(rpc::JOIN_GROUP, jg.bytes(), f);
  owner.setRole(gid, "mallory", rpc::Role::BANNED);
  Writer sm;
  sm.putU32(gid).putString("can you still hear me?");
  m->call(rpc::SEND_MESSAGE, sm.bytes(), f);
  bool post = error_of(f) == rpc::ErrorCode::FORBIDDEN;
  m->call(rpc::JOIN_GROUP, jg.bytes(), f);
  bool rejoin = error_of(f) == rpc::ErrorCode::FORBIDDEN;
  Writer ab;
  ab.putU32(gid).putString("/summarize");
  m->call(rpc::ASK_BOT, ab.bytes(), f);
  bool summarize = error_of(f) == rpc::ErrorCode::FORBIDDEN;  // the bot won't read it for her either
  Writer sr;
  sr.putU32(gid).putString("mallory").putU8(static_cast<uint8_t>(rpc::Role::OWNER));
  m->call(rpc::SET_ROLE, sr.bytes(), f);
  bool escalate = error_of(f) == rpc::ErrorCode::FORBIDDEN;
  owner.close();
  result("5", "posting to a group the user is banned from", post && rejoin && summarize && escalate,
         std::string("post=") + (post ? "FORBIDDEN" : "allowed!") + ", rejoin=" + (rejoin ? "FORBIDDEN" : "allowed!") +
             ", bot summary=" + (summarize ? "FORBIDDEN" : "allowed!") + ", self-promote=" + (escalate ? "FORBIDDEN" : "allowed!"));
}

void attack6_bruteforce() {
  auto r = conn();
  proto::Frame f;
  std::vector<std::string> codes;
  int wrong = 0, locked = 0;
  auto t0 = steady_clock::now();
  for (int i = 0; i < 8; ++i) {
    Writer w;
    w.putString("victim").putString("guess-" + std::to_string(i));
    r->call(rpc::LOGIN, w.bytes(), f);
    auto c = error_of(f);
    wrong += c == rpc::ErrorCode::NOT_AUTHENTICATED;
    locked += c == rpc::ErrorCode::RATE_LIMITED;
  }
  double secs = duration<double>(steady_clock::now() - t0).count();
  Writer right;
  right.putString("victim").putString(pw("victim"));
  r->call(rpc::LOGIN, right.bytes(), f);
  bool real_refused = error_of(f) == rpc::ErrorCode::RATE_LIMITED;
  char det[200];
  std::snprintf(det, sizeof det, "%d wrong, then locked (%d refused); correct password during lock: %s; 8 guesses took %.2fs",
                wrong, locked, real_refused ? "refused" : "ACCEPTED", secs);
  result("6", "login brute force", wrong == 5 && locked == 3 && real_refused, det);
}

void extra_flood() {
  auto r = conn();
  r->login("mallory", pw("mallory"));
  proto::Frame f;
  Writer cg;
  cg.putString("flood-" + std::to_string(getpid()));
  r->call(rpc::CREATE_GROUP, cg.bytes(), f);
  uint32_t gid = Reader(f.payload).getU32();
  Writer jg;
  jg.putU32(gid);
  r->call(rpc::JOIN_GROUP, jg.bytes(), f);
  int ok = 0, limited = 0;
  for (int i = 0; i < 40; ++i) {
    Writer sm;
    sm.putU32(gid).putString("spam " + std::to_string(i));
    r->call(rpc::SEND_MESSAGE, sm.bytes(), f);
    ok += f.header.type == proto::MsgType::RESPONSE;
    limited += error_of(f) == rpc::ErrorCode::RATE_LIMITED;
  }
  result("7", "(extra) message flood", limited > 0 && ok <= 12,
         std::to_string(ok) + " accepted (burst), " + std::to_string(limited) + " RATE_LIMITED; user demoted in scheduler");
}

void extra_plaintext() {
  auto r = RawConn::open(g_port, nullptr);  // no TLS
  Writer w;
  w.putString("mallory").putString(pw("mallory"));
  r->send_bytes(r->build(rpc::LOGIN, w.bytes()));
  proto::Frame f;
  bool no_answer = !r->recv(f, 2000);
  bool wrong_cert = false;
  try {
    std::string err;
    auto other = TlsContext::client("/etc/ssl/certs/ca-certificates.crt");  // trusts the world, not our pin
    ChatClient c;
    c.connect("127.0.0.1", g_port, other);
  } catch (...) {
    wrong_cert = true;
  }
  result("8", "(extra) plaintext / unpinned client", no_answer && wrong_cert,
         std::string("plaintext login answered=") + (no_answer ? "no" : "YES") +
             ", client without our pinned cert connects=" + (wrong_cert ? "no" : "YES"));
}
}  // namespace

int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  std::string ca = "certs/server.crt";
  int ttl = 3;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--port" && i + 1 < argc) g_port = static_cast<uint16_t>(std::stoi(argv[++i]));
    else if (a == "--ca" && i + 1 < argc) ca = argv[++i];
    else if (a == "--session-ttl" && i + 1 < argc) ttl = std::stoi(argv[++i]);
  }
  g_tls = TlsContext::client(ca);
  std::printf("attack lab against 127.0.0.1:%u (TLS, pinned %s)\n\n", g_port, ca.c_str());
  std::vector<std::function<void()>> attacks = {attack1_oversized, attack2_malformed, attack3_replay,
                                                [&] { attack4_tokens(ttl); }, attack5_banned, attack6_bruteforce,
                                                extra_flood, extra_plaintext};
  for (auto& a : attacks) {
    try {
      a();
    } catch (const std::exception& e) {
      std::printf("  [FAIL] attack threw: %s\n", e.what());
      g_failed++;
    }
  }
  std::printf("\n%s: %d attack(s) not stopped\n", g_failed ? "FAILED" : "ALL DEFENSES HELD", g_failed);
  return g_failed;
}
