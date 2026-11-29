// RawConn: a hand-driven protocol client for attack tests. It speaks TLS like
// a real client but lets the test choose every header field, the MAC, the
// token, and resend previously captured bytes verbatim.
#pragma once

#include <poll.h>

#include <chrono>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "chat/marshal.h"
#include "chat/net.h"
#include "chat/protocol.h"
#include "chat/rpc.h"
#include "chat/security.h"
#include "chat/transport.h"

struct RawConn {
  std::unique_ptr<chat::Transport> t;
  chat::proto::FrameParser parser;
  uint32_t seq = 0;
  uint32_t next_req = 1;
  std::optional<chat::sec::Key> key;
  chat::sec::Token token{};
  bool closed = false;

  // TLS (ctx != nullptr) or plaintext TCP.
  static std::unique_ptr<RawConn> open(uint16_t port, std::shared_ptr<chat::TlsContext> ctx) {
    auto r = std::make_unique<RawConn>();
    int fd = chat::net::connect_tcp("127.0.0.1", port);
    if (ctx) {
      std::string err;
      r->t = chat::Transport::tls_connect(fd, *ctx, "127.0.0.1", 3000, err);
      if (!r->t) throw std::runtime_error("TLS: " + err);
    } else {
      r->t = chat::Transport::plain(fd);
    }
    return r;
  }

  bool send_bytes(const std::vector<uint8_t>& b) { return t->write_all(b.data(), b.size()); }

  // Build the exact bytes a well-behaved client would send (fresh seq, MAC
  // once logged in). Returned so a test can replay them later.
  std::vector<uint8_t> build(uint16_t proc, const std::vector<uint8_t>& args, bool with_token = true,
                             uint32_t* req_out = nullptr) {
    chat::proto::Frame f;
    f.header.type = chat::proto::MsgType::REQUEST;
    f.header.request_id = next_req++;
    f.header.proc_id = proc;
    f.header.seq_num = ++seq;
    if (key && with_token) f.payload.assign(token.begin(), token.end());
    f.payload.insert(f.payload.end(), args.begin(), args.end());
    if (key) chat::sec::seal(f, *key);
    if (req_out) *req_out = f.header.request_id;
    return chat::proto::encode_frame(f);
  }

  // Read the next frame (any type). false on timeout or close.
  bool recv(chat::proto::Frame& out, int timeout_ms = 2000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
      auto st = parser.next(out);
      if (st == chat::proto::ParseStatus::OK) return true;
      if (st != chat::proto::ParseStatus::NEED_MORE) return closed = true, false;
      uint8_t buf[8192];
      ssize_t r = t->read_some(buf, sizeof buf);
      if (r > 0) {
        parser.feed(buf, static_cast<size_t>(r));
        continue;
      }
      if (r != chat::Transport::WOULD_BLOCK) return closed = true, false;
      auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
      if (left.count() <= 0) return false;
      pollfd pf{t->fd(), POLLIN, 0};
      ::poll(&pf, 1, static_cast<int>(left.count()));
    }
  }

  // Wait for the RESPONSE/ERROR to req_id, skipping pushes.
  bool reply(uint32_t req_id, chat::proto::Frame& out, int timeout_ms = 3000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
      auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
      if (!recv(out, static_cast<int>(left.count()))) return false;
      if (out.header.type != chat::proto::MsgType::PUSH && out.header.request_id == req_id) return true;
    }
    return false;
  }

  // Convenience: send a request and get its reply.
  bool call(uint16_t proc, const std::vector<uint8_t>& args, chat::proto::Frame& out, bool with_token = true) {
    uint32_t id;
    if (!send_bytes(build(proc, args, with_token, &id))) return false;
    return reply(id, out);
  }

  bool login(const std::string& user, const std::string& password, chat::proto::Frame* resp_out = nullptr) {
    chat::Writer w;
    w.putString(user).putString(password);
    chat::proto::Frame r;
    if (!call(chat::rpc::LOGIN, w.bytes(), r)) return false;
    if (resp_out) *resp_out = r;
    if (r.header.type != chat::proto::MsgType::RESPONSE) return false;
    chat::Reader rd(r.payload);
    std::string tok = rd.getString(64);
    std::memcpy(token.data(), tok.data(), token.size());
    key = chat::sec::derive_mac_key(token);
    return true;
  }
};

inline chat::rpc::ErrorCode error_of(const chat::proto::Frame& f) {
  if (f.header.type != chat::proto::MsgType::ERROR) return chat::rpc::ErrorCode::OK;
  chat::Reader r(f.payload);
  return static_cast<chat::rpc::ErrorCode>(r.getU16());
}
