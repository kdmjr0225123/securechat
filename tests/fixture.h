// Shared test fixture: a throwaway TLS certificate + a users file with
// known passwords ("pw-<name>"), created once per machine under /tmp.
#pragma once

#include <csignal>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "chat/chat_client.h"
#include "chat/server.h"
#include "chat/user_store.h"

#ifndef SOURCE_DIR
#define SOURCE_DIR "."
#endif

namespace fx {

inline const std::string& dir() {
  static const std::string d = [] {
    std::string p = "/tmp/securechat-test-" + std::to_string(getuid());
    ::mkdir(p.c_str(), 0700);
    return p;
  }();
  return d;
}
inline std::string cert() { return dir() + "/certs/server.crt"; }
inline std::string key() { return dir() + "/certs/server.key"; }
inline std::string users() { return dir() + "/users.db"; }
inline std::string pw(const std::string& user) { return "pw-" + user; }

inline std::vector<std::string> all_users() {
  std::vector<std::string> u = {"alice", "bob", "carol", "dave", "eve", "mallory", "observer", "latecomer",
                                "tcpuser", "unixuser", "slowpoke", "still-works", "owner", "victim", "asker"};
  for (int i = 0; i < 40; ++i) u.push_back("bot" + std::to_string(i));
  for (int i = 0; i < 20; ++i) u.push_back("flood" + std::to_string(i));
  return u;
}

// Idempotent: generates cert + users file on first use.
inline void setup() {
  static bool done = false;
  if (done) return;
  std::signal(SIGPIPE, SIG_IGN);  // OpenSSL writes with write(2): a dead peer must not kill us
  std::string cmd = std::string(SOURCE_DIR) + "/scripts/gen_cert.sh " + dir() + "/certs >/dev/null";
  if (std::system(cmd.c_str()) != 0) throw std::runtime_error("gen_cert.sh failed");
  chat::UserStore existing;
  existing.load(users());
  for (auto& u : all_users())
    if (!existing.hash_of(u)) chat::UserStore::add_user(users(), u, pw(u), /*fast=*/true);
  done = true;
}

inline chat::ServerConfig config() {
  setup();
  chat::ServerConfig c;
  c.port = 0;
  c.tls_cert = cert();
  c.tls_key = key();
  c.users_path = users();
  c.msg_rate = 10000;  // tests that need the limiter turn it back down
  c.msg_burst = 10000;
  c.mock_delay_min_ms = 20;
  c.mock_delay_max_ms = 40;
  return c;
}

inline std::shared_ptr<chat::TlsContext> client_tls() {
  setup();
  static auto ctx = chat::TlsContext::client(cert());
  return ctx;
}

inline std::unique_ptr<chat::Server> start(chat::ServerConfig cfg) {
  auto s = std::make_unique<chat::Server>(cfg);
  s->start();
  return s;
}

inline std::unique_ptr<chat::ChatClient> client(chat::Server& s, const std::string& user, chat::RetryPolicy p = {}) {
  auto c = std::make_unique<chat::ChatClient>();
  c->rpc().set_retry_policy(p);
  c->connect("127.0.0.1", s.port(), client_tls());
  c->login(user, pw(user));
  return c;
}

}  // namespace fx
