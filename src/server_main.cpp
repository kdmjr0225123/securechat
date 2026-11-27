// chat_server entry point: argument parsing + signal handling.
//   SIGINT/SIGTERM -> graceful shutdown (close sockets, drain pool, join threads)
//   SIGPIPE        -> ignored (writes to a dead peer return EPIPE instead)
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

#include "chat/logger.h"
#include "chat/server.h"

namespace {
chat::Server* g_server = nullptr;
extern "C" void on_signal(int) {
  if (g_server) g_server->request_stop();  // async-signal-safe
}

void usage() {
  std::cerr << "usage: chat_server [--port N] [--workers N] [--history N] [--unix PATH]\n"
               "                   [--no-dedup] [--test-drop-proc ID --test-drop-count N] [--debug]\n";
}
}  // namespace

int main(int argc, char** argv) {
  chat::ServerConfig cfg;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) {
        usage();
        std::exit(2);
      }
      return argv[++i];
    };
    if (a == "--port") cfg.port = static_cast<uint16_t>(std::stoi(next()));
    else if (a == "--workers") cfg.workers = std::stoul(next());
    else if (a == "--history") cfg.history_len = std::stoul(next());
    else if (a == "--unix") cfg.unix_path = next();
    else if (a == "--no-dedup") cfg.enable_dedup = false;
    else if (a == "--test-drop-proc") cfg.test_drop_proc = static_cast<uint16_t>(std::stoi(next()));
    else if (a == "--test-drop-count") cfg.test_drop_count = std::stoi(next());
    else if (a == "--debug") chat::log::set_level(chat::log::Level::DEBUG);
    else {
      usage();
      return 2;
    }
  }

  struct sigaction sa {};
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;  // no SA_RESTART: poll() returns EINTR promptly
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  try {
    chat::Server server(cfg);
    g_server = &server;
    server.start();
    server.wait();
    g_server = nullptr;
  } catch (const std::exception& e) {
    LOG_ERROR("fatal: " << e.what());
    return 1;
  }
  LOG_INFO("server shut down cleanly");
  return 0;
}
