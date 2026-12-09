// chat_server entry point: argument parsing, signals, privilege separation.
//   SIGINT/SIGTERM -> graceful shutdown (close sockets, drain queues, persist)
//   SIGPIPE        -> ignored (writes to a dead peer return EPIPE instead)
//   started as root -> binds, loads the TLS key, then permanently drops to
//                      --run-as (default "nobody") before serving anyone
#include <cerrno>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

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
  std::cerr <<
      "usage: chat_server [options]\n"
      "  --port N  --unix PATH  --cert PEM --key PEM | --no-tls\n"
      "  --users FILE  --data-dir DIR  --log-socket PATH  --run-as USER\n"
      "  --session-ttl S  --msg-rate R --msg-burst B  --lockout N --lockout-secs S\n"
      "  --sched multilevel|single  --q0 N --q1 N --q1-cap N --aging-ms MS\n"
      "  --mock-delay MIN:MAX(ms)  --mock-timeout MS  --history N  --no-dedup  --debug\n"
      "  --llm mock|vertex  --vertex-project P --vertex-location L --vertex-model M\n"
      "     (or env VERTEX_PROJECT / VERTEX_LOCATION / VERTEX_MODEL; credentials from\n"
      "      VERTEX_ACCESS_TOKEN, the GCE metadata server, or gcloud ADC)\n"
      "  --test-drop-proc ID --test-drop-count N\n";
}

void drop_privileges(const std::string& user, const std::string& data_dir) {
  if (geteuid() != 0) return;  // not root: nothing to drop
  passwd* pw = getpwnam(user.c_str());
  if (!pw) {
    LOG_ERROR("cannot drop privileges: no user '" << user << "'");
    std::exit(1);
  }
  // The data directory must belong to the unprivileged user so state can be
  // saved after the drop (nothing else of ours is writable by it).
  if (!data_dir.empty() && ::chown(data_dir.c_str(), pw->pw_uid, pw->pw_gid) != 0)
    LOG_WARN("could not hand " << data_dir << " to " << user << ": " << strerror(errno));
  // Order matters: supplementary groups, then gid, then uid (after setuid we
  // could no longer change groups).
  if (setgroups(0, nullptr) != 0 || setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
    LOG_ERROR("privilege drop failed: " << strerror(errno));
    std::exit(1);
  }
  if (setuid(0) == 0) {  // must be impossible now
    LOG_ERROR("privilege drop not permanent; refusing to run");
    std::exit(1);
  }
  LOG_INFO("dropped root privileges: now uid=" << getuid() << " gid=" << getgid() << " (" << user << ")");
}
}  // namespace

int main(int argc, char** argv) {
  chat::ServerConfig cfg;
  cfg.tls_cert = "certs/server.crt";
  cfg.tls_key = "certs/server.key";
  std::string run_as = "nobody";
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
    else if (a == "--unix") cfg.unix_path = next();
    else if (a == "--cert") cfg.tls_cert = next();
    else if (a == "--key") cfg.tls_key = next();
    else if (a == "--no-tls") cfg.tls_cert.clear(), cfg.tls_key.clear();
    else if (a == "--users") cfg.users_path = next();
    else if (a == "--data-dir") cfg.data_dir = next();
    else if (a == "--log-socket") cfg.log_socket = next();
    else if (a == "--run-as") run_as = next();
    else if (a == "--session-ttl") cfg.session_ttl_s = std::stoi(next());
    else if (a == "--msg-rate") cfg.msg_rate = std::stod(next());
    else if (a == "--msg-burst") cfg.msg_burst = std::stod(next());
    else if (a == "--lockout") cfg.lockout_threshold = std::stoi(next());
    else if (a == "--lockout-secs") cfg.lockout_secs = std::stoi(next());
    else if (a == "--sched") cfg.sched.single_queue = (next() == "single");
    else if (a == "--q0") cfg.sched.q0_threads = std::stoul(next());
    else if (a == "--q1") cfg.sched.q1_threads = std::stoul(next());
    else if (a == "--q1-cap") cfg.sched.q1_capacity = std::stoul(next());
    else if (a == "--aging-ms") cfg.sched.aging = std::chrono::milliseconds(std::stoi(next()));
    else if (a == "--mock-delay") {
      std::string v = next();
      auto colon = v.find(':');
      cfg.mock_delay_min_ms = std::stoi(v.substr(0, colon));
      cfg.mock_delay_max_ms = colon == std::string::npos ? cfg.mock_delay_min_ms : std::stoi(v.substr(colon + 1));
    } else if (a == "--mock-llm") cfg.llm_backend = "mock";
    else if (a == "--llm") cfg.llm_backend = next();
    else if (a == "--vertex-project") cfg.vertex.project = next();
    else if (a == "--vertex-location") cfg.vertex.location = next();
    else if (a == "--vertex-model") cfg.vertex.model = next();
    else if (a == "--mock-timeout") cfg.mock_timeout_ms = std::stoi(next());
    else if (a == "--history") cfg.history_len = std::stoul(next());
    else if (a == "--no-dedup") cfg.enable_dedup = false;
    else if (a == "--test-drop-proc") cfg.test_drop_proc = static_cast<uint16_t>(std::stoi(next()));
    else if (a == "--test-drop-count") cfg.test_drop_count = std::stoi(next());
    else if (a == "--debug") chat::log::set_level(chat::log::Level::DEBUG);
    else {
      usage();
      return 2;
    }
  }

  umask(077);  // every file we create (state, temp files) is owner-only

  struct sigaction sa {};
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  try {
    chat::Server server(cfg);
    g_server = &server;
    server.start();             // privileged work: bind, read TLS key, open data dir
    drop_privileges(run_as, cfg.data_dir);  // ...then never root again
    server.wait();
    g_server = nullptr;
  } catch (const std::exception& e) {
    LOG_ERROR("fatal: " << e.what());
    return 1;
  }
  LOG_INFO("server shut down cleanly");
  return 0;
}
