// log_service: a SEPARATE, unprivileged process that owns the log files.
//
// The chat server cannot write logs itself; it sends LogEvent RPCs over a
// Unix domain socket using the same framing + RPC library as the chat
// protocol. This process:
//   * creates its log directory mode 0700 and files mode 0600,
//   * appends one line per event with write(2) (O_APPEND),
//   * rotates when the file exceeds --max-bytes (chat.log -> chat.log.1 -> ...),
//     keeping --keep old files and deleting the rest,
//   * optionally fsync()s every event (--fsync) — durable but slower; default
//     is to fsync on rotation and shutdown only,
//   * re-sanitizes every field (defense in depth against log injection),
//   * if started as root, drops to --run-as before accepting connections.
//
// Procedures: LogEvent(200), LogRead(201: last N lines), LogRotate(202).
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "chat/logger.h"
#include "chat/marshal.h"
#include "chat/net.h"
#include "chat/rpc.h"
#include "chat/rpc_server.h"

using namespace chat;

namespace {

std::atomic<bool> g_stop{false};
int g_listen_fd = -1;
extern "C" void on_signal(int) {
  g_stop = true;
  if (g_listen_fd >= 0) ::shutdown(g_listen_fd, SHUT_RDWR);  // unblock accept()
}

struct Config {
  std::string dir = "logs";
  std::string socket = "/tmp/securechat-log.sock";
  std::string run_as;
  size_t max_bytes = 1 << 20;  // 1 MB
  int keep = 5;
  bool fsync_each = false;
  mode_t socket_mode = 0660;
};

class LogFile {
 public:
  explicit LogFile(Config cfg) : cfg_(std::move(cfg)) {
    ::mkdir(cfg_.dir.c_str(), 0700);
    ::chmod(cfg_.dir.c_str(), 0700);  // tighten if it already existed
    open_current();
  }
  ~LogFile() {
    std::lock_guard<std::mutex> lk(mu_);
    if (fd_ >= 0) ::fsync(fd_), ::close(fd_);
  }

  void append(const std::string& line) {
    std::lock_guard<std::mutex> lk(mu_);
    if (size_ + line.size() > cfg_.max_bytes) rotate_locked();
    ssize_t w = ::write(fd_, line.data(), line.size());
    if (w > 0) size_ += static_cast<size_t>(w);
    if (cfg_.fsync_each) ::fsync(fd_);
    events_++;
  }

  std::vector<std::string> tail(size_t n) {
    std::lock_guard<std::mutex> lk(mu_);
    std::ifstream in(path(0));
    std::deque<std::string> q;
    std::string line;
    while (std::getline(in, line)) {
      q.push_back(line);
      if (q.size() > n) q.pop_front();
    }
    return {q.begin(), q.end()};
  }

  void rotate() {
    std::lock_guard<std::mutex> lk(mu_);
    rotate_locked();
  }
  uint64_t events() const { return events_; }

 private:
  std::string path(int k) const { return cfg_.dir + "/chat.log" + (k ? "." + std::to_string(k) : ""); }

  void open_current() {
    fd_ = ::open(path(0).c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd_ < 0) throw std::runtime_error("cannot open " + path(0) + ": " + strerror(errno));
    struct stat st {};
    ::fstat(fd_, &st);
    size_ = static_cast<size_t>(st.st_size);
  }

  void rotate_locked() {
    ::fsync(fd_);
    ::close(fd_);
    ::unlink(path(cfg_.keep).c_str());  // delete the oldest
    for (int k = cfg_.keep - 1; k >= 1; --k) ::rename(path(k).c_str(), path(k + 1).c_str());
    ::rename(path(0).c_str(), path(1).c_str());
    open_current();
    rotations_++;
    std::string note = stamp() + " uid=0 ip=- action=log_rotated detail=rotation #" + std::to_string(rotations_) + "\n";
    ssize_t w = ::write(fd_, note.data(), note.size());
    if (w > 0) size_ += static_cast<size_t>(w);
  }

  static std::string stamp() {
    using namespace std::chrono;
    auto now = system_clock::now();
    std::time_t t = system_clock::to_time_t(now);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%S", &tm);
    char ms[8];
    std::snprintf(ms, sizeof ms, ".%03dZ", static_cast<int>(duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000));
    return std::string(b) + ms;
  }

  Config cfg_;
  std::mutex mu_;
  int fd_ = -1;
  size_t size_ = 0;
  int rotations_ = 0;
  std::atomic<uint64_t> events_{0};
};

std::string iso(uint64_t ms) {
  std::time_t t = static_cast<std::time_t>(ms / 1000);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char b[32];
  std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%S", &tm);
  char tail[8];
  std::snprintf(tail, sizeof tail, ".%03dZ", static_cast<int>(ms % 1000));
  return std::string(b) + tail;
}

struct LogConn {
  uint64_t id;
};

std::mutex g_fds_mu;
std::vector<int> g_fds;  // open client connections

void serve(int fd, uint64_t id, Dispatcher<LogConn>& d, DedupTable& dedup) {
  LogConn ctx{id};
  uint32_t seq = 0;
  for (;;) {
    proto::Frame f;
    proto::ParseStatus err;
    if (!net::read_frame(fd, f, err)) break;
    DedupTable::Key key{id, f.header.request_id};
    proto::Frame cached, resp;
    auto st = dedup.begin(key, &cached);
    if (st == DedupTable::State::IN_PROGRESS) continue;
    if (st == DedupTable::State::DONE) resp = cached;  // retried LogEvent is not appended twice
    else {
      resp = d.dispatch(ctx, f);
      dedup.complete(key, resp);
    }
    resp.header.seq_num = ++seq;
    auto bytes = proto::encode_frame(resp);
    if (!net::send_all(fd, bytes.data(), bytes.size())) break;
  }
  dedup.erase_session(id);
  {
    std::lock_guard<std::mutex> lk(g_fds_mu);
    g_fds.erase(std::remove(g_fds.begin(), g_fds.end(), fd), g_fds.end());
  }
  ::close(fd);
}

void drop_privileges(const std::string& user, const std::string& dir) {
  if (geteuid() != 0 || user.empty()) return;
  passwd* pw = getpwnam(user.c_str());
  if (!pw) throw std::runtime_error("no such user: " + user);
  // The log directory belongs to the log user, not to the chat server.
  if (::chown(dir.c_str(), pw->pw_uid, pw->pw_gid) != 0) throw std::runtime_error("chown log dir failed");
  for (const char* f : {"/chat.log"}) {
    std::string p = dir + f;
    if (::chown(p.c_str(), pw->pw_uid, pw->pw_gid) != 0) { /* created below if missing */ }
  }
  if (setgroups(0, nullptr) || setgid(pw->pw_gid) || setuid(pw->pw_uid)) throw std::runtime_error("setuid failed");
  if (setuid(0) == 0) throw std::runtime_error("privilege drop not permanent");
  LOG_INFO("log_service: running as " << user << " (uid " << getuid() << ")");
}

}  // namespace

int main(int argc, char** argv) {
  Config cfg;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&] { return std::string(i + 1 < argc ? argv[++i] : ""); };
    if (a == "--dir") cfg.dir = next();
    else if (a == "--socket") cfg.socket = next();
    else if (a == "--run-as") cfg.run_as = next();
    else if (a == "--max-bytes") cfg.max_bytes = std::stoul(next());
    else if (a == "--keep") cfg.keep = std::stoi(next());
    else if (a == "--fsync") cfg.fsync_each = true;
    else if (a == "--socket-mode") cfg.socket_mode = static_cast<mode_t>(std::stoul(next(), nullptr, 8));
    else {
      std::cerr << "usage: log_service [--dir DIR] [--socket PATH] [--run-as USER] [--max-bytes N] [--keep N]\n"
                   "                   [--fsync] [--socket-mode 0660]\n";
      return 2;
    }
  }
  umask(077);
  struct sigaction sa {};
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  try {
    LogFile log(cfg);
    g_listen_fd = net::listen_unix(cfg.socket);
    // Who may send events is decided by the socket's permissions (group = the
    // chat server's group in deployment; see README).
    ::chmod(cfg.socket.c_str(), cfg.socket_mode);
    drop_privileges(cfg.run_as, cfg.dir);

    Dispatcher<LogConn> d;
    d.add(rpc::LOG_EVENT, [&](LogConn&, Reader& r) {
      uint64_t ts = r.getU64();
      uint32_t uid = r.getU32();
      std::string ip = log::sanitize(r.getString(64), 64);
      std::string action = log::sanitize(r.getString(48), 48);
      std::string detail = log::sanitize(r.getString(1024), 300);
      r.expectEnd();
      log.append(iso(ts) + " uid=" + std::to_string(uid) + " ip=" + ip + " action=" + action + " detail=" + detail + "\n");
      Writer w;
      w.putU8(0);
      return w.take();
    });
    d.add(rpc::LOG_READ, [&](LogConn&, Reader& r) {
      uint32_t n = std::min<uint32_t>(r.getU32(), 1000);
      r.expectEnd();
      Writer w;
      w.putVector(log.tail(n), [](Writer& ww, const std::string& s) { ww.putString(s); });
      return w.take();
    });
    d.add(rpc::LOG_ROTATE, [&](LogConn&, Reader& r) {
      r.expectEnd();
      log.rotate();
      Writer w;
      w.putU8(0);
      return w.take();
    });
    DedupTable dedup(4096, std::chrono::seconds(60));

    LOG_INFO("log_service: listening on " << cfg.socket << ", writing " << cfg.dir << "/chat.log (max "
             << cfg.max_bytes << " bytes, keep " << cfg.keep << ", fsync " << (cfg.fsync_each ? "every event" : "on rotate")
             << ")");
    std::atomic<uint64_t> next_id{1};
    std::vector<std::thread> threads;
    while (!g_stop) {
      int fd = ::accept4(g_listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) {
        if (errno == EINTR) continue;
        break;
      }
      {
        std::lock_guard<std::mutex> lk(g_fds_mu);
        g_fds.push_back(fd);
      }
      threads.emplace_back(serve, fd, next_id++, std::ref(d), std::ref(dedup));
    }
    ::close(g_listen_fd);
    ::unlink(cfg.socket.c_str());
    {
      std::lock_guard<std::mutex> lk(g_fds_mu);
      for (int fd : g_fds) ::shutdown(fd, SHUT_RDWR);  // unblock readers, then join
    }
    for (auto& t : threads) t.join();
    LOG_INFO("log_service: shutting down after " << log.events() << " events");
  } catch (const std::exception& e) {
    LOG_ERROR("log_service: " << e.what());
    return 1;
  }
  return 0;
}
