// AuditLog: the chat server's side of the separate log service.
//
// The chat server never writes log files itself. Security-relevant events go
// through a bounded in-memory queue to a background thread, which ships them
// to log_service as LogEvent RPCs over a Unix domain socket. Callers never
// block on logging: if the queue is full the event is counted as dropped, and
// if the log service is down events fall back to stderr until it comes back.
//
// Hygiene: passwords, tokens and keys are never passed in; user-controlled
// text is sanitized (control chars / newlines replaced, length capped) here
// AND again in the log service.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace chat {

class RpcClient;

class AuditLog {
 public:
  // socket_path empty => stderr only.
  explicit AuditLog(std::string socket_path, size_t max_queue = 10000);
  ~AuditLog();
  AuditLog(const AuditLog&) = delete;
  AuditLog& operator=(const AuditLog&) = delete;

  void event(const std::string& action, uint32_t user_id, const std::string& ip, const std::string& detail);

  bool flush(int timeout_ms = 2000);  // wait until queue drained (tests, shutdown)
  uint64_t sent() const { return sent_.load(); }
  uint64_t dropped() const { return dropped_.load(); }
  bool connected() const { return connected_.load(); }

 private:
  struct Ev {
    uint64_t ts_ms;
    uint32_t uid;
    std::string ip, action, detail;
  };
  void run();
  bool ensure_connected();

  std::string path_;
  size_t max_queue_;
  std::mutex mu_;  // leaf lock
  std::condition_variable cv_, drained_;
  std::deque<Ev> q_;
  bool stopping_ = false;
  size_t inflight_ = 0;
  std::unique_ptr<RpcClient> rpc_;
  std::thread th_;
  std::atomic<uint64_t> sent_{0}, dropped_{0};
  std::atomic<bool> connected_{false};
};

}  // namespace chat
