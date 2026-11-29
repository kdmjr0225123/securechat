#include "chat/audit.h"

#include <chrono>

#include "chat/logger.h"
#include "chat/marshal.h"
#include "chat/rpc.h"
#include "chat/rpc_client.h"

namespace chat {

AuditLog::AuditLog(std::string socket_path, size_t max_queue) : path_(std::move(socket_path)), max_queue_(max_queue) {
  th_ = std::thread([this] { run(); });
}

AuditLog::~AuditLog() {
  flush(2000);
  {
    std::lock_guard<std::mutex> lk(mu_);
    stopping_ = true;
  }
  cv_.notify_all();
  if (th_.joinable()) th_.join();
}

void AuditLog::event(const std::string& action, uint32_t user_id, const std::string& ip, const std::string& detail) {
  using namespace std::chrono;
  Ev e{static_cast<uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count()), user_id,
       log::sanitize(ip, 64), log::sanitize(action, 48), log::sanitize(detail, 300)};
  LOG_INFO("audit: " << e.action << " uid=" << user_id << " ip=" << e.ip << " " << e.detail);
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (q_.size() >= max_queue_) {
      dropped_++;
      return;
    }
    q_.push_back(std::move(e));
  }
  cv_.notify_one();
}

bool AuditLog::flush(int timeout_ms) {
  std::unique_lock<std::mutex> lk(mu_);
  return drained_.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return q_.empty() && inflight_ == 0; });
}

bool AuditLog::ensure_connected() {
  if (path_.empty()) return false;
  if (rpc_ && rpc_->connected()) return true;
  try {
    rpc_ = std::make_unique<RpcClient>();
    rpc_->set_retry_policy(RetryPolicy{std::chrono::milliseconds(1000), 1, std::chrono::milliseconds(50)});
    rpc_->connect_unix(path_);
    if (!connected_) LOG_INFO("audit: connected to log service at " << path_);
    connected_ = true;
    return true;
  } catch (const std::exception& e) {
    if (connected_ || !rpc_) LOG_WARN("audit: log service unavailable (" << e.what() << "); falling back to stderr");
    rpc_.reset();
    connected_ = false;
    return false;
  }
}

void AuditLog::run() {
  auto last_attempt = std::chrono::steady_clock::now() - std::chrono::seconds(10);
  for (;;) {
    Ev e;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait(lk, [&] { return stopping_ || !q_.empty(); });
      if (q_.empty()) return;
      e = std::move(q_.front());
      q_.pop_front();
      inflight_++;
    }
    bool ok = false;
    auto now = std::chrono::steady_clock::now();
    bool may_try = (rpc_ && rpc_->connected()) || now - last_attempt > std::chrono::seconds(1);
    if (may_try) {
      if (!(rpc_ && rpc_->connected())) last_attempt = now;
      if (ensure_connected()) {
        try {
          Writer w;
          w.putU64(e.ts_ms).putU32(e.uid).putString(e.ip).putString(e.action).putString(e.detail);
          rpc_->call(rpc::LOG_EVENT, w.bytes());
          ok = true;
          sent_++;
        } catch (const std::exception& ex) {
          LOG_WARN("audit: LogEvent failed: " << ex.what());
          connected_ = false;
          rpc_.reset();
        }
      }
    }
    if (!ok && !path_.empty()) dropped_++;  // already echoed to stderr in event()
    {
      std::lock_guard<std::mutex> lk(mu_);
      inflight_--;
      if (q_.empty() && inflight_ == 0) drained_.notify_all();
    }
  }
}

}  // namespace chat
