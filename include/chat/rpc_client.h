// Client side of the RPC layer.
//
// call() marshals nothing itself — it takes already-marshalled args, assigns a
// fresh request_id, sends, and BLOCKS on a condition variable until the
// receiver thread routes the matching RESPONSE/ERROR back, or the timeout
// fires. On timeout it retries with exponential backoff + jitter, re-using the
// SAME request_id (so the server's duplicate table can recognise the retry)
// but a NEW seq_num (so Step 4's anti-replay check still accepts it).
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "chat/protocol.h"
#include "chat/rpc.h"

namespace chat {

struct RetryPolicy {
  std::chrono::milliseconds timeout{3000};       // per attempt
  int max_retries = 3;                            // attempts = 1 + max_retries
  std::chrono::milliseconds backoff_base{100};    // sleep base * 2^attempt (+ jitter)
};

class RpcClient {
 public:
  // Called on the receiver thread for PUSH frames. Must not call call() from
  // inside the handler (the receiver would be waiting on itself).
  using PushHandler = std::function<void(const proto::Frame&)>;

  RpcClient() = default;
  ~RpcClient();
  RpcClient(const RpcClient&) = delete;
  RpcClient& operator=(const RpcClient&) = delete;

  void connect(const std::string& host, uint16_t port);
  void connect_unix(const std::string& path);  // local RPC (Step 3f)
  void close();

  void set_push_handler(PushHandler h);
  void set_retry_policy(RetryPolicy p) { policy_ = p; }

  // Returns the RESPONSE payload; throws rpc::RpcError for ERROR frames,
  // TIMEOUT after all retries, or CONNECTION_LOST.
  std::vector<uint8_t> call(uint16_t proc, const std::vector<uint8_t>& args);

  uint64_t retries() const { return retries_.load(); }
  uint64_t timeouts() const { return timeouts_.load(); }

 private:
  struct Pending {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    bool lost = false;
    proto::Frame resp;
  };

  void receiver_loop();
  bool send_frame(proto::Frame& f);
  void fail_all_pending();

  int fd_ = -1;
  std::thread rx_;
  std::atomic<bool> closed_{true};
  RetryPolicy policy_;

  std::mutex write_mu_;
  uint32_t next_seq_ = 1;                  // guarded by write_mu_
  std::atomic<uint32_t> next_req_id_{1};

  std::mutex pend_mu_;
  std::unordered_map<uint32_t, std::shared_ptr<Pending>> pending_;

  std::mutex push_mu_;
  PushHandler push_;

  std::atomic<uint64_t> retries_{0};
  std::atomic<uint64_t> timeouts_{0};
};

}  // namespace chat
