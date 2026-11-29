// Client side of the RPC layer.
//
// call() takes already-marshalled args, assigns a fresh request_id, sends,
// and BLOCKS on a condition variable until the receiver thread routes the
// matching RESPONSE/ERROR back, or the timeout fires. On timeout it retries
// with exponential backoff + jitter, re-using the SAME request_id (so the
// server's duplicate table recognises the retry) but a NEW seq_num (so the
// server's anti-replay check still accepts it).
//
// After login (set_session):
//   * every request payload is prefixed with the 32-byte session token,
//   * every outgoing frame carries HMAC-SHA256 under the session key,
//   * every incoming frame must carry a valid MAC and a strictly increasing
//     seq_num, or it is dropped.
#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "chat/protocol.h"
#include "chat/rpc.h"
#include "chat/security.h"
#include "chat/transport.h"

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

  // tls == nullptr => plaintext TCP.
  void connect(const std::string& host, uint16_t port, std::shared_ptr<TlsContext> tls = nullptr);
  void connect_unix(const std::string& path);  // local RPC, plaintext
  void close();
  bool connected() const { return !closed_; }
  std::string transport_info() const;

  void set_push_handler(PushHandler h);
  void set_retry_policy(RetryPolicy p) { policy_ = p; }
  void set_session(const sec::Token& token);
  void clear_session();

  // Returns the RESPONSE payload; throws rpc::RpcError for ERROR frames,
  // TIMEOUT after all retries, or CONNECTION_LOST.
  std::vector<uint8_t> call(uint16_t proc, const std::vector<uint8_t>& args);

  uint64_t retries() const { return retries_.load(); }
  uint64_t timeouts() const { return timeouts_.load(); }
  uint64_t rejected_frames() const { return rejected_.load(); }

 private:
  struct Pending {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    bool lost = false;
    proto::Frame resp;
  };

  void start_receiver();
  void receiver_loop();
  bool accept_incoming(const proto::Frame& f);
  bool send_frame(proto::Frame& f);
  void fail_all_pending();

  std::unique_ptr<Transport> tr_;
  std::thread rx_;
  std::atomic<bool> closed_{true};
  std::atomic<bool> stop_{false};
  RetryPolicy policy_;

  std::mutex write_mu_;
  uint32_t next_seq_ = 1;  // guarded by write_mu_
  std::atomic<uint32_t> next_req_id_{1};

  mutable std::mutex sess_mu_;  // token + key
  std::optional<sec::Token> token_;
  std::optional<sec::Key> key_;
  uint32_t last_seq_in_ = 0;  // receiver thread only

  std::mutex pend_mu_;
  std::unordered_map<uint32_t, std::shared_ptr<Pending>> pending_;

  std::mutex push_mu_;
  PushHandler push_;

  std::atomic<uint64_t> retries_{0};
  std::atomic<uint64_t> timeouts_{0};
  std::atomic<uint64_t> rejected_{0};
};

}  // namespace chat
