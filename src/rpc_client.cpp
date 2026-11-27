#include "chat/rpc_client.h"

#include <sys/socket.h>
#include <unistd.h>

#include <random>

#include "chat/logger.h"
#include "chat/net.h"

namespace chat {

using proto::Frame;
using proto::MsgType;

RpcClient::~RpcClient() { close(); }

void RpcClient::connect(const std::string& host, uint16_t port) {
  fd_ = net::connect_tcp(host, port);
  closed_ = false;
  rx_ = std::thread([this] { receiver_loop(); });
}

void RpcClient::connect_unix(const std::string& path) {
  fd_ = net::connect_unix(path);
  closed_ = false;
  rx_ = std::thread([this] { receiver_loop(); });
}

void RpcClient::close() {
  if (fd_ >= 0) {
    closed_ = true;
    ::shutdown(fd_, SHUT_RDWR);  // unblocks the receiver's recv()
    if (rx_.joinable()) rx_.join();
    ::close(fd_);
    fd_ = -1;
  }
  fail_all_pending();
}

void RpcClient::set_push_handler(PushHandler h) {
  std::lock_guard<std::mutex> lk(push_mu_);
  push_ = std::move(h);
}

bool RpcClient::send_frame(Frame& f) {
  std::lock_guard<std::mutex> lk(write_mu_);
  f.header.seq_num = next_seq_++;
  auto bytes = proto::encode_frame(f);
  return net::send_all(fd_, bytes.data(), bytes.size());
}

std::vector<uint8_t> RpcClient::call(uint16_t proc, const std::vector<uint8_t>& args) {
  if (closed_) throw rpc::RpcError(rpc::ErrorCode::CONNECTION_LOST, "not connected");

  const uint32_t req_id = next_req_id_.fetch_add(1);
  auto pend = std::make_shared<Pending>();
  {
    std::lock_guard<std::mutex> lk(pend_mu_);
    pending_[req_id] = pend;
  }
  auto unregister = [&] {
    std::lock_guard<std::mutex> lk(pend_mu_);
    pending_.erase(req_id);
  };

  Frame req;
  req.header.type = MsgType::REQUEST;
  req.header.request_id = req_id;
  req.header.proc_id = proc;
  req.payload = args;

  thread_local std::mt19937 rng{std::random_device{}()};

  for (int attempt = 0; attempt <= policy_.max_retries; ++attempt) {
    if (attempt > 0) {
      // Exponential backoff with jitter so many clients don't retry in lockstep.
      auto base = policy_.backoff_base * (1 << (attempt - 1));
      std::uniform_int_distribution<long> jitter(0, base.count() / 2 + 1);
      std::this_thread::sleep_for(base + std::chrono::milliseconds(jitter(rng)));
      retries_++;
      LOG_DEBUG("rpc retry " << attempt << " req_id=" << req_id << " proc=" << rpc::proc_name(proc));
    }
    if (!send_frame(req)) {
      unregister();
      throw rpc::RpcError(rpc::ErrorCode::CONNECTION_LOST, "send failed");
    }
    std::unique_lock<std::mutex> lk(pend->mu);
    if (pend->cv.wait_for(lk, policy_.timeout, [&] { return pend->done || pend->lost; })) break;
  }

  unregister();
  std::lock_guard<std::mutex> lk(pend->mu);
  if (pend->lost) throw rpc::RpcError(rpc::ErrorCode::CONNECTION_LOST, "connection closed");
  if (!pend->done) {
    timeouts_++;
    throw rpc::RpcError(rpc::ErrorCode::TIMEOUT, std::string(rpc::proc_name(proc)) + " timed out");
  }
  if (pend->resp.header.type == MsgType::ERROR) {
    Reader r(pend->resp.payload);
    auto code = static_cast<rpc::ErrorCode>(r.getU16());
    std::string msg = r.getString();
    throw rpc::RpcError(code, msg);
  }
  return std::move(pend->resp.payload);
}

void RpcClient::receiver_loop() {
  for (;;) {
    Frame f;
    proto::ParseStatus err;
    if (!net::read_frame(fd_, f, err)) {
      if (!closed_) LOG_WARN("rpc client: connection ended (" << proto::to_string(err) << ")");
      break;
    }
    if (f.header.type == MsgType::PUSH) {
      std::lock_guard<std::mutex> lk(push_mu_);
      if (push_) push_(f);
      continue;
    }
    // RESPONSE or ERROR: route to the waiting caller by request_id.
    std::shared_ptr<Pending> p;
    {
      std::lock_guard<std::mutex> lk(pend_mu_);
      auto it = pending_.find(f.header.request_id);
      if (it != pending_.end()) p = it->second;
    }
    if (!p) {
      // Late reply to a call that already timed out, or a duplicate reply.
      LOG_DEBUG("rpc client: no waiter for req_id=" << f.header.request_id);
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(p->mu);
      if (p->done) continue;  // second copy of the same response — ignore
      p->resp = std::move(f);
      p->done = true;
    }
    p->cv.notify_all();
  }
  closed_ = true;
  fail_all_pending();
}

void RpcClient::fail_all_pending() {
  std::lock_guard<std::mutex> lk(pend_mu_);
  for (auto& [id, p] : pending_) {
    {
      std::lock_guard<std::mutex> plk(p->mu);
      p->lost = true;
    }
    p->cv.notify_all();
  }
}

}  // namespace chat
