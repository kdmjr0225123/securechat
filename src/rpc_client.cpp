#include "chat/rpc_client.h"

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <random>

#include "chat/logger.h"
#include "chat/net.h"

namespace chat {

using proto::Frame;
using proto::MsgType;

RpcClient::~RpcClient() { close(); }

void RpcClient::connect(const std::string& host, uint16_t port, std::shared_ptr<TlsContext> tls) {
  int fd = net::connect_tcp(host, port);
  if (tls) {
    std::string err;
    tr_ = Transport::tls_connect(fd, *tls, host, 5000, err);
    if (!tr_) throw rpc::RpcError(rpc::ErrorCode::CONNECTION_LOST, "TLS handshake failed: " + err);
  } else {
    tr_ = Transport::plain(fd);
  }
  start_receiver();
}

void RpcClient::connect_unix(const std::string& path) {
  tr_ = Transport::plain(net::connect_unix(path));
  start_receiver();
}

void RpcClient::start_receiver() {
  closed_ = false;
  stop_ = false;
  rx_ = std::thread([this] { receiver_loop(); });
}

std::string RpcClient::transport_info() const { return tr_ ? tr_->describe() : "not connected"; }

void RpcClient::close() {
  if (tr_) {
    stop_ = true;
    closed_ = true;
    tr_->shutdown();
    if (rx_.joinable()) rx_.join();
    tr_.reset();
  }
  fail_all_pending();
}

void RpcClient::set_push_handler(PushHandler h) {
  std::lock_guard<std::mutex> lk(push_mu_);
  push_ = std::move(h);
}

void RpcClient::set_session(const sec::Token& token) {
  std::lock_guard<std::mutex> lk(sess_mu_);
  token_ = token;
  key_ = sec::derive_mac_key(token);
}

void RpcClient::clear_session() {
  std::lock_guard<std::mutex> lk(sess_mu_);
  token_.reset();
  key_.reset();
}

bool RpcClient::send_frame(Frame& f) {
  std::lock_guard<std::mutex> lk(write_mu_);
  f.header.seq_num = next_seq_++;
  f.mac.clear();
  f.header.flags &= static_cast<uint16_t>(~proto::FLAG_HAS_MAC);
  {
    std::lock_guard<std::mutex> sk(sess_mu_);
    if (key_) sec::seal(f, *key_);
  }
  auto bytes = proto::encode_frame(f);
  return tr_ && tr_->write_all(bytes.data(), bytes.size());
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
  {
    std::lock_guard<std::mutex> sk(sess_mu_);
    if (token_ && proc != rpc::LOGIN) req.payload.assign(token_->begin(), token_->end());  // token travels with every call
  }
  req.payload.insert(req.payload.end(), args.begin(), args.end());

  thread_local std::mt19937 rng{std::random_device{}()};

  for (int attempt = 0; attempt <= policy_.max_retries; ++attempt) {
    if (attempt > 0) {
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
  if (!pend->done && pend->lost) throw rpc::RpcError(rpc::ErrorCode::CONNECTION_LOST, "connection closed");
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

bool RpcClient::accept_incoming(const Frame& f) {
  // Integrity + anti-replay on what the SERVER sends us. The Login reply is
  // the one frame that precedes the session key, so it is exempt.
  std::optional<sec::Key> key;
  {
    std::lock_guard<std::mutex> sk(sess_mu_);
    key = key_;
  }
  bool login_reply = f.header.proc_id == rpc::LOGIN && f.header.type != MsgType::PUSH;
  if (key && !login_reply) {
    if (!sec::verify(f, *key)) {
      LOG_WARN("rpc client: dropping frame with missing/invalid MAC");
      return false;
    }
    if (f.header.seq_num <= last_seq_in_) {
      LOG_WARN("rpc client: dropping replayed frame seq=" << f.header.seq_num);
      return false;
    }
  }
  last_seq_in_ = f.header.seq_num;
  return true;
}

void RpcClient::receiver_loop() {
  proto::FrameParser parser;
  uint8_t buf[16 * 1024];
  bool alive = true;
  while (alive && !stop_) {
    if (!tr_->pending()) {
      pollfd pf{tr_->fd(), POLLIN, 0};
      int pr = ::poll(&pf, 1, 200);
      if (pr < 0 && errno != EINTR) break;
      if (pr <= 0) continue;
    }
    for (;;) {  // drain socket + TLS buffer
      ssize_t r = tr_->read_some(buf, sizeof buf);
      if (r > 0) {
        parser.feed(buf, static_cast<size_t>(r));
        continue;
      }
      if (r == Transport::WOULD_BLOCK) break;
      alive = false;  // CLOSED or FAILED
      break;
    }
    for (;;) {
      Frame f;
      auto st = parser.next(f);
      if (st == proto::ParseStatus::NEED_MORE) break;
      if (st != proto::ParseStatus::OK) {
        LOG_WARN("rpc client: malformed frame from server (" << proto::to_string(st) << ")");
        alive = false;
        break;
      }
      if (!accept_incoming(f)) {
        rejected_++;
        continue;
      }
      if (f.header.type == MsgType::PUSH) {
        std::lock_guard<std::mutex> lk(push_mu_);
        if (push_) push_(f);
        continue;
      }
      std::shared_ptr<Pending> p;
      {
        std::lock_guard<std::mutex> lk(pend_mu_);
        auto it = pending_.find(f.header.request_id);
        if (it != pending_.end()) p = it->second;
      }
      if (!p) continue;  // late reply to a call that already timed out
      {
        std::lock_guard<std::mutex> lk(p->mu);
        if (p->done) continue;
        p->resp = std::move(f);
        p->done = true;
      }
      p->cv.notify_all();
    }
  }
  if (!stop_) LOG_DEBUG("rpc client: connection ended");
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
