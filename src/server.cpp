#include "chat/server.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sodium.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <stdexcept>

#include "chat/logger.h"
#include "chat/net.h"

namespace chat {

using proto::Frame;
using proto::MsgType;
using rpc::ErrorCode;
using rpc::Role;
using rpc::RpcError;
using SteadyClock = std::chrono::steady_clock;

namespace {

uint64_t now_ms() {
  using namespace std::chrono;
  return static_cast<uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
}

bool valid_name(const std::string& s) {
  if (s.empty() || s.size() > rpc::MAX_NAME_LEN) return false;
  for (char ch : s) {
    unsigned char c = static_cast<unsigned char>(ch);
    if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.')) return false;
  }
  return true;
}

std::string peer_ip_of(int fd) {
  sockaddr_storage ss{};
  socklen_t len = sizeof ss;
  if (getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0) return "?";
  char buf[INET6_ADDRSTRLEN] = "?";
  if (ss.ss_family == AF_INET) inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(&ss)->sin_addr, buf, sizeof buf);
  else if (ss.ss_family == AF_INET6) inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(&ss)->sin6_addr, buf, sizeof buf);
  else if (ss.ss_family == AF_UNIX) return "local";
  return buf;
}

// Cache key for bot answers: hash(group scope + normalized prompt).
std::string bot_cache_key(uint32_t gid, const std::string& scope_extra, const std::string& prompt) {
  std::string norm;
  bool space = false;
  for (char ch : prompt) {
    unsigned char c = static_cast<unsigned char>(ch);
    if (std::isspace(c)) {
      space = !norm.empty();
      continue;
    }
    if (space) norm += ' ', space = false;
    norm += static_cast<char>(std::tolower(c));
  }
  std::string material = std::to_string(gid) + '\0' + scope_extra + '\0' + norm;
  uint8_t h[32];
  crypto_generichash(h, sizeof h, reinterpret_cast<const uint8_t*>(material.data()), material.size(), nullptr, 0);
  return sec::to_hex(h, sizeof h);
}

std::string hhmm(uint64_t ms) {
  std::time_t t = static_cast<std::time_t>(ms / 1000);
  std::tm tm{};
  localtime_r(&t, &tm);
  char b[8];
  std::strftime(b, sizeof b, "%H:%M", &tm);
  return b;
}

}  // namespace

// ---------------- Connection ----------------

bool Connection::send(Frame& f) {
  if (closed.load()) return false;
  std::optional<sec::Key> key;
  {
    std::lock_guard<std::mutex> lk(state_mu);  // copied first: never nest two leaf locks
    key = mac_key;
  }
  bool exempt = f.header.proc_id == rpc::LOGIN && f.header.type != MsgType::PUSH;  // precedes the key
  std::lock_guard<std::mutex> lk(write_mu);
  f.header.seq_num = ++send_seq;
  f.mac.clear();
  f.header.flags &= static_cast<uint16_t>(~proto::FLAG_HAS_MAC);
  if (key && !exempt) sec::seal(f, *key);
  auto bytes = proto::encode_frame(f);
  return transport->write_all(bytes.data(), bytes.size());
}

// ---------------- lifecycle ----------------

Server::Server(ServerConfig cfg)
    : cfg_(std::move(cfg)),
      handshake_pool_(2),
      sched_(cfg_.sched),
      dedup_(cfg_.dedup_capacity, std::chrono::seconds(cfg_.dedup_ttl_s)),
      drop_remaining_(cfg_.test_drop_count),
      msg_limiter_(cfg_.msg_burst, cfg_.msg_rate),
      login_fail_ip_(cfg_.login_fail_ip_burst, cfg_.login_fail_ip_rate),
      lockout_(cfg_.lockout_threshold, std::chrono::seconds(cfg_.lockout_secs)),
      history_cache_(cfg_.history_cache_cap, std::chrono::milliseconds(cfg_.history_cache_ttl_ms)),
      bot_cache_(cfg_.bot_cache_cap, std::chrono::milliseconds(cfg_.bot_cache_ttl_ms)) {
  sec::init();
  audit_ = std::make_unique<AuditLog>(cfg_.log_socket);
  if (cfg_.llm_backend == "vertex") {
    vertex_config_from_env(cfg_.vertex);
    vertex_tokens_ = std::make_shared<TokenManager>(TokenManager::default_fetcher(),
                                                    std::chrono::seconds(cfg_.vertex.token_refresh_s));
    llm_ = std::make_unique<VertexClient>(cfg_.vertex, vertex_tokens_);
  } else {
    llm_ = make_mock_llm(std::chrono::milliseconds(cfg_.mock_delay_min_ms),
                         std::chrono::milliseconds(cfg_.mock_delay_max_ms),
                         std::chrono::milliseconds(cfg_.mock_timeout_ms));
  }
  register_handlers();
}

Server::~Server() {
  request_stop();
  wait();
}

void Server::start() {
  users_.load(cfg_.users_path);
  if (!cfg_.tls_cert.empty()) tls_ = TlsContext::server(cfg_.tls_cert, cfg_.tls_key);
  load_state();
  listen_fd_ = net::listen_tcp(cfg_.port);
  port_ = net::local_port(listen_fd_);
  if (!cfg_.unix_path.empty()) unix_fd_ = net::listen_unix(cfg_.unix_path);
  if (::pipe2(wake_pipe_, O_CLOEXEC | O_NONBLOCK) < 0) throw std::runtime_error("pipe2 failed");
  if (vertex_tokens_) {
    vertex_tokens_->get();    // fail fast at startup if no credentials exist
    vertex_tokens_->start();  // background refresher (writer of the shared_mutex)
  }
  io_thread_ = std::thread([this] { io_loop(); });
  LOG_INFO("server listening on tcp port " << port_ << (tls_ ? " (TLS)" : " (PLAINTEXT)")
           << (cfg_.unix_path.empty() ? "" : " and unix:" + cfg_.unix_path) << "; " << users_.size()
           << " users; scheduler=" << (cfg_.sched.single_queue ? "single FIFO" : "multilevel")
           << "; llm=" << llm_->name());
  audit_->event("server_start", 0, "-", tls_ ? "tls=on" : "tls=OFF");
}

void Server::request_stop() {
  stopping_.store(true);
  if (wake_pipe_[1] >= 0) {
    char b = 1;
    ssize_t ignored = ::write(wake_pipe_[1], &b, 1);
    (void)ignored;
  }
}

void Server::wait() {
  if (io_thread_.joinable()) io_thread_.join();
  else if (listen_fd_ < 0) return;  // never started / already waited
  handshake_pool_.shutdown();
  sched_.shutdown();  // drain queued tasks, join workers
  if (vertex_tokens_) vertex_tokens_->stop();
  {
    std::lock_guard<std::mutex> lk(conns_mu_);
    for (auto& [fd, c] : conns_) {
      c->closed = true;
      c->transport->shutdown();
    }
    conns_.clear();
  }
  save_state();
  LOG_INFO(stats_report());
  audit_->event("server_stop", 0, "-", "graceful");
  audit_->flush(2000);
  if (listen_fd_ >= 0) ::close(listen_fd_), listen_fd_ = -1;
  if (unix_fd_ >= 0) {
    ::close(unix_fd_), unix_fd_ = -1;
    ::unlink(cfg_.unix_path.c_str());
  }
  for (int& p : wake_pipe_)
    if (p >= 0) ::close(p), p = -1;
}

size_t Server::connection_count() const {
  std::lock_guard<std::mutex> lk(conns_mu_);
  return conns_.size();
}

std::string Server::stats_report() const {
  std::ostringstream os;
  auto q0 = sched_.stats(Scheduler::Q0), q1 = sched_.stats(Scheduler::Q1);
  auto hc = history_cache_.stats(), bc = bot_cache_.stats();
  os.setf(std::ios::fixed);
  os.precision(1);
  os << "stats: Q0 done=" << q0.completed << " wait p50/p95=" << q0.wait_p50_us / 1000 << "/" << q0.wait_p95_us / 1000
     << "ms aging_boosts=" << q0.aging_boosts << " penalized=" << q0.penalized << " | Q1 done=" << q1.completed
     << " busy=" << q1.rejected << " wait p50=" << q1.wait_p50_us / 1000 << "ms | history cache hits=" << hc.hits
     << " misses=" << hc.misses << " evictions=" << hc.evictions << " | bot cache hits=" << bc.hits
     << " misses=" << bc.misses << " | dedup hits=" << dedup_.hits();
  if (auto* v = dynamic_cast<const VertexClient*>(llm_.get())) {
    auto st = v->stats();
    os << " | vertex calls=" << st.calls << " ok=" << st.ok << " retries=" << st.retries << " errors=" << st.errors
       << " tokens in/out=" << st.prompt_tokens << "/" << st.output_tokens;
  }
  return os.str();
}

// ---------------- I/O thread ----------------

void Server::io_loop() {
  std::vector<pollfd> pfds;
  std::vector<ConnPtr> order;
  while (!stopping_.load()) {
    pfds.clear();
    order.clear();
    pfds.push_back({wake_pipe_[0], POLLIN, 0});
    pfds.push_back({listen_fd_, POLLIN, 0});
    pfds.push_back({unix_fd_, POLLIN, 0});  // -1 is ignored by poll()
    {
      std::lock_guard<std::mutex> lk(conns_mu_);
      for (auto& [fd, c] : conns_) {
        pfds.push_back({fd, POLLIN, 0});
        order.push_back(c);
      }
    }
    int n = ::poll(pfds.data(), pfds.size(), 1000);
    if (n < 0) {
      if (errno == EINTR) continue;
      LOG_ERROR("poll: " << strerror(errno));
      break;
    }
    if (pfds[0].revents & POLLIN) {
      char buf[64];
      while (::read(wake_pipe_[0], buf, sizeof buf) > 0) {
      }
    }
    if (pfds[1].revents & POLLIN) accept_new(listen_fd_);
    if (pfds[2].revents & POLLIN) accept_new(unix_fd_);
    for (size_t i = 0; i < order.size(); ++i)
      if (pfds[i + 3].revents & (POLLIN | POLLHUP | POLLERR)) on_readable(order[i]);
  }
  LOG_INFO("I/O thread exiting (shutdown requested)");
}

void Server::accept_new(int lfd) {
  int fd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
  if (fd < 0) return;
  const bool local = (lfd == unix_fd_);
  std::string ip = local ? "local" : peer_ip_of(fd);
  if (!local) {
    // Chat traffic is many small frames (replies + pushes). With Nagle on,
    // a push queued behind an unACKed one waits for the peer's delayed ACK
    // (~40 ms). Found by the flood benchmark's baseline p95.
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  }
  // TLS handshake happens on a handshake thread, never on the I/O thread.
  handshake_pool_.submit([this, fd, local, ip] {
    std::unique_ptr<Transport> t;
    if (tls_ && !local) {
      std::string err;
      t = Transport::tls_accept(fd, *tls_, 5000, err);
      if (!t) {
        audit_->event("tls_handshake_failed", 0, ip, err);
        return;
      }
    } else {
      t = Transport::plain(fd);
    }
    std::string desc = t->describe();
    auto c = std::make_shared<Connection>(std::move(t), next_conn_id_.fetch_add(1), ip, local);
    {
      std::lock_guard<std::mutex> lk(conns_mu_);
      if (stopping_) return;
      conns_[c->fd] = c;
    }
    char b = 0;
    ssize_t ignored = ::write(wake_pipe_[1], &b, 1);  // make the I/O thread poll the new fd
    (void)ignored;
    LOG_INFO("accepted connection id=" << c->id << " from " << ip << " (" << desc << ")");
  });
}

void Server::on_readable(const ConnPtr& c) {
  uint8_t buf[16 * 1024];
  for (;;) {  // drain socket AND any TLS-buffered plaintext
    ssize_t r = c->transport->read_some(buf, sizeof buf);
    if (r > 0) {
      c->parser.feed(buf, static_cast<size_t>(r));
      continue;
    }
    if (r == Transport::WOULD_BLOCK) break;
    return close_connection(c, r == Transport::CLOSED ? "peer closed" : "read error");
  }
  for (;;) {
    Frame f;
    auto st = c->parser.next(f);
    if (st == proto::ParseStatus::NEED_MORE) break;
    if (st != proto::ParseStatus::OK) {
      audit_->event("malformed_frame", 0, c->peer_ip, std::string(proto::to_string(st)) + "; connection dropped");
      return close_connection(c, proto::to_string(st));
    }
    if (!security_gate(c, f)) {
      if (c->closed) return;
      continue;
    }
    uint32_t uid;
    {
      std::lock_guard<std::mutex> lk(c->state_mu);
      uid = c->user_id;
    }
    ConnPtr keep = c;
    if (!sched_.submit_q0(f.header.proc_id, uid,
                          [this, keep, fr = std::move(f)]() mutable { handle_frame(keep, std::move(fr)); }))
      return;
  }
}

// Runs on the I/O thread, in arrival order, before anything is scheduled.
bool Server::security_gate(const ConnPtr& c, const Frame& f) {
  std::optional<sec::Key> key;
  uint32_t uid;
  {
    std::lock_guard<std::mutex> lk(c->state_mu);
    key = c->mac_key;
    uid = c->user_id;
  }
  // 1) Integrity: once a session exists, every frame must carry a valid
  //    HMAC-SHA256 under that session's key. Checked BEFORE the seq update so
  //    a forged frame can't advance the counter.
  if (key) {
    if (!sec::verify(f, *key)) {
      audit_->event("mac_invalid", uid, c->peer_ip,
                    std::string(f.header.flags & proto::FLAG_HAS_MAC ? "bad MAC" : "missing MAC") +
                        " proc=" + rpc::proc_name(f.header.proc_id) + " seq=" + std::to_string(f.header.seq_num));
      reply_error_async(c, f, ErrorCode::INTEGRITY, "message authentication failed");
      if (++c->integrity_failures >= 3) close_connection(c, "repeated integrity failures");
      return false;
    }
  }
  // 2) Anti-replay: seq_num must be strictly greater than the last accepted.
  if (f.header.seq_num <= c->last_seq_in) {
    audit_->event("replay_rejected", uid, c->peer_ip,
                  std::string("proc=") + rpc::proc_name(f.header.proc_id) + " seq=" + std::to_string(f.header.seq_num) +
                      " <= last=" + std::to_string(c->last_seq_in));
    reply_error_async(c, f, ErrorCode::REPLAY_REJECTED, "replayed or out-of-order message");
    return false;
  }
  c->last_seq_in = f.header.seq_num;
  return true;
}

void Server::reply_error_async(const ConnPtr& c, const Frame& req, ErrorCode code, const std::string& msg) {
  Frame e;
  e.header.type = MsgType::ERROR;
  e.header.request_id = req.header.request_id;
  e.header.proc_id = req.header.proc_id;
  e.payload = rpc::encodeError(code, msg);
  ConnPtr keep = c;
  sched_.submit_q0(0, 0, [keep, e]() mutable { keep->send(e); });  // never write on the I/O thread
}

void Server::close_connection(const ConnPtr& c, const char* why) {
  if (c->closed.exchange(true)) return;
  c->transport->shutdown();
  {
    std::lock_guard<std::mutex> lk(conns_mu_);
    conns_.erase(c->fd);
  }
  LOG_INFO("closed connection id=" << c->id << " (" << why << ")");
  ConnPtr keep = c;
  if (!sched_.submit_q0(0, 0, [this, keep] { cleanup_session(keep); })) cleanup_session(c);
}

void Server::cleanup_session(const ConnPtr& c) {
  std::set<uint32_t> joined;
  std::string username;
  uint32_t uid;
  bool was_logged_in;
  {
    std::lock_guard<std::mutex> lk(c->state_mu);
    joined = c->joined;
    username = c->username;
    uid = c->user_id;
    was_logged_in = c->logged_in;
    c->joined.clear();
  }
  if (was_logged_in) {
    std::unique_lock<std::shared_mutex> lk(sessions_mu_);  // L1
    auto it = active_users_.find(username);
    if (it != active_users_.end()) {
      auto cur = it->second.lock();
      if (!cur || cur.get() == c.get()) active_users_.erase(it);
    }
  }
  for (uint32_t gid : joined) {
    auto g = find_group(gid);
    if (!g) continue;
    std::vector<std::weak_ptr<Connection>> targets;
    {
      std::unique_lock<std::shared_mutex> glk(g->mu);  // L3
      g->members.erase(c->id);
      for (auto& [id, w] : g->members) targets.push_back(w);
    }
    Writer w;
    rpc::put(w, rpc::MemberEvent{gid, username, 0});
    push_to(targets, rpc::PUSH_MEMBER_EVENT, w.bytes());
  }
  dedup_.erase_session(c->id);
  if (was_logged_in) audit_->event("disconnect", uid, c->peer_ip, "");
}

// ---------------- RPC dispatch (Q0 workers) ----------------

bool Server::check_token(Connection& c, Frame& f, Frame& err) {
  auto fail = [&](ErrorCode code, const std::string& m) {
    err.header.type = MsgType::ERROR;
    err.header.request_id = f.header.request_id;
    err.header.proc_id = f.header.proc_id;
    err.payload = rpc::encodeError(code, m);
    return false;
  };
  bool logged_in, expired, match = false;
  uint32_t uid;
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    logged_in = c.logged_in;
    uid = c.user_id;
    expired = logged_in && SteadyClock::now() >= c.expires;
    if (logged_in && f.payload.size() >= sec::TOKEN_BYTES)
      match = sec::tokens_equal(f.payload.data(), c.token.data());  // constant time
  }
  if (!logged_in) {
    if (f.payload.size() >= sec::TOKEN_BYTES)
      audit_->event("token_invalid", 0, c.peer_ip, std::string("token presented without a session, proc=") +
                                                       rpc::proc_name(f.header.proc_id));
    return fail(ErrorCode::NOT_AUTHENTICATED, "login required");
  }
  if (f.payload.size() < sec::TOKEN_BYTES) return fail(ErrorCode::NOT_AUTHENTICATED, "missing session token");
  if (!match) {
    audit_->event("token_invalid", uid, c.peer_ip, std::string("forged/wrong token, proc=") + rpc::proc_name(f.header.proc_id));
    return fail(ErrorCode::NOT_AUTHENTICATED, "invalid session token");
  }
  if (expired) {
    audit_->event("session_expired", uid, c.peer_ip, std::string("proc=") + rpc::proc_name(f.header.proc_id));
    return fail(ErrorCode::NOT_AUTHENTICATED, "session expired; log in again");
  }
  f.payload.erase(f.payload.begin(), f.payload.begin() + sec::TOKEN_BYTES);  // strip; handlers see args only
  return true;
}

void Server::handle_frame(const ConnPtr& c, Frame f) {
  if (f.header.type != MsgType::REQUEST) {
    Frame err;
    err.header.type = MsgType::ERROR;
    err.header.request_id = f.header.request_id;
    err.header.proc_id = f.header.proc_id;
    err.payload = rpc::encodeError(ErrorCode::BAD_REQUEST, "clients may only send REQUEST frames");
    c->send(err);
    return;
  }

  DedupTable::Key key{c->id, f.header.request_id};
  if (cfg_.enable_dedup) {
    Frame cached;
    switch (dedup_.begin(key, &cached)) {
      case DedupTable::State::DONE:
        LOG_INFO("dedup: replaying cached response for conn=" << c->id << " req_id=" << f.header.request_id
                 << " proc=" << rpc::proc_name(f.header.proc_id) << " (handler NOT re-executed)");
        c->send(cached);
        return;
      case DedupTable::State::IN_PROGRESS:
        LOG_INFO("dedup: req_id=" << f.header.request_id << " still executing; dropping retry");
        return;
      case DedupTable::State::NEW:
        break;
    }
  }

  Frame resp;
  if (f.header.proc_id == rpc::LOGIN || check_token(*c, f, resp)) {
    if (f.header.proc_id < 16) exec_count_[f.header.proc_id]++;
    resp = dispatcher_.dispatch(*c, f);
  }
  if (cfg_.enable_dedup) dedup_.complete(key, resp);

  if (cfg_.test_drop_proc && f.header.proc_id == cfg_.test_drop_proc) {
    int left = drop_remaining_.load();
    while (left > 0 && !drop_remaining_.compare_exchange_weak(left, left - 1)) {
    }
    if (left > 0) {
      LOG_WARN("TEST HOOK: dropping response to " << rpc::proc_name(f.header.proc_id) << " req_id="
               << f.header.request_id << " (handler already executed)");
      return;
    }
  }
  if (!c->send(resp)) LOG_DEBUG("send failed to conn " << c->id);
}

void Server::register_handlers() {
  using std::placeholders::_1;
  using std::placeholders::_2;
  dispatcher_.add(rpc::LOGIN, std::bind(&Server::h_login, this, _1, _2));
  dispatcher_.add(rpc::LIST_GROUPS, std::bind(&Server::h_list_groups, this, _1, _2));
  dispatcher_.add(rpc::CREATE_GROUP, std::bind(&Server::h_create_group, this, _1, _2));
  dispatcher_.add(rpc::JOIN_GROUP, std::bind(&Server::h_join_group, this, _1, _2));
  dispatcher_.add(rpc::SEND_MESSAGE, std::bind(&Server::h_send_message, this, _1, _2));
  dispatcher_.add(rpc::LEAVE_GROUP, std::bind(&Server::h_leave_group, this, _1, _2));
  dispatcher_.add(rpc::ASK_BOT, std::bind(&Server::h_ask_bot, this, _1, _2));
  dispatcher_.add(rpc::SET_ROLE, std::bind(&Server::h_set_role, this, _1, _2));
}

Server::Who Server::who(Connection& c) {
  std::lock_guard<std::mutex> lk(c.state_mu);
  return {c.user_id, c.username, c.peer_ip};
}

void Server::authorize(Connection& c, const Group& g, uint8_t need, const char* op) {
  // Caller holds g.mu (shared or unique). Permission comes ONLY from the
  // group's role table — never from the request.
  Who w = who(c);
  auto it = g.roles.find(w.uid);
  uint8_t have = it == g.roles.end() ? 0 : rpc::perms_of(it->second);
  if ((have & need) != need) {
    audit_->event("acl_denied", w.uid, w.ip,
                  std::string(op) + " on group " + std::to_string(g.id) + " role=" +
                      (it == g.roles.end() ? "none" : rpc::role_name(it->second)));
    throw RpcError(ErrorCode::FORBIDDEN, std::string("not permitted to ") + op + " in this group");
  }
}

void Server::enforce_rate_limit(Connection& c, const char* op) {
  Who w = who(c);
  if (!msg_limiter_.allow(w.uid)) {
    sched_.penalize(w.uid);  // demote this user's next tasks in Q0
    audit_->event("rate_limited", w.uid, w.ip, op);
    throw RpcError(ErrorCode::RATE_LIMITED, "slow down: message rate limit exceeded");
  }
}

std::shared_ptr<Group> Server::find_group(uint32_t gid) {
  std::shared_lock<std::shared_mutex> lk(groups_mu_);  // L2 read
  auto it = groups_.find(gid);
  return it == groups_.end() ? nullptr : it->second;
}

Server::ConnPtr Server::find_conn(const Connection& c) {
  std::lock_guard<std::mutex> lk(conns_mu_);
  auto it = conns_.find(c.fd);
  return (it != conns_.end() && it->second.get() == &c) ? it->second : nullptr;
}

void Server::push_to(const std::vector<std::weak_ptr<Connection>>& targets, uint16_t push_proc,
                     const std::vector<uint8_t>& payload) {
  for (auto& w : targets) {  // called with NO L1-L3 locks held
    auto t = w.lock();
    if (!t || t->closed) continue;
    Frame p;
    p.header.type = MsgType::PUSH;
    p.header.proc_id = push_proc;
    p.payload = payload;
    t->send(p);
  }
}

// ---------------- handlers ----------------

std::vector<uint8_t> Server::h_login(Connection& c, Reader& r) {
  std::string user = r.getString(rpc::MAX_NAME_LEN);
  std::string password = r.getString(rpc::MAX_PASSWORD_LEN);
  r.expectEnd();
  if (!valid_name(user)) throw RpcError(ErrorCode::BAD_REQUEST, "username must be 1-32 chars [A-Za-z0-9_.-]");

  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    if (c.logged_in && SteadyClock::now() < c.expires)
      throw RpcError(ErrorCode::BAD_REQUEST, "already logged in on this connection");
  }
  // Brute-force defenses, checked BEFORE spending CPU on Argon2id.
  if (!login_fail_ip_.available(c.peer_ip)) {
    audit_->event("login_rate_limited", 0, c.peer_ip, "user=" + user + " (too many failures from this IP)");
    throw RpcError(ErrorCode::RATE_LIMITED, "too many failed logins from this address; try later");
  }
  if (long secs = lockout_.locked_for(user)) {
    audit_->event("login_locked", 0, c.peer_ip, "user=" + user + " locked for " + std::to_string(secs) + "s more");
    throw RpcError(ErrorCode::RATE_LIMITED, "account temporarily locked; retry in " + std::to_string(secs) + "s");
  }

  auto hash = users_.hash_of(user);
  bool ok;
  if (hash) ok = sec::verify_password(*hash, password);
  else {
    sec::dummy_verify(password);  // same cost as a real check: no username enumeration by timing
    ok = false;
  }
  sodium_memzero(&password[0], password.size());
  if (!ok) {
    login_fail_ip_.allow(c.peer_ip);  // consume one failure token for this IP
    bool locked_now = lockout_.record_failure(user);
    audit_->event("login_failed", 0, c.peer_ip, "user=" + user + (hash ? " (bad password)" : " (unknown user)"));
    if (locked_now)
      audit_->event("login_lockout", 0, c.peer_ip,
                    "user=" + user + " locked for " + std::to_string(cfg_.lockout_secs) + "s after " +
                        std::to_string(cfg_.lockout_threshold) + " failures");
    throw RpcError(ErrorCode::NOT_AUTHENTICATED, "invalid username or password");  // same message either way
  }
  lockout_.record_success(user);

  uint32_t uid;
  ConnPtr self = find_conn(c);
  if (!self) throw RpcError(ErrorCode::BAD_REQUEST, "connection closing");
  {
    std::unique_lock<std::shared_mutex> lk(sessions_mu_);  // L1
    auto it = active_users_.find(user);
    if (it != active_users_.end()) {
      auto other = it->second.lock();
      if (other && other.get() != &c && !other->closed) throw RpcError(ErrorCode::ALREADY_EXISTS, "user already logged in");
    }
    auto uit = user_ids_.find(user);
    uid = (uit != user_ids_.end()) ? uit->second : (user_ids_[user] = next_user_id_++);
    active_users_[user] = self;
  }
  sec::Token token = sec::random_token();
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.logged_in = true;
    c.user_id = uid;
    c.username = user;
    c.token = token;
    c.mac_key = sec::derive_mac_key(token);
    c.expires = SteadyClock::now() + std::chrono::seconds(cfg_.session_ttl_s);
  }
  audit_->event("login_ok", uid, c.peer_ip, "user=" + user);
  Writer w;
  w.putString(std::string(token.begin(), token.end())).putU32(uid).putU32(static_cast<uint32_t>(cfg_.session_ttl_s));
  return w.take();
}

std::vector<uint8_t> Server::h_list_groups(Connection&, Reader& r) {
  r.expectEnd();
  std::vector<rpc::GroupInfo> out;
  {
    std::shared_lock<std::shared_mutex> lk(groups_mu_);  // L2 read
    for (auto& [id, g] : groups_) {
      std::shared_lock<std::shared_mutex> glk(g->mu);  // L3 read (L2 -> L3)
      out.push_back({g->id, g->name, static_cast<uint32_t>(g->members.size())});
    }
  }
  std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return a.id < b.id; });
  Writer w;
  w.putVector(out, [](Writer& ww, const rpc::GroupInfo& g) { rpc::put(ww, g); });
  return w.take();
}

std::vector<uint8_t> Server::h_create_group(Connection& c, Reader& r) {
  std::string name = r.getString(rpc::MAX_NAME_LEN);
  r.expectEnd();
  if (!valid_name(name)) throw RpcError(ErrorCode::BAD_REQUEST, "group name must be 1-32 chars [A-Za-z0-9_.-]");
  Who w = who(c);
  uint32_t gid;
  {
    std::unique_lock<std::shared_mutex> lk(groups_mu_);  // L2 write
    if (group_names_.count(name)) throw RpcError(ErrorCode::ALREADY_EXISTS, "group name taken");
    gid = next_group_id_++;
    auto g = std::make_shared<Group>(gid, name, cfg_.history_len);
    g->roles[w.uid] = Role::OWNER;  // creator owns the group (not yet visible to others: no L3 needed)
    groups_[gid] = g;
    group_names_[name] = gid;
  }
  audit_->event("group_created", w.uid, w.ip, "group=" + std::to_string(gid) + " name=" + name);
  Writer out;
  out.putU32(gid);
  return out.take();
}

std::vector<uint8_t> Server::h_join_group(Connection& c, Reader& r) {
  uint32_t gid = r.getU32();
  r.expectEnd();
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");
  Who w = who(c);
  {
    std::lock_guard<std::mutex> lk(c.state_mu);  // record intent before inserting (see cleanup_session)
    c.joined.insert(gid);
  }
  ConnPtr self = find_conn(c);
  if (!self) throw RpcError(ErrorCode::BAD_REQUEST, "connection closing");

  HistoryBytes hist;
  std::vector<std::weak_ptr<Connection>> targets;
  bool newly_joined;
  try {
    std::unique_lock<std::shared_mutex> glk(g->mu);  // L3 write
    if (c.closed) throw RpcError(ErrorCode::BAD_REQUEST, "connection closing");
    g->roles.try_emplace(w.uid, Role::MEMBER);  // first join => member; existing roles (incl. BANNED) kept
    authorize(c, *g, rpc::READ, "join");
    newly_joined = g->members.emplace(c.id, self).second;
    // History: circular buffer, fronted by the LRU+TTL cache of the
    // serialized form (invalidated on every post under this same lock).
    if (auto cached = history_cache_.get(gid)) {
      hist = *cached;
    } else {
      Writer hw;
      hw.putVector(g->history.snapshot(), [](Writer& ww, const rpc::ChatMessage& m) { rpc::put(ww, m); });
      hist = std::make_shared<const std::vector<uint8_t>>(hw.take());
      history_cache_.put(gid, hist);
    }
    if (newly_joined)
      for (auto& [id, wk] : g->members)
        if (id != c.id) targets.push_back(wk);
  } catch (...) {
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.joined.erase(gid);
    throw;
  }
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.current_group = gid;
  }
  if (newly_joined) {
    Writer ev;
    rpc::put(ev, rpc::MemberEvent{gid, w.name, 1});
    push_to(targets, rpc::PUSH_MEMBER_EVENT, ev.bytes());
  }
  return *hist;
}

std::vector<uint8_t> Server::h_send_message(Connection& c, Reader& r) {
  uint32_t gid = r.getU32();
  std::string text = r.getString(rpc::MAX_TEXT_LEN);
  r.expectEnd();
  if (text.empty()) throw RpcError(ErrorCode::BAD_REQUEST, "empty message");
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");
  Who w = who(c);
  {
    std::shared_lock<std::shared_mutex> glk(g->mu);
    authorize(c, *g, rpc::WRITE, "post");  // banned / muted users stop here
  }
  enforce_rate_limit(c, "SendMessage");

  rpc::ChatMessage m;
  m.sender_id = w.uid;
  m.sender_name = w.name;
  m.group_id = gid;
  m.text = std::move(text);
  std::vector<std::weak_ptr<Connection>> targets;
  {
    std::unique_lock<std::shared_mutex> glk(g->mu);  // L3 write: post
    authorize(c, *g, rpc::WRITE, "post");  // re-check: role may have changed between locks
    if (!g->members.count(c.id)) throw RpcError(ErrorCode::NOT_MEMBER, "join the group first");
    m.msg_id = next_msg_id_.fetch_add(1);
    m.timestamp_ms = now_ms();
    g->history.push(m);
    history_cache_.invalidate(gid);
    for (auto& [id, wk] : g->members)
      if (id != c.id) targets.push_back(wk);
  }
  Writer pw;
  rpc::put(pw, m);
  push_to(targets, rpc::PUSH_NEW_MESSAGE, pw.bytes());
  Writer out;
  out.putU64(m.msg_id).putU64(m.timestamp_ms);
  return out.take();
}

std::vector<uint8_t> Server::h_leave_group(Connection& c, Reader& r) {
  uint32_t gid = r.getU32();
  r.expectEnd();
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");
  Who w = who(c);
  std::vector<std::weak_ptr<Connection>> targets;
  {
    std::unique_lock<std::shared_mutex> glk(g->mu);
    authorize(c, *g, 0, "leave");  // no permission bit needed, but still mediated
    if (!g->members.erase(c.id)) throw RpcError(ErrorCode::NOT_MEMBER, "not a member");
    for (auto& [id, wk] : g->members) targets.push_back(wk);
  }
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.joined.erase(gid);
    if (c.current_group == gid) c.current_group = 0;
  }
  Writer ev;
  rpc::put(ev, rpc::MemberEvent{gid, w.name, 0});
  push_to(targets, rpc::PUSH_MEMBER_EVENT, ev.bytes());
  Writer out;
  out.putU8(0);
  return out.take();
}

std::vector<uint8_t> Server::h_set_role(Connection& c, Reader& r) {
  uint32_t gid = r.getU32();
  std::string target = r.getString(rpc::MAX_NAME_LEN);
  uint8_t role_raw = r.getU8();
  r.expectEnd();
  if (role_raw > static_cast<uint8_t>(Role::OWNER)) throw RpcError(ErrorCode::BAD_REQUEST, "unknown role");
  Role role = static_cast<Role>(role_raw);
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");
  Who w = who(c);

  uint32_t tuid;
  ConnPtr tconn;
  {
    std::shared_lock<std::shared_mutex> lk(sessions_mu_);  // L1 before L3
    auto it = user_ids_.find(target);
    if (it == user_ids_.end()) throw RpcError(ErrorCode::NOT_FOUND, "unknown user");
    tuid = it->second;
    auto ait = active_users_.find(target);
    if (ait != active_users_.end()) tconn = ait->second.lock();
  }

  std::vector<std::weak_ptr<Connection>> targets;
  bool removed = false;
  {
    std::unique_lock<std::shared_mutex> glk(g->mu);
    uint8_t need = (role >= Role::MODERATOR) ? rpc::ADMIN : rpc::KICK;
    authorize(c, *g, need, "set_role");  // authorization FIRST: a banned user is denied (and logged) here
    if (tuid == w.uid) throw RpcError(ErrorCode::BAD_REQUEST, "cannot change your own role");
    auto cur = g->roles.find(tuid);
    if (cur != g->roles.end() && (rpc::perms_of(cur->second) & rpc::ADMIN)) authorize(c, *g, rpc::ADMIN, "modify_owner");
    g->roles[tuid] = role;
    if (!(rpc::perms_of(role) & rpc::READ) && tconn) {  // banned: kick out now
      removed = g->members.erase(tconn->id) > 0;
      if (removed)
        for (auto& [id, wk] : g->members) targets.push_back(wk);
    }
  }
  if (removed) {
    {
      std::lock_guard<std::mutex> lk(tconn->state_mu);
      tconn->joined.erase(gid);
      if (tconn->current_group == gid) tconn->current_group = 0;
    }
    targets.push_back(tconn);  // tell the banned user too
    Writer ev;
    rpc::put(ev, rpc::MemberEvent{gid, target, 0});
    push_to(targets, rpc::PUSH_MEMBER_EVENT, ev.bytes());
  }
  audit_->event("role_changed", w.uid, w.ip,
                "group=" + std::to_string(gid) + " target=" + target + " role=" + rpc::role_name(role));
  Writer out;
  out.putU8(0);
  return out.take();
}

std::vector<uint8_t> Server::h_ask_bot(Connection& c, Reader& r) {
  uint32_t gid = r.getU32();
  std::string prompt = r.getString(2000);
  r.expectEnd();
  auto trim = prompt.find_first_not_of(" \t");
  if (trim == std::string::npos) throw RpcError(ErrorCode::BAD_REQUEST, "empty prompt");
  const bool summarize = prompt.compare(trim, 10, "/summarize") == 0;
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");
  Who w = who(c);

  LlmRequest req;
  req.system_instruction = "You are a helpful assistant in a class chat. Be concise.";
  req.prompt = summarize ? "Summarize the conversation." : prompt;
  std::string scope = summarize ? "summary" : "ask";
  {
    std::shared_lock<std::shared_mutex> glk(g->mu);
    // Authorization first (confused-deputy prevention): the bot acts with the
    // REQUESTER's rights. Summaries need READ; a public answer needs WRITE.
    authorize(c, *g, summarize ? rpc::READ : (rpc::READ | rpc::WRITE), summarize ? "summarize" : "ask_bot");
    if (!g->members.count(c.id)) throw RpcError(ErrorCode::NOT_MEMBER, "join the group first");
    if (summarize) {
      // Context isolation: only THIS group's history, newest kept, capped.
      auto hist = g->history.snapshot();
      // Privacy: the third-party model never sees real usernames (or IPs, ids,
      // tokens). Senders become stable per-summary pseudonyms: "User A", ...
      std::unordered_map<std::string, std::string> alias;
      auto pseudonym = [&alias](const std::string& name) -> const std::string& {
        if (name == "bot") return name;
        auto it = alias.find(name);
        if (it != alias.end()) return it->second;
        size_t n = alias.size();
        std::string a = "User ";
        if (n < 26) a += static_cast<char>('A' + n);
        else a += std::to_string(n + 1);
        return alias.emplace(name, a).first->second;
      };
      for (auto& m : hist) pseudonym(m.sender_name);  // oldest speaker = User A
      std::vector<std::string> lines;
      size_t used = 0;
      for (auto it = hist.rbegin(); it != hist.rend(); ++it) {
        std::string line = "[" + hhmm(it->timestamp_ms) + "] " + pseudonym(it->sender_name) + ": " + log::sanitize(it->text, 500) + "\n";
        if (used + line.size() > cfg_.summarize_char_budget) break;
        used += line.size();
        lines.push_back(std::move(line));
      }
      for (auto it = lines.rbegin(); it != lines.rend(); ++it) req.context += *it;
      scope += ":" + std::to_string(hist.empty() ? 0 : hist.back().msg_id);  // new messages => new summary
      if (req.context.empty()) req.context = "(no messages yet)\n";
    }
  }
  enforce_rate_limit(c, summarize ? "Summarize" : "AskBot");

  const uint64_t msg_id = next_msg_id_.fetch_add(1);
  const std::string key = bot_cache_key(gid, scope, req.prompt);
  std::weak_ptr<Connection> asker = find_conn(c);
  auto deliver = [this, gid, msg_id, summarize, asker, asker_name = w.name](const std::string& answer) {
    if (summarize) {
      rpc::ChatMessage m{msg_id, now_ms(), gid, 0, "bot", answer};
      Writer pw;
      rpc::put(pw, m);
      push_to({asker}, rpc::PUSH_BOT_PRIVATE, pw.bytes());  // only the requester sees it
    } else {
      post_bot_answer(gid, msg_id, "@" + asker_name + " " + answer);
    }
  };

  if (auto hit = bot_cache_.get(key)) {
    audit_->event("bot_cache_hit", w.uid, w.ip, "group=" + std::to_string(gid));
    deliver(*hit);
  } else {
    bool queued = sched_.submit_q1(rpc::ASK_BOT, w.uid, [this, req, key, deliver, uid = w.uid] {
      std::string answer;
      try {
        answer = clean_llm_output(llm_->complete(req));  // model output is untrusted text
        bot_cache_.put(key, answer);
      } catch (const std::exception& e) {
        answer = "(assistant unavailable right now)";  // fail closed; chat unaffected
        audit_->event("bot_error", uid, "-", e.what());
      }
      deliver(answer);
    });
    if (!queued) {
      audit_->event("bot_busy", w.uid, w.ip, "LLM queue full");
      throw RpcError(ErrorCode::BUSY, "assistant is busy; try again shortly");
    }
  }
  Writer out;
  out.putU64(msg_id);
  return out.take();
}

void Server::post_bot_answer(uint32_t gid, uint64_t msg_id, const std::string& text) {
  auto g = find_group(gid);
  if (!g) return;
  rpc::ChatMessage m{msg_id, now_ms(), gid, 0, "bot", text.substr(0, rpc::MAX_TEXT_LEN)};
  std::vector<std::weak_ptr<Connection>> targets;
  {
    std::unique_lock<std::shared_mutex> glk(g->mu);
    g->history.push(m);
    history_cache_.invalidate(gid);
    for (auto& [id, wk] : g->members) targets.push_back(wk);
  }
  Writer pw;
  rpc::put(pw, m);
  push_to(targets, rpc::PUSH_NEW_MESSAGE, pw.bytes());
}

// ---------------- persistence ----------------
// state.bin: groups, roles, history, user ids. Written to a temp file with
// mode 0600, fsync'd, then rename()d over the old file (atomic replace).

void Server::save_state() {
  if (cfg_.data_dir.empty()) return;
  Writer w;
  w.putU32(0x53435354).putU32(1);  // "SCST" v1
  {
    std::shared_lock<std::shared_mutex> l1(sessions_mu_);
    w.putU32(next_user_id_).putU32(static_cast<uint32_t>(user_ids_.size()));
    for (auto& [name, id] : user_ids_) w.putString(name).putU32(id);
  }
  {
    std::shared_lock<std::shared_mutex> l2(groups_mu_);
    w.putU32(next_group_id_).putU64(next_msg_id_.load()).putU32(static_cast<uint32_t>(groups_.size()));
    for (auto& [id, g] : groups_) {
      std::shared_lock<std::shared_mutex> l3(g->mu);
      w.putU32(g->id).putString(g->name).putU32(static_cast<uint32_t>(g->roles.size()));
      for (auto& [uid, role] : g->roles) w.putU32(uid).putU8(static_cast<uint8_t>(role));
      w.putVector(g->history.snapshot(), [](Writer& ww, const rpc::ChatMessage& m) { rpc::put(ww, m); });
    }
  }
  std::string path = cfg_.data_dir + "/state.bin", tmp = path + ".tmp";
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) {
    LOG_ERROR("persist: cannot write " << tmp << ": " << strerror(errno));
    return;
  }
  const auto& b = w.bytes();
  bool ok = ::write(fd, b.data(), b.size()) == static_cast<ssize_t>(b.size()) && ::fsync(fd) == 0;
  ::close(fd);
  if (ok && ::rename(tmp.c_str(), path.c_str()) == 0) LOG_INFO("persist: saved state to " << path << " (" << b.size() << " bytes)");
  else LOG_ERROR("persist: save failed");
}

void Server::load_state() {
  if (cfg_.data_dir.empty()) return;
  ::mkdir(cfg_.data_dir.c_str(), 0700);
  std::string path = cfg_.data_dir + "/state.bin";
  std::ifstream in(path, std::ios::binary);
  if (!in) return;
  std::vector<uint8_t> b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  try {
    Reader r(b);
    if (r.getU32() != 0x53435354 || r.getU32() != 1) throw MarshalError("bad header");
    next_user_id_ = r.getU32();
    for (uint32_t n = r.getU32(), i = 0; i < n; ++i) {
      std::string name = r.getString(rpc::MAX_NAME_LEN);
      user_ids_[name] = r.getU32();
    }
    next_group_id_ = r.getU32();
    next_msg_id_ = r.getU64();
    for (uint32_t n = r.getU32(), i = 0; i < n; ++i) {
      uint32_t id = r.getU32();
      auto g = std::make_shared<Group>(id, r.getString(rpc::MAX_NAME_LEN), cfg_.history_len);
      for (uint32_t k = r.getU32(), j = 0; j < k; ++j) {
        uint32_t uid = r.getU32();
        g->roles[uid] = static_cast<Role>(std::min<uint8_t>(r.getU8(), 4));
      }
      for (auto& m : r.getVector<rpc::ChatMessage>([](Reader& rr) { return rpc::getChatMessage(rr); }))
        g->history.push(m);
      group_names_[g->name] = id;
      groups_[id] = g;
    }
    LOG_INFO("persist: restored " << groups_.size() << " groups from " << path);
  } catch (const std::exception& e) {
    LOG_ERROR("persist: ignoring corrupt " << path << ": " << e.what());
  }
}

}  // namespace chat
