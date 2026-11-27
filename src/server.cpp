#include "chat/server.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <stdexcept>

#include "chat/logger.h"
#include "chat/net.h"

namespace chat {

using proto::Frame;
using proto::MsgType;
using rpc::ErrorCode;
using rpc::RpcError;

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

std::string random_token() {
  // 32 random bytes from the kernel CSPRNG. Step 4 switches to libsodium
  // randombytes_buf and adds expiry; the wire format does not change.
  std::string t(32, '\0');
  size_t got = 0;
  while (got < t.size()) {
    ssize_t r = getrandom(&t[got], t.size() - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      throw std::runtime_error("getrandom failed");
    }
    got += static_cast<size_t>(r);
  }
  return t;
}

}  // namespace

// ---------------- Connection ----------------

Connection::~Connection() {
  if (fd >= 0) ::close(fd);
}

bool Connection::send(Frame& f) {
  if (closed.load()) return false;
  std::lock_guard<std::mutex> lk(write_mu);
  f.header.seq_num = ++send_seq;
  auto bytes = proto::encode_frame(f);
  return net::send_all(fd, bytes.data(), bytes.size());
}

// ---------------- Server lifecycle ----------------

Server::Server(ServerConfig cfg)
    : cfg_(std::move(cfg)),
      pool_(cfg_.workers),
      dedup_(cfg_.dedup_capacity, std::chrono::seconds(cfg_.dedup_ttl_s)),
      drop_remaining_(cfg_.test_drop_count) {
  register_handlers();
}

Server::~Server() {
  request_stop();
  wait();
}

void Server::start() {
  listen_fd_ = net::listen_tcp(cfg_.port);
  port_ = net::local_port(listen_fd_);
  if (!cfg_.unix_path.empty()) unix_fd_ = net::listen_unix(cfg_.unix_path);
  if (::pipe2(wake_pipe_, O_CLOEXEC | O_NONBLOCK) < 0) throw std::runtime_error("pipe2 failed");
  io_thread_ = std::thread([this] { io_loop(); });
  LOG_INFO("server listening on tcp port " << port_
           << (cfg_.unix_path.empty() ? "" : " and unix:" + cfg_.unix_path) << " with " << cfg_.workers
           << " workers");
}

void Server::request_stop() {
  // Async-signal-safe: only an atomic store and write(2).
  stopping_.store(true);
  if (wake_pipe_[1] >= 0) {
    char b = 1;
    ssize_t ignored = ::write(wake_pipe_[1], &b, 1);
    (void)ignored;
  }
}

void Server::wait() {
  if (io_thread_.joinable()) io_thread_.join();
  pool_.shutdown();  // drain in-flight tasks, join workers
  {
    std::lock_guard<std::mutex> lk(conns_mu_);
    for (auto& [fd, c] : conns_) {
      c->closed = true;
      ::shutdown(fd, SHUT_RDWR);
    }
    conns_.clear();
  }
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

uint64_t Server::handler_executions(uint16_t proc) const {
  return proc < 8 ? exec_count_[proc].load() : 0;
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
    pfds.push_back({unix_fd_, POLLIN, 0});  // fd -1 is ignored by poll()
    {
      std::lock_guard<std::mutex> lk(conns_mu_);
      for (auto& [fd, c] : conns_) {
        pfds.push_back({fd, POLLIN, 0});
        order.push_back(c);
      }
    }
    int n = ::poll(pfds.data(), pfds.size(), 1000);
    if (n < 0) {
      if (errno == EINTR) continue;  // SIGINT arrives here; loop re-checks stopping_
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
    for (size_t i = 0; i < order.size(); ++i) {
      short re = pfds[i + 3].revents;
      if (re & (POLLIN | POLLHUP | POLLERR)) on_readable(order[i]);
    }
  }
  LOG_INFO("I/O thread exiting (shutdown requested)");
}

void Server::accept_new(int lfd) {
  int fd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
  if (fd < 0) return;
  // Bound how long a worker can block writing to a client that stopped reading.
  timeval tv{5, 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  std::string peer = (lfd == unix_fd_) ? "unix" : "tcp";
  auto c = std::make_shared<Connection>(fd, next_conn_id_.fetch_add(1), peer + "#" + std::to_string(fd));
  {
    std::lock_guard<std::mutex> lk(conns_mu_);
    conns_[fd] = c;
  }
  LOG_INFO("accepted connection id=" << c->id << " (" << c->peer << ")");
}

void Server::on_readable(const ConnPtr& c) {
  uint8_t buf[16 * 1024];
  ssize_t r = ::recv(c->fd, buf, sizeof buf, MSG_DONTWAIT);
  if (r == 0) return close_connection(c, "peer closed");
  if (r < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
    return close_connection(c, "recv error");
  }
  c->parser.feed(buf, static_cast<size_t>(r));
  for (;;) {
    Frame f;
    auto st = c->parser.next(f);
    if (st == proto::ParseStatus::NEED_MORE) break;
    if (st != proto::ParseStatus::OK) {
      LOG_WARN("conn " << c->id << ": rejecting malformed frame (" << proto::to_string(st) << ")");
      return close_connection(c, proto::to_string(st));
    }
    // Hand the complete frame to the worker pool; the I/O thread never runs handlers.
    ConnPtr keep = c;
    if (!pool_.submit([this, keep, fr = std::move(f)]() mutable { handle_frame(keep, std::move(fr)); })) return;
  }
}

void Server::close_connection(const ConnPtr& c, const char* why) {
  if (c->closed.exchange(true)) return;
  ::shutdown(c->fd, SHUT_RDWR);
  {
    std::lock_guard<std::mutex> lk(conns_mu_);
    conns_.erase(c->fd);
  }
  LOG_INFO("closed connection id=" << c->id << " (" << why << ")");
  ConnPtr keep = c;
  if (!pool_.submit([this, keep] { cleanup_session(keep); })) cleanup_session(c);
}

void Server::cleanup_session(const ConnPtr& c) {
  // closed is already true, so a racing JoinGroup will refuse to add c (see h_join_group).
  std::set<uint32_t> joined;
  std::string username;
  bool was_logged_in;
  {
    std::lock_guard<std::mutex> lk(c->state_mu);
    joined = c->joined;
    username = c->username;
    was_logged_in = c->logged_in;
    c->joined.clear();
  }
  if (was_logged_in) {
    std::unique_lock<std::shared_mutex> lk(sessions_mu_);  // L1
    auto it = active_users_.find(username);
    if (it != active_users_.end() && it->second == c->id) active_users_.erase(it);
  }
  for (uint32_t gid : joined) {
    auto g = find_group(gid);  // L2 (shared), released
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
}

// ---------------- RPC dispatch (worker threads) ----------------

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

  // At-most-once: (session, request_id) seen before?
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

  if (f.header.proc_id < 8) exec_count_[f.header.proc_id]++;
  Frame resp = dispatcher_.dispatch(*c, f);
  if (cfg_.enable_dedup) dedup_.complete(key, resp);

  if (cfg_.test_drop_proc && f.header.proc_id == cfg_.test_drop_proc) {
    int left = drop_remaining_.load();
    while (left > 0 && !drop_remaining_.compare_exchange_weak(left, left - 1)) {
    }
    if (left > 0) {
      LOG_WARN("TEST HOOK: dropping response to " << rpc::proc_name(f.header.proc_id)
               << " req_id=" << f.header.request_id << " (handler already executed)");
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
}

void Server::require_login(Connection& c) {
  std::lock_guard<std::mutex> lk(c.state_mu);
  if (!c.logged_in) throw RpcError(ErrorCode::NOT_AUTHENTICATED, "login required");
}

std::shared_ptr<Group> Server::find_group(uint32_t gid) {
  std::shared_lock<std::shared_mutex> lk(groups_mu_);  // L2 read
  auto it = groups_.find(gid);
  return it == groups_.end() ? nullptr : it->second;
}

void Server::push_to(const std::vector<std::weak_ptr<Connection>>& targets, uint16_t push_proc,
                     const std::vector<uint8_t>& payload) {
  // Called with NO L1-L3 locks held.
  for (auto& w : targets) {
    auto t = w.lock();
    if (!t || t->closed) continue;
    Frame p;
    p.header.type = MsgType::PUSH;
    p.header.request_id = 0;
    p.header.proc_id = push_proc;
    p.payload = payload;
    t->send(p);
  }
}

// ---------------- handlers ----------------

std::vector<uint8_t> Server::h_login(Connection& c, Reader& r) {
  std::string user = r.getString(rpc::MAX_NAME_LEN);
  std::string cred = r.getString(256);
  r.expectEnd();
  if (!valid_name(user)) throw RpcError(ErrorCode::BAD_REQUEST, "username must be 1-32 chars [A-Za-z0-9_.-]");
  // Week 1: any non-empty credential is accepted. Step 4a replaces this with
  // an Argon2id (crypto_pwhash_str_verify) check against the user database.
  if (cred.empty()) throw RpcError(ErrorCode::NOT_AUTHENTICATED, "empty credential");
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    if (c.logged_in) throw RpcError(ErrorCode::BAD_REQUEST, "already logged in on this connection");
  }
  uint32_t uid;
  {
    std::unique_lock<std::shared_mutex> lk(sessions_mu_);  // L1
    if (active_users_.count(user)) throw RpcError(ErrorCode::ALREADY_EXISTS, "user already logged in");
    auto it = user_ids_.find(user);
    uid = (it != user_ids_.end()) ? it->second : (user_ids_[user] = next_user_id_++);
    active_users_[user] = c.id;
  }
  std::string token = random_token();
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.logged_in = true;
    c.user_id = uid;
    c.username = user;
    c.token = token;
  }
  LOG_INFO("login ok user=" << log::sanitize(user) << " uid=" << uid << " conn=" << c.id);
  Writer w;
  w.putString(token).putU32(uid);
  return w.take();
}

std::vector<uint8_t> Server::h_list_groups(Connection& c, Reader& r) {
  require_login(c);
  r.expectEnd();
  std::vector<rpc::GroupInfo> out;
  {
    std::shared_lock<std::shared_mutex> lk(groups_mu_);  // L2 read
    for (auto& [id, g] : groups_) {
      std::shared_lock<std::shared_mutex> glk(g->mu);  // L3 read (L2 -> L3 respects order)
      out.push_back({g->id, g->name, static_cast<uint32_t>(g->members.size())});
    }
  }
  std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return a.id < b.id; });
  Writer w;
  w.putVector(out, [](Writer& ww, const rpc::GroupInfo& g) { rpc::put(ww, g); });
  return w.take();
}

std::vector<uint8_t> Server::h_create_group(Connection& c, Reader& r) {
  require_login(c);
  std::string name = r.getString(rpc::MAX_NAME_LEN);
  r.expectEnd();
  if (!valid_name(name)) throw RpcError(ErrorCode::BAD_REQUEST, "group name must be 1-32 chars [A-Za-z0-9_.-]");
  uint32_t gid;
  {
    std::unique_lock<std::shared_mutex> lk(groups_mu_);  // L2 write
    if (group_names_.count(name)) throw RpcError(ErrorCode::ALREADY_EXISTS, "group name taken");
    gid = next_group_id_++;
    groups_[gid] = std::make_shared<Group>(gid, name, cfg_.history_len);
    group_names_[name] = gid;
  }
  LOG_INFO("group created id=" << gid << " name=" << name << " by conn=" << c.id);
  Writer w;
  w.putU32(gid);
  return w.take();
}

std::vector<uint8_t> Server::h_join_group(Connection& c, Reader& r) {
  require_login(c);
  uint32_t gid = r.getU32();
  r.expectEnd();
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");

  std::string username;
  {
    // Record intent BEFORE inserting into the group, so cleanup_session (which
    // sets closed first, then snapshots joined) can never miss this group.
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.joined.insert(gid);
    username = c.username;
  }
  std::shared_ptr<Connection> self;
  {
    std::lock_guard<std::mutex> lk(conns_mu_);
    auto it = conns_.find(c.fd);
    if (it != conns_.end() && it->second.get() == &c) self = it->second;
  }
  if (!self) throw RpcError(ErrorCode::BAD_REQUEST, "connection closing");

  std::vector<rpc::ChatMessage> hist;
  std::vector<std::weak_ptr<Connection>> targets;
  bool newly_joined;
  {
    std::unique_lock<std::shared_mutex> glk(g->mu);  // L3 write
    if (c.closed) throw RpcError(ErrorCode::BAD_REQUEST, "connection closing");
    newly_joined = g->members.emplace(c.id, self).second;
    hist = g->history.snapshot();
    if (newly_joined)
      for (auto& [id, w] : g->members)
        if (id != c.id) targets.push_back(w);
  }
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.current_group = gid;
  }
  if (newly_joined) {
    Writer ev;
    rpc::put(ev, rpc::MemberEvent{gid, username, 1});
    push_to(targets, rpc::PUSH_MEMBER_EVENT, ev.bytes());
  }
  Writer w;
  w.putVector(hist, [](Writer& ww, const rpc::ChatMessage& m) { rpc::put(ww, m); });
  return w.take();
}

std::vector<uint8_t> Server::h_send_message(Connection& c, Reader& r) {
  require_login(c);
  uint32_t gid = r.getU32();
  std::string text = r.getString(rpc::MAX_TEXT_LEN);
  r.expectEnd();
  if (text.empty()) throw RpcError(ErrorCode::BAD_REQUEST, "empty message");
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");

  rpc::ChatMessage m;
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    m.sender_id = c.user_id;
    m.sender_name = c.username;
  }
  m.group_id = gid;
  m.text = std::move(text);

  std::vector<std::weak_ptr<Connection>> targets;
  {
    std::unique_lock<std::shared_mutex> glk(g->mu);  // L3 write: post
    if (!g->members.count(c.id)) throw RpcError(ErrorCode::NOT_MEMBER, "join the group first");
    // id + timestamp assigned under the group lock => history order == id order.
    m.msg_id = next_msg_id_.fetch_add(1);
    m.timestamp_ms = now_ms();
    g->history.push(m);
    for (auto& [id, w] : g->members)
      if (id != c.id) targets.push_back(w);
  }
  Writer pw;
  rpc::put(pw, m);
  push_to(targets, rpc::PUSH_NEW_MESSAGE, pw.bytes());  // broadcast outside the lock

  Writer w;
  w.putU64(m.msg_id).putU64(m.timestamp_ms);
  return w.take();
}

std::vector<uint8_t> Server::h_leave_group(Connection& c, Reader& r) {
  require_login(c);
  uint32_t gid = r.getU32();
  r.expectEnd();
  auto g = find_group(gid);
  if (!g) throw RpcError(ErrorCode::NOT_FOUND, "no such group");
  std::string username;
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    username = c.username;
  }
  std::vector<std::weak_ptr<Connection>> targets;
  {
    std::unique_lock<std::shared_mutex> glk(g->mu);  // L3 write
    if (!g->members.erase(c.id)) throw RpcError(ErrorCode::NOT_MEMBER, "not a member");
    for (auto& [id, w] : g->members) targets.push_back(w);
  }
  {
    std::lock_guard<std::mutex> lk(c.state_mu);
    c.joined.erase(gid);
    if (c.current_group == gid) c.current_group = 0;
  }
  Writer ev;
  rpc::put(ev, rpc::MemberEvent{gid, username, 0});
  push_to(targets, rpc::PUSH_MEMBER_EVENT, ev.bytes());
  Writer w;
  w.putU8(0);
  return w.take();
}

std::vector<uint8_t> Server::h_ask_bot(Connection& c, Reader& r) {
  require_login(c);
  (void)r.getU32();
  (void)r.getString(rpc::MAX_TEXT_LEN);
  r.expectEnd();
  // Interface is fixed now so stubs/dispatch/dedup cover it; the Vertex AI
  // worker pool and mock mode arrive in Steps 6-7.
  throw RpcError(ErrorCode::NOT_IMPLEMENTED, "AskBot arrives in Step 7");
}

}  // namespace chat
