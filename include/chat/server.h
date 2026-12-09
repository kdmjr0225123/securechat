// Chat server core.
//
// Threads:
//   * 1 I/O thread: poll() over listen sockets, a self-pipe, and every client
//     connection. Reads bytes, parses frames, and — because it sees each
//     connection's frames in arrival order — performs the integrity (MAC) and
//     anti-replay (seq_num) checks before anything is scheduled.
//   * 2 handshake threads: TLS handshakes (blocking, bounded by a timeout) so
//     a slow or hostile client can never stall the I/O thread.
//   * Scheduler: Q0 interactive workers (SJF + aging + penalty) and Q1 LLM
//     workers (FCFS, bounded -> BUSY). See scheduler.h.
//
// LOCK ORDERING RULE (deadlock prevention — acquire only in this order):
//   L1 sessions_mu_   (session table: username -> connection, user ids)
//   L2 groups_mu_     (group table: id -> Group, name index)
//   L3 Group::mu      (one group at a time; if two are ever needed, ascending id)
//   L4 leaf locks     (Connection::state_mu, Connection::write_mu, Transport,
//                      DedupTable, caches, rate limiters, lockout, AuditLog
//                      queue, Scheduler, UserStore, logger) — nothing else is
//                      acquired while holding one of these, and no two are nested.
// No socket write happens while holding L1-L3: handlers copy the list of
// recipients under the lock, release it, then send.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "chat/audit.h"
#include "chat/cache.h"
#include "chat/llm.h"
#include "chat/protocol.h"
#include "chat/rate_limit.h"
#include "chat/ring_buffer.h"
#include "chat/rpc.h"
#include "chat/rpc_server.h"
#include "chat/scheduler.h"
#include "chat/security.h"
#include "chat/thread_pool.h"
#include "chat/transport.h"
#include "chat/user_store.h"
#include "chat/vertex.h"

namespace chat {

struct ServerConfig {
  uint16_t port = 9000;          // 0 = ephemeral (tests)
  std::string unix_path;         // also serve RPC on a Unix socket (local tools)
  std::string tls_cert, tls_key; // both set => TLS on TCP; empty => plaintext (capture demo only)
  std::string users_path = "users.db";
  std::string data_dir;          // persistence; empty = off
  std::string log_socket;        // log service; empty = stderr only

  size_t history_len = 50;
  bool enable_dedup = true;
  size_t dedup_capacity = 4096;
  int dedup_ttl_s = 60;

  // security
  int session_ttl_s = 3600;
  double msg_rate = 5, msg_burst = 10;              // per user, SendMessage + AskBot
  double login_fail_ip_burst = 10, login_fail_ip_rate = 0.2;
  int lockout_threshold = 5, lockout_secs = 30;

  // scheduling + bot
  SchedConfig sched;
  std::string llm_backend = "mock";  // "mock" (default, tests/benchmarks) | "vertex" (live)
  VertexConfig vertex;               // live mode: project/location/model from flags or env
  int mock_delay_min_ms = 200, mock_delay_max_ms = 800;
  int mock_timeout_ms = 0;           // >0: mock replies slower than this fail like a timeout
  size_t summarize_char_budget = 4000;

  // caches
  size_t history_cache_cap = 64;
  int history_cache_ttl_ms = 30000;
  size_t bot_cache_cap = 256;
  int bot_cache_ttl_ms = 600000;

  // Fault-injection test hook: drop the first N responses to proc `drop_proc`
  // AFTER the handler has executed (simulates a lost reply).
  uint16_t test_drop_proc = 0;
  int test_drop_count = 0;
};

// One per accepted connection; Session fields from the spec live here.
struct Connection {
  Connection(std::unique_ptr<Transport> t, uint64_t id, std::string peer_ip, bool local)
      : transport(std::move(t)), fd(transport->fd()), id(id), peer_ip(std::move(peer_ip)), local(local) {}

  bool send(proto::Frame& f);  // assigns seq_num, seals with MAC once logged in

  std::unique_ptr<Transport> transport;
  const int fd;
  const uint64_t id;
  const std::string peer_ip;
  const bool local;  // Unix socket
  std::atomic<bool> closed{false};

  // I/O thread only:
  proto::FrameParser parser;
  uint32_t last_seq_in = 0;
  int integrity_failures = 0;

  std::mutex write_mu;      // L4
  uint32_t send_seq = 0;    // guarded by write_mu

  std::mutex state_mu;      // L4: session state below
  bool logged_in = false;
  uint32_t user_id = 0;
  std::string username;
  sec::Token token{};
  std::optional<sec::Key> mac_key;
  std::chrono::steady_clock::time_point expires{};
  uint32_t current_group = 0;
  std::set<uint32_t> joined;  // mirror of Group::members, for cleanup
};

struct Group {
  Group(uint32_t id, std::string name, size_t hist) : id(id), name(std::move(name)), history(hist) {}
  const uint32_t id;
  const std::string name;
  mutable std::shared_mutex mu;  // L3
  std::unordered_map<uint64_t, std::weak_ptr<Connection>> members;  // conn id -> conn
  std::unordered_map<uint32_t, rpc::Role> roles;                    // user id -> role (persists)
  RingBuffer<rpc::ChatMessage> history;
};

class Server {
 public:
  explicit Server(ServerConfig cfg);
  ~Server();

  void start();         // load users/state, bind, spawn threads
  void request_stop();  // async-signal-safe
  void wait();          // join, drain, persist, close
  uint16_t port() const { return port_; }

  // stats
  uint64_t dedup_hits() const { return dedup_.hits(); }
  uint64_t handler_executions(uint16_t proc) const { return proc < 16 ? exec_count_[proc].load() : 0; }
  size_t connection_count() const;
  QueueStats sched_stats(Scheduler::Level l) const { return sched_.stats(l); }
  Scheduler& scheduler() { return sched_; }
  CacheStats history_cache_stats() const { return history_cache_.stats(); }
  CacheStats bot_cache_stats() const { return bot_cache_.stats(); }
  AuditLog& audit() { return *audit_; }
  LlmBackend& llm() { return *llm_; }
  std::string stats_report() const;

 private:
  using ConnPtr = std::shared_ptr<Connection>;
  using HistoryBytes = std::shared_ptr<const std::vector<uint8_t>>;

  void io_loop();
  void accept_new(int lfd);
  void on_readable(const ConnPtr& c);
  bool security_gate(const ConnPtr& c, const proto::Frame& f);
  void reply_error_async(const ConnPtr& c, const proto::Frame& req, rpc::ErrorCode code, const std::string& msg);
  void close_connection(const ConnPtr& c, const char* why);
  void cleanup_session(const ConnPtr& c);
  void handle_frame(const ConnPtr& c, proto::Frame f);
  bool check_token(Connection& c, proto::Frame& f, proto::Frame& err_out);
  void register_handlers();

  // handlers
  std::vector<uint8_t> h_login(Connection& c, Reader& r);
  std::vector<uint8_t> h_list_groups(Connection& c, Reader& r);
  std::vector<uint8_t> h_create_group(Connection& c, Reader& r);
  std::vector<uint8_t> h_join_group(Connection& c, Reader& r);
  std::vector<uint8_t> h_send_message(Connection& c, Reader& r);
  std::vector<uint8_t> h_leave_group(Connection& c, Reader& r);
  std::vector<uint8_t> h_ask_bot(Connection& c, Reader& r);
  std::vector<uint8_t> h_set_role(Connection& c, Reader& r);

  // complete mediation: EVERY group-scoped handler calls this with g.mu held
  void authorize(Connection& c, const Group& g, uint8_t need, const char* op);
  void enforce_rate_limit(Connection& c, const char* op);
  struct Who {
    uint32_t uid;
    std::string name, ip;
  };
  Who who(Connection& c);

  std::shared_ptr<Group> find_group(uint32_t gid);
  ConnPtr find_conn(const Connection& c);
  void push_to(const std::vector<std::weak_ptr<Connection>>& targets, uint16_t push_proc,
               const std::vector<uint8_t>& payload);
  void post_bot_answer(uint32_t gid, uint64_t msg_id, const std::string& text);

  void load_state();
  void save_state();

  ServerConfig cfg_;
  int listen_fd_ = -1;
  int unix_fd_ = -1;
  int wake_pipe_[2] = {-1, -1};
  uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  std::thread io_thread_;
  std::shared_ptr<TlsContext> tls_;
  ThreadPool handshake_pool_;
  Scheduler sched_;
  Dispatcher<Connection> dispatcher_;
  DedupTable dedup_;
  std::atomic<int> drop_remaining_;
  std::unique_ptr<AuditLog> audit_;
  std::shared_ptr<TokenManager> vertex_tokens_;  // live mode only
  std::unique_ptr<LlmBackend> llm_;
  UserStore users_;

  RateLimiter<uint32_t> msg_limiter_;
  RateLimiter<std::string> login_fail_ip_;
  LoginLockout lockout_;
  LruTtlCache<uint32_t, HistoryBytes> history_cache_;
  LruTtlCache<std::string, std::string> bot_cache_;

  mutable std::mutex conns_mu_;
  std::unordered_map<int, ConnPtr> conns_;
  std::atomic<uint64_t> next_conn_id_{1};

  // L1: session table
  std::shared_mutex sessions_mu_;
  std::unordered_map<std::string, std::weak_ptr<Connection>> active_users_;
  std::unordered_map<std::string, uint32_t> user_ids_;  // stable per username (persisted)
  uint32_t next_user_id_ = 1;

  // L2: group table
  std::shared_mutex groups_mu_;
  std::unordered_map<uint32_t, std::shared_ptr<Group>> groups_;
  std::unordered_map<std::string, uint32_t> group_names_;
  uint32_t next_group_id_ = 1;

  std::atomic<uint64_t> next_msg_id_{1};
  std::atomic<uint64_t> exec_count_[16] = {};
};

}  // namespace chat
