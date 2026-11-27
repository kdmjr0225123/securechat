// Chat server core.
//
// Thread model (option (b) from Step 1):
//   * 1 I/O thread: poll() over the listen socket, a self-pipe (for shutdown),
//     and every client socket. It only reads bytes, feeds each connection's
//     FrameParser, and enqueues COMPLETE frames as tasks. It never blocks on a
//     single client.
//   * N worker threads (ThreadPool): run the RPC dispatch for one frame,
//     touch shared state under the lock-ordering rule below, and write the
//     response / pushes directly to the socket under that connection's write
//     mutex.
//
// LOCK ORDERING RULE (deadlock prevention — acquire only in this order):
//   L1 sessions_mu_   (session table: username -> connection, user ids)
//   L2 groups_mu_     (group table: id -> Group, name index)
//   L3 Group::mu      (one group at a time; if two are ever needed, ascending id)
//   L4 leaf locks     (Connection::state_mu, Connection::write_mu, DedupTable,
//                      logger) — nothing else is acquired while holding these.
// No socket write happens while holding L1-L3: handlers copy the list of
// recipients under the lock, release it, then send.
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "chat/protocol.h"
#include "chat/rpc.h"
#include "chat/rpc_server.h"
#include "chat/ring_buffer.h"
#include "chat/thread_pool.h"

namespace chat {

struct ServerConfig {
  uint16_t port = 9000;          // 0 = ephemeral (tests)
  std::string unix_path;         // if set, ALSO serve the same RPCs on a Unix
                                 // domain socket (Step 3f local-RPC contrast)
  size_t workers = 4;
  size_t history_len = 50;
  bool enable_dedup = true;      // false only to demonstrate the duplicate bug
  size_t dedup_capacity = 4096;
  int dedup_ttl_s = 60;
  // Fault-injection test hook: drop the first N responses to proc `drop_proc`
  // AFTER the handler has executed (simulates a lost reply).
  uint16_t test_drop_proc = 0;
  int test_drop_count = 0;
};

// One per TCP connection. The Session fields from the spec (fd, userId,
// currentGroup) live here.
struct Connection {
  explicit Connection(int fd, uint64_t id, std::string peer) : fd(fd), id(id), peer(std::move(peer)) {}
  ~Connection();  // closes fd — only when the last shared_ptr goes away, so a
                  // worker can never write to a recycled fd number.

  bool send(proto::Frame& f);  // assigns seq_num, thread-safe

  const int fd;
  const uint64_t id;
  const std::string peer;
  std::atomic<bool> closed{false};
  proto::FrameParser parser;   // touched only by the I/O thread

  std::mutex write_mu;         // L4
  uint32_t send_seq = 0;       // guarded by write_mu

  std::mutex state_mu;         // L4: session state below
  bool logged_in = false;
  uint32_t user_id = 0;
  std::string username;
  std::string token;
  uint32_t current_group = 0;
  std::set<uint32_t> joined;   // mirror of Group::members, for cleanup
};

struct Group {
  Group(uint32_t id, std::string name, size_t hist) : id(id), name(std::move(name)), history(hist) {}
  const uint32_t id;
  const std::string name;
  mutable std::shared_mutex mu;  // L3: readers = history fetch/list; writers = post/join/leave
  std::unordered_map<uint64_t, std::weak_ptr<Connection>> members;  // conn id -> conn
  RingBuffer<rpc::ChatMessage> history;
};

class Server {
 public:
  explicit Server(ServerConfig cfg);
  ~Server();

  void start();        // bind + spawn I/O thread; returns immediately
  void request_stop(); // async-signal-safe (write to self-pipe)
  void wait();         // join I/O thread, drain pool, close everything
  uint16_t port() const { return port_; }

  // stats (tests / benchmarks)
  uint64_t dedup_hits() const { return dedup_.hits(); }
  uint64_t handler_executions(uint16_t proc) const;
  size_t connection_count() const;

 private:
  using ConnPtr = std::shared_ptr<Connection>;

  void io_loop();
  void accept_new(int lfd);
  void on_readable(const ConnPtr& c);
  void close_connection(const ConnPtr& c, const char* why);
  void cleanup_session(const ConnPtr& c);
  void handle_frame(const ConnPtr& c, proto::Frame f);
  void register_handlers();

  // handlers
  std::vector<uint8_t> h_login(Connection& c, Reader& r);
  std::vector<uint8_t> h_list_groups(Connection& c, Reader& r);
  std::vector<uint8_t> h_create_group(Connection& c, Reader& r);
  std::vector<uint8_t> h_join_group(Connection& c, Reader& r);
  std::vector<uint8_t> h_send_message(Connection& c, Reader& r);
  std::vector<uint8_t> h_leave_group(Connection& c, Reader& r);
  std::vector<uint8_t> h_ask_bot(Connection& c, Reader& r);

  std::shared_ptr<Group> find_group(uint32_t gid);
  void push_to(const std::vector<std::weak_ptr<Connection>>& targets, uint16_t push_proc,
               const std::vector<uint8_t>& payload);
  void require_login(Connection& c);

  ServerConfig cfg_;
  int listen_fd_ = -1;
  int unix_fd_ = -1;
  int wake_pipe_[2] = {-1, -1};
  uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  std::thread io_thread_;
  ThreadPool pool_;
  Dispatcher<Connection> dispatcher_;
  DedupTable dedup_;
  std::atomic<int> drop_remaining_;

  // connection map: owned by the I/O thread; mutex only for stats readers.
  mutable std::mutex conns_mu_;
  std::unordered_map<int, ConnPtr> conns_;
  std::atomic<uint64_t> next_conn_id_{1};

  // L1: session table
  std::shared_mutex sessions_mu_;
  std::unordered_map<std::string, uint64_t> active_users_;  // username -> conn id
  std::unordered_map<std::string, uint32_t> user_ids_;      // stable per username
  uint32_t next_user_id_ = 1;

  // L2: group table
  std::shared_mutex groups_mu_;
  std::unordered_map<uint32_t, std::shared_ptr<Group>> groups_;
  std::unordered_map<std::string, uint32_t> group_names_;
  uint32_t next_group_id_ = 1;

  std::atomic<uint64_t> next_msg_id_{1};
  std::atomic<uint64_t> exec_count_[8] = {};
};

}  // namespace chat
