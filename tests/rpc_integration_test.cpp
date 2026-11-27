// End-to-end tests against a real in-process server on an ephemeral port.
// Covers Checkpoint 1: multi-client, multi-group chat over the custom RPC,
// retry + duplicate suppression, malformed-input handling, local vs network
// RPC latency.
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <memory>
#include <mutex>
#include <thread>

#include "chat/chat_client.h"
#include "chat/logger.h"
#include "chat/net.h"
#include "chat/server.h"
#include "test_util.h"

using namespace chat;
using namespace std::chrono;

namespace {

// Collects PUSHes on the client's receiver thread; tests wait on it.
struct Inbox {
  std::mutex mu;
  std::condition_variable cv;
  std::vector<rpc::ChatMessage> msgs;
  std::vector<rpc::MemberEvent> events;

  void attach(ChatClient& c) {
    c.onMessage([this](const rpc::ChatMessage& m) {
      std::lock_guard<std::mutex> lk(mu);
      msgs.push_back(m);
      cv.notify_all();
    });
    c.onMemberEvent([this](const rpc::MemberEvent& e) {
      std::lock_guard<std::mutex> lk(mu);
      events.push_back(e);
      cv.notify_all();
    });
  }
  bool wait_msgs(size_t n, milliseconds to = milliseconds(3000)) {
    std::unique_lock<std::mutex> lk(mu);
    return cv.wait_for(lk, to, [&] { return msgs.size() >= n; });
  }
  bool wait_events(size_t n, milliseconds to = milliseconds(3000)) {
    std::unique_lock<std::mutex> lk(mu);
    return cv.wait_for(lk, to, [&] { return events.size() >= n; });
  }
};

std::unique_ptr<Server> start_server(ServerConfig cfg = {}) {
  cfg.port = 0;
  auto s = std::make_unique<Server>(cfg);
  s->start();
  return s;
}

std::unique_ptr<ChatClient> client(Server& s, const std::string& user, RetryPolicy p = {}) {
  auto c = std::make_unique<ChatClient>();
  c->rpc().set_retry_policy(p);
  c->connect("127.0.0.1", s.port());
  c->login(user, "pw");
  return c;
}

rpc::ErrorCode code_of(const std::function<void()>& f) {
  try {
    f();
  } catch (const rpc::RpcError& e) {
    return e.code;
  }
  return rpc::ErrorCode::OK;
}

double pct(std::vector<double> v, double p) {
  std::sort(v.begin(), v.end());
  return v[static_cast<size_t>(p * (v.size() - 1))];
}

}  // namespace

TEST("two clients chat across two groups (broadcast, sender id, timestamp, group id)") {
  auto s = start_server();
  Inbox ia, ib;
  auto a = client(*s, "alice");
  auto b = client(*s, "bob");
  ia.attach(*a);
  ib.attach(*b);

  uint32_t g1 = a->createGroup("os-class"), g2 = a->createGroup("random");
  CHECK(g1 != g2);
  a->joinGroup(g1);
  a->joinGroup(g2);
  b->joinGroup(g1);
  b->joinGroup(g2);
  CHECK(ia.wait_events(2));  // alice saw bob join both

  auto r1 = a->sendMessage(g1, "hello os-class");
  auto r2 = b->sendMessage(g2, "hello random");
  CHECK(ib.wait_msgs(1) && ia.wait_msgs(1));
  {
    std::lock_guard<std::mutex> lk(ib.mu);
    CHECK(ib.msgs[0].text == "hello os-class" && ib.msgs[0].group_id == g1 && ib.msgs[0].sender_name == "alice");
    CHECK(ib.msgs[0].msg_id == r1.msg_id && ib.msgs[0].timestamp_ms == r1.timestamp_ms && r1.timestamp_ms > 0);
  }
  {
    std::lock_guard<std::mutex> lk(ia.mu);
    CHECK(ia.msgs[0].text == "hello random" && ia.msgs[0].group_id == g2 && ia.msgs[0].msg_id == r2.msg_id);
  }
  auto groups = a->listGroups();
  CHECK(groups.size() == 2 && groups[0].member_count == 2 && groups[1].member_count == 2);
}

TEST("history: fixed-size circular buffer replayed on join, oldest dropped") {
  ServerConfig cfg;
  cfg.history_len = 5;
  auto s = start_server(cfg);
  auto a = client(*s, "alice");
  uint32_t g = a->createGroup("hist");
  a->joinGroup(g);
  for (int i = 0; i < 8; ++i) a->sendMessage(g, "m" + std::to_string(i));
  auto late = client(*s, "latecomer");
  auto hist = late->joinGroup(g);
  CHECK(hist.size() == 5);
  CHECK(hist.front().text == "m3" && hist.back().text == "m7");  // oldest -> newest
  for (size_t i = 1; i < hist.size(); ++i) CHECK(hist[i].msg_id > hist[i - 1].msg_id);
}

TEST("leave group: member event pushed, further sends rejected") {
  auto s = start_server();
  Inbox ia;
  auto a = client(*s, "alice");
  auto b = client(*s, "bob");
  ia.attach(*a);
  uint32_t g = a->createGroup("g");
  a->joinGroup(g);
  b->joinGroup(g);
  b->leaveGroup(g);
  CHECK(ia.wait_events(2));
  {
    std::lock_guard<std::mutex> lk(ia.mu);
    CHECK(ia.events[1].username == "bob" && ia.events[1].joined == 0);
  }
  CHECK(code_of([&] { b->sendMessage(g, "x"); }) == rpc::ErrorCode::NOT_MEMBER);
  CHECK(code_of([&] { b->leaveGroup(g); }) == rpc::ErrorCode::NOT_MEMBER);
}

TEST("error paths: auth required, unknown proc, not found, dup names, AskBot stub") {
  auto s = start_server();
  ChatClient anon;
  anon.connect("127.0.0.1", s->port());
  CHECK(code_of([&] { anon.listGroups(); }) == rpc::ErrorCode::NOT_AUTHENTICATED);
  CHECK(code_of([&] { anon.rpc().call(999, {}); }) == rpc::ErrorCode::UNKNOWN_PROC);
  CHECK(code_of([&] { anon.login("bad name!", "pw"); }) == rpc::ErrorCode::BAD_REQUEST);
  auto a = client(*s, "alice");
  CHECK(code_of([&] { client(*s, "alice"); }) == rpc::ErrorCode::ALREADY_EXISTS);
  CHECK(code_of([&] { a->joinGroup(12345); }) == rpc::ErrorCode::NOT_FOUND);
  a->createGroup("dup");
  CHECK(code_of([&] { a->createGroup("dup"); }) == rpc::ErrorCode::ALREADY_EXISTS);
  CHECK(code_of([&] { a->askBot(1, "hi"); }) == rpc::ErrorCode::NOT_IMPLEMENTED);
  // Garbage args to a known proc: unmarshal fails -> BAD_REQUEST, server survives.
  CHECK(code_of([&] { a->rpc().call(rpc::SEND_MESSAGE, {0x00, 0x01}); }) == rpc::ErrorCode::BAD_REQUEST);
  CHECK(a->listGroups().size() == 1);
}

TEST("RETRY + DEDUP: dropped SendMessage response is retried, message posted exactly once") {
  ServerConfig cfg;
  cfg.test_drop_proc = rpc::SEND_MESSAGE;
  cfg.test_drop_count = 1;  // the first SendMessage reply is "lost"
  auto s = start_server(cfg);
  RetryPolicy fast{milliseconds(300), 3, milliseconds(50)};
  auto a = client(*s, "alice", fast);
  uint32_t g = a->createGroup("dedup");
  a->joinGroup(g);

  auto t0 = steady_clock::now();
  auto r = a->sendMessage(g, "exactly once please");
  auto ms = duration_cast<milliseconds>(steady_clock::now() - t0).count();

  CHECK(a->rpc().retries() == 1);                         // client did retry
  CHECK(s->handler_executions(rpc::SEND_MESSAGE) == 1);   // handler ran ONCE
  CHECK(s->dedup_hits() >= 1);                            // retry served from the table
  auto hist = client(*s, "observer")->joinGroup(g);
  CHECK(hist.size() == 1);                                // no duplicate message
  CHECK(hist[0].msg_id == r.msg_id);                      // retry got the ORIGINAL result
  std::printf("    -> retry completed in %lld ms; handler executions=1; history size=%zu\n",
              static_cast<long long>(ms), hist.size());
}

TEST("CONTROL: same lost response WITHOUT dedup posts the message twice") {
  ServerConfig cfg;
  cfg.enable_dedup = false;
  cfg.test_drop_proc = rpc::SEND_MESSAGE;
  cfg.test_drop_count = 1;
  auto s = start_server(cfg);
  auto a = client(*s, "alice", RetryPolicy{milliseconds(300), 3, milliseconds(50)});
  uint32_t g = a->createGroup("nodedup");
  a->joinGroup(g);
  a->sendMessage(g, "oops");
  auto hist = client(*s, "observer")->joinGroup(g);
  CHECK(s->handler_executions(rpc::SEND_MESSAGE) == 2);
  CHECK(hist.size() == 2);  // the at-least-once bug dedup prevents
  std::printf("    -> without dedup: handler executions=2, history size=%zu (duplicate)\n", hist.size());
}

TEST("timeout: all retries exhausted -> TIMEOUT error, bounded wait") {
  ServerConfig cfg;
  cfg.test_drop_proc = rpc::LIST_GROUPS;
  cfg.test_drop_count = 1;  // drop first reply; retries are dedup-replays so they succeed...
  auto s = start_server(cfg);
  auto a = client(*s, "alice", RetryPolicy{milliseconds(150), 0, milliseconds(10)});  // ...unless no retries allowed
  auto t0 = steady_clock::now();
  CHECK(code_of([&] { a->listGroups(); }) == rpc::ErrorCode::TIMEOUT);
  CHECK(steady_clock::now() - t0 < milliseconds(1000));
  CHECK(a->listGroups().size() == 0);  // connection still usable afterwards
}

TEST("malformed input on a raw socket: bad magic / oversized -> connection dropped, server lives") {
  auto s = start_server();
  for (int variant = 0; variant < 2; ++variant) {
    int fd = net::connect_tcp("127.0.0.1", s->port());
    if (variant == 0) {
      const char http[] = "GET / HTTP/1.1\r\n\r\n";
      net::send_all(fd, http, sizeof http - 1);
    } else {
      proto::Frame f;
      f.header.proc_id = 1;
      auto b = proto::encode_frame(f);
      b[16] = 0x7F; b[17] = 0xFF; b[18] = 0xFF; b[19] = 0xFF;  // 2 GB claim
      net::send_all(fd, b.data(), proto::HEADER_SIZE);
    }
    char c;
    timeval tv{2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    CHECK(::recv(fd, &c, 1, 0) == 0);  // orderly close by server
    ::close(fd);
  }
  auto a = client(*s, "still-works");
  CHECK(a->listGroups().empty());
}

TEST("fragmented request on a raw socket (1 byte per send) is reassembled") {
  auto s = start_server();
  int fd = net::connect_tcp("127.0.0.1", s->port());
  Writer w;
  w.putString("slowpoke").putString("pw");
  proto::Frame f;
  f.header.type = proto::MsgType::REQUEST;
  f.header.request_id = 1;
  f.header.proc_id = rpc::LOGIN;
  f.payload = w.take();
  auto b = proto::encode_frame(f);
  for (uint8_t byte : b) {
    net::send_all(fd, &byte, 1);
    std::this_thread::sleep_for(microseconds(300));
  }
  proto::Frame resp;
  proto::ParseStatus err;
  CHECK(net::read_frame(fd, resp, err));
  CHECK(resp.header.type == proto::MsgType::RESPONSE && resp.header.request_id == 1);
  ::close(fd);
}

TEST("disconnect mid-session: membership cleaned up, others notified") {
  auto s = start_server();
  Inbox ia;
  auto a = client(*s, "alice");
  ia.attach(*a);
  uint32_t g = a->createGroup("g");
  a->joinGroup(g);
  {
    auto b = client(*s, "bob");
    b->joinGroup(g);
    CHECK(ia.wait_events(1));
  }  // bob's socket closes here
  CHECK(ia.wait_events(2));
  {
    std::lock_guard<std::mutex> lk(ia.mu);
    CHECK(ia.events.back().username == "bob" && ia.events.back().joined == 0);
  }
  CHECK(a->listGroups()[0].member_count == 1);
  auto bob_again = client(*s, "bob");  // username freed
  CHECK(bob_again != nullptr);
}

TEST("stress: 20 clients x 25 messages in one group, every push delivered") {
  ServerConfig cfg;
  cfg.workers = 4;
  auto s = start_server(cfg);
  const int N = 20, M = 25;
  std::vector<std::unique_ptr<Inbox>> boxes;     // declared first => destroyed last,
  std::vector<std::unique_ptr<ChatClient>> cs;  // after clients' receiver threads stop
  uint32_t g = 0;
  for (int i = 0; i < N; ++i) {
    cs.push_back(client(*s, "bot" + std::to_string(i)));
    boxes.push_back(std::make_unique<Inbox>());
    boxes.back()->attach(*cs.back());
    if (i == 0) g = cs[0]->createGroup("stress");
    cs.back()->joinGroup(g);
  }
  auto t0 = steady_clock::now();
  std::vector<std::thread> ts;
  for (int i = 0; i < N; ++i)
    ts.emplace_back([&, i] {
      for (int k = 0; k < M; ++k) cs[i]->sendMessage(g, "bot" + std::to_string(i) + " #" + std::to_string(k));
    });
  for (auto& t : ts) t.join();
  bool all = true;
  for (auto& b : boxes) all &= b->wait_msgs(static_cast<size_t>((N - 1) * M), milliseconds(10000));
  double secs = duration<double>(steady_clock::now() - t0).count();
  CHECK(all);
  CHECK(s->handler_executions(rpc::SEND_MESSAGE) == static_cast<uint64_t>(N * M));
  std::printf("    -> %d messages, %d pushes delivered in %.3f s (%.0f msgs/s)\n", N * M, N * (N - 1) * M, secs,
              N * M / secs);
}

TEST("latency: network (TCP loopback) vs local (Unix domain socket) RPC") {
  ServerConfig cfg;
  cfg.unix_path = "/tmp/securechat_test.sock";
  auto s = start_server(cfg);
  auto measure = [&](ChatClient& c, int n) {
    std::vector<double> us;
    for (int i = 0; i < 200; ++i) c.listGroups();  // warm-up
    for (int i = 0; i < n; ++i) {
      auto t0 = steady_clock::now();
      c.listGroups();
      us.push_back(duration<double, std::micro>(steady_clock::now() - t0).count());
    }
    return us;
  };
  auto tcp = client(*s, "tcpuser");
  ChatClient local;
  local.connect_unix(cfg.unix_path);
  local.login("unixuser", "pw");
  auto a = measure(*tcp, 5000);
  auto b = measure(local, 5000);
  std::printf("    -> ListGroups RPC latency over 5000 calls (microseconds):\n");
  std::printf("       TCP loopback : p50=%6.1f  p95=%6.1f  p99=%6.1f\n", pct(a, .5), pct(a, .95), pct(a, .99));
  std::printf("       Unix socket  : p50=%6.1f  p95=%6.1f  p99=%6.1f\n", pct(b, .5), pct(b, .95), pct(b, .99));
  CHECK(!a.empty() && !b.empty());
}

TEST("graceful shutdown with clients still connected") {
  auto s = start_server();
  auto a = client(*s, "alice");
  auto t0 = steady_clock::now();
  s->request_stop();
  s->wait();
  CHECK(steady_clock::now() - t0 < seconds(3));
  CHECK(code_of([&] { a->listGroups(); }) != rpc::ErrorCode::OK);  // server is gone
}

int main() {
  log::set_level(log::Level::WARN);  // keep test output readable
  return t::run_all();
}
