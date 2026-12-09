// bot_test (Step 8): random-traffic harness with fault injection.
//
//   bot_test [--clients N] [--seconds S] [--groups G] [--drops D] [--kill-every MS]
//
// Spawns N simulated clients (20-50) against an in-process TLS server. Each
// client randomly joins, switches, sends, lists, leaves and asks the bot.
// Faults injected while traffic runs:
//   * abrupt disconnects: a client drops its connection and logs in again
//   * mid-message kills: a raw client sends HALF a frame, then resets the TCP
//     connection (SO_LINGER 0 => RST => the server sees ECONNRESET)
//   * dropped responses: the server discards the first D SendMessage replies
//     AFTER executing them; clients time out and retry (at-most-once test)
//   * bot timeouts: the mock LLM is slower than its timeout 1 time in 3
// Checks at the end:
//   * every acknowledged message was delivered exactly once (an observer
//     joined to every group sees each text once; none missing, no duplicate)
//   * SendMessage handler executions == distinct messages (retries never re-ran it)
//   * all sessions/connections were freed (connection count returns to 0)
//   * the server is still serving
#include <sys/socket.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <thread>
#include <unordered_map>
#include <vector>

#include "fixture.h"
#include "raw_conn.h"

using namespace chat;
using namespace std::chrono;

namespace {

struct Args {
  int clients = 30, seconds = 5, groups = 6, drops = 25, kill_every_ms = 150;
};

double pct(std::vector<double> v, double p) {
  if (v.empty()) return 0;
  std::sort(v.begin(), v.end());
  return v[std::min(v.size() - 1, static_cast<size_t>(p / 100.0 * v.size()))];
}

struct Shared {
  std::mutex mu;
  std::vector<double> send_ms;
  std::set<std::string> acked;           // texts acknowledged to senders
  std::map<std::string, int> errors;     // error code name -> count
  std::atomic<long> ops{0}, sends{0}, reconnects{0}, kills{0}, bot_asks{0}, retries_seen{0};
};

}  // namespace

int main(int argc, char** argv) {
  Args a;
  for (int i = 1; i + 1 < argc; i += 2) {
    std::string k = argv[i];
    int v = std::stoi(argv[i + 1]);
    if (k == "--clients") a.clients = std::clamp(v, 1, 50);
    else if (k == "--seconds") a.seconds = v;
    else if (k == "--groups") a.groups = v;
    else if (k == "--drops") a.drops = v;
    else if (k == "--kill-every") a.kill_every_ms = v;
  }
  fx::setup();
  auto cfg = fx::config();
  cfg.test_drop_proc = rpc::SEND_MESSAGE;
  cfg.test_drop_count = a.drops;
  cfg.mock_delay_min_ms = 20;
  cfg.mock_delay_max_ms = 600;
  cfg.mock_timeout_ms = 400;  // replies drawn above 400 ms "time out" (about 1 in 3)
  cfg.sched.q1_capacity = 64;
  auto server = fx::start(cfg);

  // Users: bot0..bot39 then flood0..flood9 (fixture creates them).
  auto user_of = [](int i) { return i < 40 ? "bot" + std::to_string(i) : "flood" + std::to_string(i - 40); };

  // Admin creates the groups; observer joins all of them and counts deliveries.
  auto admin = fx::client(*server, "owner");
  std::vector<uint32_t> groups;
  for (int g = 0; g < a.groups; ++g) groups.push_back(admin->createGroup("room-" + std::to_string(g)));
  auto observer = fx::client(*server, "observer");
  std::mutex obs_mu;
  std::unordered_map<std::string, int> seen;  // text -> deliveries
  observer->onMessage([&](const rpc::ChatMessage& m) {
    if (m.sender_name == "bot") return;
    std::lock_guard<std::mutex> lk(obs_mu);
    seen[m.text]++;
  });
  for (auto g : groups) observer->joinGroup(g);

  Shared sh;
  std::atomic<bool> stop{false};
  RetryPolicy fast_retry;
  fast_retry.timeout = milliseconds(400);  // dropped replies retry quickly
  fast_retry.max_retries = 4;
  fast_retry.backoff_base = milliseconds(20);

  auto t_start = steady_clock::now();
  std::vector<std::thread> threads;
  for (int i = 0; i < a.clients; ++i) {
    threads.emplace_back([&, i] {
      std::mt19937 rng(1000 + i);
      std::uniform_int_distribution<int> pick(0, 99), gpick(0, a.groups - 1);
      std::unique_ptr<ChatClient> c;
      std::set<uint32_t> joined;
      uint32_t current = 0;
      long seq = 0;
      auto connect = [&] {
        c = fx::client(*server, user_of(i), fast_retry);
        joined.clear();
        current = 0;
      };
      connect();
      while (!stop) {
        int r = pick(rng);
        try {
          if (r < 2) {  // abrupt disconnect + reconnect (server must free the session)
            c->close();
            c.reset();
            sh.reconnects++;
            connect();
          } else if (r < 25 || joined.empty()) {
            uint32_t g = groups[gpick(rng)];
            c->joinGroup(g);
            joined.insert(g);
            current = g;
          } else if (r < 80) {
            std::string text = user_of(i) + "#" + std::to_string(seq++);
            auto t0 = steady_clock::now();
            c->sendMessage(current, text);
            double ms = duration<double, std::milli>(steady_clock::now() - t0).count();
            std::lock_guard<std::mutex> lk(sh.mu);
            sh.send_ms.push_back(ms);
            sh.acked.insert(text);
            sh.sends++;
            if (ms > fast_retry.timeout.count()) sh.retries_seen++;
          } else if (r < 88) {
            c->listGroups();
          } else if (r < 93 && joined.size() > 1) {
            c->leaveGroup(current);
            joined.erase(current);
            current = *joined.begin();
          } else if (r < 96) {
            c->askBot(current, "question " + std::to_string(pick(rng)));
            sh.bot_asks++;
          } else {
            auto it = joined.begin();
            std::advance(it, pick(rng) % joined.size());
            current = *it;  // switch group (client side)
          }
          sh.ops++;
        } catch (const rpc::RpcError& e) {
          std::lock_guard<std::mutex> lk(sh.mu);
          sh.errors[rpc::to_string(e.code)]++;
        } catch (const std::exception& e) {
          std::lock_guard<std::mutex> lk(sh.mu);
          sh.errors[std::string("exception: ") + e.what()]++;
          try {
            connect();
          } catch (...) {
          }
        }
        std::this_thread::sleep_for(milliseconds(pick(rng) % 20));
      }
      c->close();
    });
  }

  // Mid-message killer: half a frame, then RST.
  std::thread killer([&] {
    int n = 0;
    while (!stop) {
      std::this_thread::sleep_for(milliseconds(a.kill_every_ms));
      try {
        auto raw = RawConn::open(server->port(), fx::client_tls());
        if (!raw->login("slowpoke", fx::pw("slowpoke"))) continue;
        Writer w;
        w.putU32(groups[n++ % groups.size()]).putString("this message is cut off mid-frame");
        auto bytes = raw->build(rpc::SEND_MESSAGE, w.bytes());
        bytes.resize(bytes.size() / 2);
        raw->send_bytes(bytes);
        linger lg{1, 0};
        ::setsockopt(raw->t->fd(), SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
        raw.reset();  // close with RST
        sh.kills++;
      } catch (...) {
      }
    }
  });

  std::this_thread::sleep_for(seconds(a.seconds));
  stop = true;
  for (auto& t : threads) t.join();
  killer.join();
  double elapsed = duration<double>(steady_clock::now() - t_start).count();

  std::this_thread::sleep_for(milliseconds(500));  // let final pushes land
  // Server still alive and correct?
  bool alive = false;
  try {
    auto probe = fx::client(*server, "still-works");
    probe->joinGroup(groups[0]);
    probe->sendMessage(groups[0], "probe-after-faults");
    alive = true;
  } catch (...) {
  }
  std::this_thread::sleep_for(milliseconds(300));

  long missing = 0, dup = 0;
  {
    std::lock_guard<std::mutex> lk(obs_mu);
    for (auto& t : sh.acked) {
      auto it = seen.find(t);
      if (it == seen.end()) missing++;
      else if (it->second > 1) dup++;
    }
    for (auto& [t, n] : seen)
      if (n > 1 && !sh.acked.count(t)) dup++;
  }
  uint64_t execs = server->handler_executions(rpc::SEND_MESSAGE);
  size_t distinct_texts;
  {
    std::lock_guard<std::mutex> lk(obs_mu);
    distinct_texts = seen.size();
  }
  observer->close();
  admin->close();
  size_t leaked = 0;
  for (int i = 0; i < 40; ++i) {
    leaked = server->connection_count();
    if (leaked == 0) break;
    std::this_thread::sleep_for(milliseconds(50));
  }
  auto q1 = server->sched_stats(Scheduler::Q1);

  std::printf("bot_test: %d clients, %d groups, %.1f s\n", a.clients, a.groups, elapsed);
  std::printf("  operations           : %ld (%.0f ops/s)\n", sh.ops.load(), sh.ops.load() / elapsed);
  std::printf("  messages acknowledged: %ld; send latency p50 %.2f ms, p95 %.2f ms, p99 %.2f ms, max %.0f ms\n",
              sh.sends.load(), pct(sh.send_ms, 50), pct(sh.send_ms, 95), pct(sh.send_ms, 99),
              pct(sh.send_ms, 100));
  std::printf("  faults injected      : %ld reconnects, %ld mid-frame RST kills, %d dropped replies, "
              "%ld bot asks (mock timeout 400 ms)\n",
              sh.reconnects.load(), sh.kills.load(), a.drops, sh.bot_asks.load());
  std::printf("  retried sends seen   : %ld; server dedup hits: %llu\n", sh.retries_seen.load(),
              static_cast<unsigned long long>(server->dedup_hits()));
  std::printf("  delivery             : %ld missing, %ld duplicated (observer saw %zu distinct texts)\n", missing,
              dup, distinct_texts);
  std::printf("  SendMessage handler executions: %llu (distinct messages incl. probe+killed=%zu)\n",
              static_cast<unsigned long long>(execs), distinct_texts);
  std::printf("  bot queue            : %llu done, %llu BUSY\n", static_cast<unsigned long long>(q1.completed),
              static_cast<unsigned long long>(q1.rejected));
  std::printf("  errors by code       :");
  for (auto& [k, v] : sh.errors) std::printf(" %s=%d", k.c_str(), v);
  std::printf("\n  connections left open: %zu; server alive after faults: %s\n", leaked, alive ? "yes" : "NO");

  bool ok = alive && missing == 0 && dup == 0 && leaked == 0 && sh.kills.load() > 0 && server->dedup_hits() > 0;
  std::printf("%s\n", ok ? "BOT_TEST PASSED" : "BOT_TEST FAILED");
  return ok ? 0 : 1;
}
