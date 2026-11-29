// Flood experiment: does an @bot flood hurt chat latency?
//
// For each scheduler mode (multilevel vs single shared FIFO), start an
// in-process TLS server with the mock LLM, then:
//   phase 1 (baseline, 3 s): chat clients send messages, no bot traffic
//   phase 2 (flood,    6 s): same chat load + flooders hammering AskBot
// Every SendMessage round trip is timed on the client. Writes a CSV per mode
// (t_ms,latency_us,phase) and prints a summary table.
//
//   sched_bench [OUT_DIR]   (default: docs/bench)
#include <sys/stat.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "chat/logger.h"
#include "../tests/fixture.h"

using namespace chat;
using namespace std::chrono;

namespace {
struct Sample {
  double t_ms, lat_us;
  int phase;
};

double pct(std::vector<double> v, double p) {
  if (v.empty()) return 0;
  std::sort(v.begin(), v.end());
  return v[static_cast<size_t>(p * double(v.size() - 1))];
}

struct Result {
  std::string mode;
  double base_p50, base_p95, base_p99, flood_p50, flood_p95, flood_p99, flood_max;
  uint64_t asked, busy, chat_msgs;
  QueueStats q0, q1;
};

Result run(bool single, const std::string& out_dir) {
  auto cfg = fx::config();
  cfg.sched.single_queue = single;
  cfg.sched.q0_threads = 4;
  cfg.sched.q1_threads = 2;
  cfg.sched.q1_capacity = 32;
  cfg.mock_delay_min_ms = 200;
  cfg.mock_delay_max_ms = 400;
  cfg.msg_rate = cfg.msg_burst = 100000;  // measure scheduling, not the rate limiter
  auto s = fx::start(cfg);

  const int CHAT = 8, FLOOD = 6;
  std::vector<std::unique_ptr<ChatClient>> chat, flood;
  uint32_t g = 0;
  for (int i = 0; i < CHAT; ++i) {
    chat.push_back(fx::client(*s, "bot" + std::to_string(i)));
    if (i == 0) g = chat[0]->createGroup(single ? "bench-single" : "bench-multi");
    chat.back()->joinGroup(g);
  }
  for (int i = 0; i < FLOOD; ++i) {
    flood.push_back(fx::client(*s, "flood" + std::to_string(i)));
    flood.back()->joinGroup(g);
  }

  std::mutex mu;
  std::vector<Sample> samples;
  std::atomic<int> phase{1};
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> asked{0}, busy{0};
  auto t0 = steady_clock::now();

  std::vector<std::thread> ts;
  for (int i = 0; i < CHAT; ++i)
    ts.emplace_back([&, i] {
      int k = 0;
      while (!stop) {
        auto a = steady_clock::now();
        try {
          chat[i]->sendMessage(g, "chat " + std::to_string(i) + "/" + std::to_string(k++));
        } catch (...) {
        }
        auto b = steady_clock::now();
        std::lock_guard<std::mutex> lk(mu);
        samples.push_back({duration<double, std::milli>(a - t0).count(), duration<double, std::micro>(b - a).count(), phase.load()});
        std::this_thread::sleep_for(milliseconds(25));  // ~40 msgs/s per client
      }
    });

  std::this_thread::sleep_for(seconds(3));
  phase = 2;
  s->scheduler().reset_stats();
  for (int i = 0; i < FLOOD; ++i)
    ts.emplace_back([&, i] {
      int k = 0;
      while (!stop) {
        try {
          flood[i]->askBot(g, "flood question " + std::to_string(i) + "-" + std::to_string(k++));  // unique: no cache hits
          asked++;
        } catch (const rpc::RpcError& e) {
          if (e.code == rpc::ErrorCode::BUSY) busy++;
        }
        std::this_thread::sleep_for(milliseconds(5));
      }
    });
  std::this_thread::sleep_for(seconds(6));
  stop = true;
  for (auto& t : ts) t.join();

  Result r;
  r.mode = single ? "single shared FIFO" : "multilevel (Q0 SJF + Q1 FCFS)";
  r.q0 = s->sched_stats(Scheduler::Q0);
  r.q1 = s->sched_stats(Scheduler::Q1);
  std::vector<double> base, fl;
  for (auto& x : samples) (x.phase == 1 ? base : fl).push_back(x.lat_us / 1000.0);
  r.base_p50 = pct(base, .5), r.base_p95 = pct(base, .95), r.base_p99 = pct(base, .99);
  r.flood_p50 = pct(fl, .5), r.flood_p95 = pct(fl, .95), r.flood_p99 = pct(fl, .99);
  r.flood_max = fl.empty() ? 0 : *std::max_element(fl.begin(), fl.end());
  r.asked = asked, r.busy = busy, r.chat_msgs = samples.size();

  std::ofstream csv(out_dir + "/sched_" + (single ? "single" : "multilevel") + ".csv");
  csv << "t_ms,latency_ms,phase\n";
  for (auto& x : samples) csv << x.t_ms << "," << x.lat_us / 1000.0 << "," << x.phase << "\n";

  for (auto& c : chat) c->close();
  for (auto& c : flood) c->close();
  s->request_stop();
  s->wait();
  return r;
}
}  // namespace

int main(int argc, char** argv) {
  log::set_level(log::Level::ERROR);
  std::string out = argc > 1 ? argv[1] : std::string(SOURCE_DIR) + "/docs/bench";
  ::mkdir(out.c_str(), 0755);
  fx::setup();
  auto m = run(false, out);
  auto s = run(true, out);
  std::printf("\nChat SendMessage latency (ms): 8 chat clients @ ~40 msg/s each; flood = 6 clients spamming @bot\n");
  std::printf("%-32s %8s %8s %8s | %8s %8s %8s %9s | %7s %6s\n", "scheduler", "base p50", "p95", "p99", "flood p50", "p95",
              "p99", "max", "asked", "BUSY");
  for (auto* r : {&m, &s})
    std::printf("%-32s %8.2f %8.2f %8.2f | %8.2f %8.2f %8.2f %9.1f | %7llu %6llu\n", r->mode.c_str(), r->base_p50, r->base_p95,
                r->base_p99, r->flood_p50, r->flood_p95, r->flood_p99, r->flood_max, (unsigned long long)r->asked,
                (unsigned long long)r->busy);
  std::printf("\nscheduler internals during the flood:\n");
  for (auto* r : {&m, &s})
    std::printf("  %-30s Q0 wait p50/p95/p99 = %.2f / %.2f / %.2f ms (%llu tasks) | Q1 done=%llu wait p50=%.0f ms rejected=%llu\n",
                r->mode.c_str(), r->q0.wait_p50_us / 1000, r->q0.wait_p95_us / 1000, r->q0.wait_p99_us / 1000,
                (unsigned long long)r->q0.completed, (unsigned long long)r->q1.completed, r->q1.wait_p50_us / 1000,
                (unsigned long long)r->q1.rejected);
  std::printf("\nCSV written to %s/sched_{multilevel,single}.csv\n", out.c_str());
  return 0;
}
