// perf_bench (Step 9): the performance-report measurements.
//
//   perf_bench [OUT_DIR]   (default: docs/bench/final)
//
// Sections (each writes a CSV; a summary goes to stdout):
//   1. throughput vs Q0 worker threads (1, 2, 4, 8), TLS on
//   2. RPC latency p50/p95/p99 per procedure (client-side timestamps, TLS)
//   3. local vs network RPC: Unix socket vs TCP plaintext vs TCP+TLS
//   4. TLS and MAC overhead: throughput TLS on/off + HMAC seal/verify cost
//   5. caches: history cache hit rate vs capacity (Zipf joins + posts),
//      bot answer cache hit rate and latency saved
//   6. scheduler wait time by queue, with and without an LLM flood,
//      multilevel vs single shared queue
// All runs use the mock LLM, so no API quota is involved.
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "chat/logger.h"
#include "chat/security.h"
#include "fixture.h"

using namespace chat;
using namespace std::chrono;

namespace {

std::string OUT = "docs/bench/final";

double pct(std::vector<double> v, double p) {
  if (v.empty()) return 0;
  std::sort(v.begin(), v.end());
  return v[std::min(v.size() - 1, static_cast<size_t>(p / 100.0 * double(v.size())))];
}
double mean(const std::vector<double>& v) {
  double s = 0;
  for (double x : v) s += x;
  return v.empty() ? 0 : s / double(v.size());
}
double us_since(steady_clock::time_point t0) { return duration<double, std::micro>(steady_clock::now() - t0).count(); }

std::ofstream csv(const std::string& name, const std::string& header) {
  std::ofstream f(OUT + "/" + name);
  f << header << "\n";
  return f;
}

// Zipf sampler over [0, n)
struct Zipf {
  std::vector<double> cdf;
  Zipf(int n, double s) {
    double sum = 0;
    for (int k = 1; k <= n; ++k) sum += 1.0 / std::pow(k, s);
    double acc = 0;
    for (int k = 1; k <= n; ++k) cdf.push_back(acc += 1.0 / std::pow(k, s) / sum);
  }
  int operator()(std::mt19937& rng) {
    double u = std::uniform_real_distribution<double>(0, 1)(rng);
    return static_cast<int>(std::lower_bound(cdf.begin(), cdf.end(), u) - cdf.begin());
  }
};

// ---------- 1 + 4a: closed-loop throughput ----------
struct Tput {
  double msgs_per_s, p50_ms, p95_ms, p99_ms;
};

Tput run_throughput(ServerConfig cfg, int clients, int seconds, bool tls) {
  if (!tls) cfg.tls_cert.clear(), cfg.tls_key.clear();
  auto s = fx::start(cfg);
  std::vector<std::unique_ptr<ChatClient>> cs;
  std::vector<uint32_t> gs;
  for (int i = 0; i < clients; ++i) {
    auto c = std::make_unique<ChatClient>();
    c->connect("127.0.0.1", s->port(), tls ? fx::client_tls() : nullptr);
    c->login("bot" + std::to_string(i), fx::pw("bot" + std::to_string(i)));
    uint32_t g = c->createGroup("tp-" + std::to_string(i) + (tls ? "t" : "p"));
    c->joinGroup(g);
    gs.push_back(g);
    cs.push_back(std::move(c));
  }
  std::atomic<bool> stop{false};
  std::mutex mu;
  std::vector<double> lat;
  std::atomic<long> n{0};
  std::vector<std::thread> th;
  for (int i = 0; i < clients; ++i)
    th.emplace_back([&, i] {
      std::vector<double> mine;
      long k = 0;
      while (!stop) {
        auto t0 = steady_clock::now();
        cs[i]->sendMessage(gs[i], "m" + std::to_string(k++));
        mine.push_back(us_since(t0) / 1000.0);
        n++;
      }
      std::lock_guard<std::mutex> lk(mu);
      lat.insert(lat.end(), mine.begin(), mine.end());
    });
  auto t0 = steady_clock::now();
  std::this_thread::sleep_for(seconds * 1s);
  stop = true;
  for (auto& t : th) t.join();
  double el = duration<double>(steady_clock::now() - t0).count();
  for (auto& c : cs) c->close();
  return {double(n.load()) / el, pct(lat, 50), pct(lat, 95), pct(lat, 99)};
}

// ---------- 2 + 3: per-call latency ----------
struct Lat {
  double p50, p95, p99, mean;
  size_t n;
};
template <typename F>
Lat time_calls(int n, F&& f) {
  std::vector<double> v;
  v.reserve(n);
  for (int i = 0; i < 50; ++i) f(i);  // warm-up
  for (int i = 0; i < n; ++i) {
    auto t0 = steady_clock::now();
    f(i);
    v.push_back(us_since(t0));
  }
  return {pct(v, 50), pct(v, 95), pct(v, 99), mean(v), v.size()};
}

struct PushWaiter {
  std::mutex mu;
  std::condition_variable cv;
  std::map<uint64_t, steady_clock::time_point> got;
  void attach(ChatClient& c) {
    auto f = [this](const rpc::ChatMessage& m) {
      if (m.sender_name != "bot") return;
      std::lock_guard<std::mutex> lk(mu);
      got[m.msg_id] = steady_clock::now();
      cv.notify_all();
    };
    c.onMessage(f);
    c.onBotPrivate(f);
  }
  bool wait(uint64_t id, steady_clock::time_point& at, milliseconds to = 5s) {
    std::unique_lock<std::mutex> lk(mu);
    if (!cv.wait_for(lk, to, [&] { return got.count(id) > 0; })) return false;
    at = got[id];
    return true;
  }
};

}  // namespace

int main(int argc, char** argv) {
  std::string only;  // e.g. "3" or "136"; empty = all sections
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--only" && i + 1 < argc) only = argv[++i];
    else OUT = a;
  }
  auto want = [&](char sec) { return only.empty() || only.find(sec) != std::string::npos; };
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  ::mkdir("docs/bench", 0755);
  ::mkdir(OUT.c_str(), 0755);
  chat::log::set_level(chat::log::Level::WARN);
  fx::setup();
  std::printf("perf_bench: %ld CPU cores, results in %s/\n\n", sysconf(_SC_NPROCESSORS_ONLN), OUT.c_str());

  // ---------------- 1. throughput vs worker threads ----------------
  // 3 repetitions per point (interleaved), median reported with min/max.
  if (want('1')) {
    auto f = csv("throughput_vs_threads.csv",
                 "q0_threads,clients,msgs_per_s_median,msgs_per_s_min,msgs_per_s_max,p50_ms,p95_ms,p99_ms");
    std::printf("1. Throughput vs Q0 worker threads (16 closed-loop clients, TLS, 4 s x 3 reps, interleaved)\n");
    std::printf("   threads   median msgs/s  (min - max)       p50 ms   p95 ms   p99 ms\n");
    const std::vector<int> ths = {1, 2, 4, 8};
    std::map<int, std::vector<Tput>> res;
    for (int rep = 0; rep < 3; ++rep)
      for (int th : ths) {
        auto cfg = fx::config();
        cfg.sched.q0_threads = static_cast<size_t>(th);
        res[th].push_back(run_throughput(cfg, 16, 4, true));
      }
    for (int th : ths) {
      auto v = res[th];
      std::sort(v.begin(), v.end(), [](const Tput& a, const Tput& b) { return a.msgs_per_s < b.msgs_per_s; });
      const Tput& m = v[1];
      f << th << ",16," << m.msgs_per_s << "," << v[0].msgs_per_s << "," << v[2].msgs_per_s << "," << m.p50_ms << ","
        << m.p95_ms << "," << m.p99_ms << "\n";
      std::printf("   %-7d %10.0f    (%6.0f - %6.0f)   %7.2f  %7.2f  %7.2f\n", th, m.msgs_per_s, v[0].msgs_per_s,
                  v[2].msgs_per_s, m.p50_ms, m.p95_ms, m.p99_ms);
    }
    std::printf("\n");
  }

  // ---------------- 2. RPC latency per procedure ----------------
  if (want('2')) {
    // A users file whose bench user has a REAL interactive-cost Argon2id hash.
    std::string users = fx::dir() + "/users-bench.db";
    std::ifstream src(fx::users());
    std::ofstream dst(users);
    dst << src.rdbuf();
    dst.close();
    ::chmod(users.c_str(), 0600);
    UserStore::add_user(users, "benchuser", "bench-password-1", /*fast=*/false);

    auto cfg = fx::config();
    cfg.users_path = users;
    auto s = fx::start(cfg);
    auto c = fx::client(*s, "alice");
    PushWaiter pw;
    pw.attach(*c);
    uint32_t g = c->createGroup("lat");
    c->joinGroup(g);
    for (int i = 0; i < 40; ++i) c->sendMessage(g, "fill " + std::to_string(i));  // 40 msgs of history
    auto f = csv("rpc_latency.csv", "procedure,n,p50_us,p95_us,p99_us,mean_us");
    std::printf("2. RPC latency per procedure (one client, TLS + HMAC, loopback)\n");
    std::printf("   procedure          n     p50 us    p95 us    p99 us\n");
    auto row = [&](const char* name, const Lat& l) {
      f << name << "," << l.n << "," << l.p50 << "," << l.p95 << "," << l.p99 << "," << l.mean << "\n";
      std::printf("   %-16s %5zu  %8.0f  %8.0f  %8.0f\n", name, l.n, l.p50, l.p95, l.p99);
    };
    row("ListGroups", time_calls(2000, [&](int) { c->listGroups(); }));
    row("SendMessage", time_calls(2000, [&](int i) { c->sendMessage(g, "lat " + std::to_string(i)); }));
    row("JoinGroup", time_calls(2000, [&](int) { c->joinGroup(g); }));
    uint32_t g2 = c->createGroup("lat-leave");
    row("Leave+Join", time_calls(1000, [&](int) {
          c->joinGroup(g2);
          c->leaveGroup(g2);
        }));
    int cg = 0;
    row("CreateGroup", time_calls(500, [&](int) { c->createGroup("cg-" + std::to_string(cg++)); }));
    c->askBot(g, "warm the cache: what is RPC?");
    std::this_thread::sleep_for(200ms);
    row("AskBot (cache hit)", time_calls(500, [&](int) { c->askBot(g, "warm the cache: what is RPC?"); }));
    // Login with a real Argon2id verify: a fresh connection each time, only login() timed.
    std::vector<double> lv;
    for (int i = 0; i < 25; ++i) {
      ChatClient lc;
      lc.connect("127.0.0.1", s->port(), fx::client_tls());
      auto t0 = steady_clock::now();
      lc.login("benchuser", "bench-password-1");
      lv.push_back(us_since(t0));
      lc.close();
    }
    row("Login (Argon2id)", {pct(lv, 50), pct(lv, 95), pct(lv, 99), mean(lv), lv.size()});
    c->close();
    std::printf("\n");
  }

  // ---------------- 3. local vs network ----------------
  if (want('3')) {
    auto f = csv("local_vs_network.csv", "transport,procedure,n,p50_us,p95_us,p99_us,mean_us");
    std::printf("3. Local vs network RPC (2700 timed calls per row, transports interleaved in 9 rounds)\n");
    std::printf("   transport            procedure      p50 us   p95 us   p99 us\n");
    auto cfg = fx::config();
    cfg.unix_path = fx::dir() + "/bench.sock";
    ::unlink(cfg.unix_path.c_str());
    auto s = fx::start(cfg);
    // A second, plaintext server for the "TCP, no TLS" row.
    auto pcfg = fx::config();
    pcfg.tls_cert.clear(), pcfg.tls_key.clear();
    auto sp = fx::start(pcfg);
    struct T {
      const char* name;
      std::unique_ptr<ChatClient> c;
    };
    std::vector<T> ts;
    {
      auto c = std::make_unique<ChatClient>();
      c->connect_unix(cfg.unix_path);
      c->login("unixuser", fx::pw("unixuser"));
      ts.push_back({"Unix socket (+MAC)", std::move(c)});
    }
    {
      auto c = std::make_unique<ChatClient>();
      c->connect("127.0.0.1", sp->port(), nullptr);
      c->login("tcpuser", fx::pw("tcpuser"));
      ts.push_back({"TCP plain (+MAC)", std::move(c)});
    }
    ts.push_back({"TCP + TLS (+MAC)", fx::client(*s, "carol")});
    // Interleaved: 10 rounds x 300 calls per transport and procedure, so
    // machine drift affects every transport equally.
    std::vector<uint32_t> gids;
    for (size_t ti = 0; ti < ts.size(); ++ti) {
      gids.push_back(ts[ti].c->createGroup("lvn-" + std::to_string(ti)));
      ts[ti].c->joinGroup(gids.back());
    }
    std::map<std::pair<size_t, int>, std::vector<double>> samples;
    long k = 0;
    for (int round = 0; round < 10; ++round)
      for (size_t ti = 0; ti < ts.size(); ++ti)
        for (int proc = 0; proc < 2; ++proc)
          for (int i = 0; i < 300; ++i) {
            auto t0 = steady_clock::now();
            if (proc == 0) ts[ti].c->listGroups();
            else ts[ti].c->sendMessage(gids[ti], "x" + std::to_string(k++));
            if (round > 0) samples[{ti, proc}].push_back(us_since(t0));  // round 0 = warm-up
          }
    for (size_t ti = 0; ti < ts.size(); ++ti) {
      for (int proc = 0; proc < 2; ++proc) {
        auto& v = samples[{ti, proc}];
        const char* pn = proc == 0 ? "ListGroups" : "SendMessage";
        f << ts[ti].name << "," << pn << "," << v.size() << "," << pct(v, 50) << "," << pct(v, 95) << ","
          << pct(v, 99) << "," << mean(v) << "\n";
        std::printf("   %-20s %-12s %8.0f %8.0f %8.0f\n", ts[ti].name, pn, pct(v, 50), pct(v, 95), pct(v, 99));
      }
      ts[ti].c->close();
    }
    std::printf("\n");
  }

  // ---------------- 4. TLS and MAC overhead ----------------
  if (want('4')) {
    auto f = csv("tls_mac_overhead.csv", "measurement,value,unit");
    std::printf("4. TLS and MAC overhead\n");
    auto cfg = fx::config();
    std::vector<Tput> ons, offs;
    for (int rep = 0; rep < 3; ++rep) {  // alternate so drift hits both equally
      ons.push_back(run_throughput(cfg, 8, 4, true));
      offs.push_back(run_throughput(cfg, 8, 4, false));
    }
    auto med = [](std::vector<Tput> v) {
      std::sort(v.begin(), v.end(), [](const Tput& a, const Tput& b) { return a.msgs_per_s < b.msgs_per_s; });
      return v[1];
    };
    auto on = med(ons), off = med(offs);
    std::printf("   (median of 3 alternating runs; TLS on runs: %.0f %.0f %.0f, off: %.0f %.0f %.0f)\n", ons[0].msgs_per_s,
                ons[1].msgs_per_s, ons[2].msgs_per_s, offs[0].msgs_per_s, offs[1].msgs_per_s, offs[2].msgs_per_s);
    std::printf("   throughput, 8 clients:  TLS on %.0f msgs/s (p50 %.2f ms)   TLS off %.0f msgs/s (p50 %.2f ms)\n",
                on.msgs_per_s, on.p50_ms, off.msgs_per_s, off.p50_ms);
    f << "throughput_tls_on," << on.msgs_per_s << ",msgs/s\nthroughput_tls_off," << off.msgs_per_s << ",msgs/s\n";
    f << "p50_tls_on," << on.p50_ms << ",ms\np50_tls_off," << off.p50_ms << ",ms\n";
    sec::Key key = sec::derive_mac_key(sec::random_token());
    for (size_t sz : {64u, 512u, 4096u}) {
      proto::Frame fr;
      fr.header.type = proto::MsgType::REQUEST;
      fr.header.proc_id = rpc::SEND_MESSAGE;
      fr.payload.assign(sz, 'a');
      const int N = 200000;
      auto t0 = steady_clock::now();
      for (int i = 0; i < N; ++i) {
        fr.header.seq_num = static_cast<uint32_t>(i);
        fr.mac.clear();
        fr.header.flags = 0;
        sec::seal(fr, key);
      }
      double seal_ns = duration<double, std::nano>(steady_clock::now() - t0).count() / N;
      t0 = steady_clock::now();
      int ok = 0;
      for (int i = 0; i < N; ++i) ok += sec::verify(fr, key);
      double ver_ns = duration<double, std::nano>(steady_clock::now() - t0).count() / N;
      std::printf("   HMAC-SHA256 on a %4zu-byte payload: seal %.0f ns, verify %.0f ns (verified %d)\n", sz, seal_ns,
                  ver_ns, ok == N);
      f << "hmac_seal_" << sz << "B," << seal_ns << ",ns\nhmac_verify_" << sz << "B," << ver_ns << ",ns\n";
    }
    std::printf("\n");
  }

  // ---------------- 5. caches ----------------
  if (want('5')) {
    auto f = csv("history_cache.csv", "capacity,joins,hits,misses,evictions,invalidations,hit_rate,join_mean_us");
    std::printf("5a. History cache vs capacity (100 groups, Zipf s=1.1 joins, 1 post per 10 joins)\n");
    std::printf("   capacity   hits  misses  evictions  invalidations  hit rate  join mean us\n");
    for (size_t cap : {4u, 16u, 32u, 64u, 128u}) {
      auto cfg = fx::config();
      cfg.history_cache_cap = cap;
      cfg.history_cache_ttl_ms = 30000;
      auto s = fx::start(cfg);
      auto c = fx::client(*s, "dave");
      std::vector<uint32_t> gs;
      for (int i = 0; i < 100; ++i) {
        gs.push_back(c->createGroup("hc-" + std::to_string(i)));
        c->joinGroup(gs.back());
        for (int k = 0; k < 20; ++k) c->sendMessage(gs.back(), "seed " + std::to_string(k));
      }
      auto base = s->history_cache_stats();
      Zipf z(100, 1.1);
      std::mt19937 rng(7);
      std::vector<double> jl;
      for (int i = 0; i < 4000; ++i) {
        uint32_t g = gs[z(rng)];
        auto t0 = steady_clock::now();
        c->joinGroup(g);
        jl.push_back(us_since(t0));
        if (i % 10 == 9) c->sendMessage(g, "post " + std::to_string(i));
      }
      auto st = s->history_cache_stats();
      uint64_t hits = st.hits - base.hits, misses = st.misses - base.misses;
      double hr = double(hits) / double(std::max<uint64_t>(1, hits + misses));
      f << cap << ",4000," << hits << "," << misses << "," << st.evictions - base.evictions << ","
        << st.invalidations - base.invalidations << "," << hr << "," << mean(jl) << "\n";
      std::printf("   %-8zu %6llu  %6llu  %9llu  %13llu   %5.1f%%   %8.0f\n", cap,
                  static_cast<unsigned long long>(hits), static_cast<unsigned long long>(misses),
                  static_cast<unsigned long long>(st.evictions - base.evictions),
                  static_cast<unsigned long long>(st.invalidations - base.invalidations), hr * 100, mean(jl));
      c->close();
    }

    std::printf("\n5b. Bot answer cache (200 questions drawn Zipf s=1.0 from 30 prompts; mock 200-400 ms)\n");
    auto cfg = fx::config();
    cfg.mock_delay_min_ms = 200;
    cfg.mock_delay_max_ms = 400;
    auto s = fx::start(cfg);
    auto c = fx::client(*s, "asker");
    PushWaiter pw;
    pw.attach(*c);
    uint32_t g = c->createGroup("botcache");
    c->joinGroup(g);
    Zipf z(30, 1.0);
    std::mt19937 rng(11);
    std::vector<double> hit_ms, miss_ms;
    auto f2 = csv("bot_cache.csv", "ask,prompt_id,latency_ms,cache_hit");
    for (int i = 0; i < 200; ++i) {
      int p = z(rng);
      auto before = s->bot_cache_stats().hits;
      auto t0 = steady_clock::now();
      uint64_t id = c->askBot(g, "question number " + std::to_string(p) + " about operating systems");
      steady_clock::time_point at;
      if (!pw.wait(id, at)) continue;
      double ms = duration<double, std::milli>(at - t0).count();
      bool hit = s->bot_cache_stats().hits > before;
      (hit ? hit_ms : miss_ms).push_back(ms);
      f2 << i << "," << p << "," << ms << "," << hit << "\n";
    }
    double hr = double(hit_ms.size()) / double(hit_ms.size() + miss_ms.size());
    double saved = (mean(miss_ms) - mean(hit_ms)) * double(hit_ms.size()) / 1000.0;
    std::printf("   hits %zu, misses %zu, hit rate %.1f%%\n", hit_ms.size(), miss_ms.size(), hr * 100);
    std::printf("   answer latency: hit p50 %.2f ms, miss p50 %.0f ms => %.1f s of waiting saved over 200 asks\n",
                pct(hit_ms, 50), pct(miss_ms, 50), saved);
    auto f3 = csv("bot_cache_summary.csv", "hits,misses,hit_rate,hit_p50_ms,miss_p50_ms,seconds_saved");
    f3 << hit_ms.size() << "," << miss_ms.size() << "," << hr << "," << pct(hit_ms, 50) << "," << pct(miss_ms, 50)
       << "," << saved << "\n";
    c->close();
    std::printf("\n");
  }

  // ---------------- 6. scheduler wait by queue ----------------
  if (want('6')) {
    auto f = csv("scheduler_wait.csv",
                 "scheduler,flood,q0_completed,q0_wait_p50_us,q0_wait_p95_us,q0_wait_p99_us,q0_service_avg_us,"
                 "q1_completed,q1_busy,q1_wait_p50_us,q1_wait_p95_us,chat_rtt_p95_ms");
    std::printf("6. Scheduler wait time by queue (8 chat clients ~40 msg/s each, 4 s; flood = 6 clients spamming "
                "@bot)\n");
    std::printf("   scheduler   flood  Q0 wait p50/p95/p99 us   Q1 wait p50/p95 ms  Q1 done/BUSY  chat RTT p95 ms\n");
    for (bool single : {false, true}) {
      for (bool flood : {false, true}) {
        auto cfg = fx::config();
        cfg.sched.single_queue = single;
        cfg.mock_delay_min_ms = 200;
        cfg.mock_delay_max_ms = 400;
        auto s = fx::start(cfg);
        std::atomic<bool> stop{false};
        std::mutex mu;
        std::vector<double> rtt;
        std::vector<std::thread> th;
        for (int i = 0; i < 8; ++i)
          th.emplace_back([&, i] {
            auto c = fx::client(*s, "bot" + std::to_string(i));
            uint32_t g = c->createGroup("sw-" + std::to_string(i));
            c->joinGroup(g);
            std::vector<double> mine;
            long k = 0;
            while (!stop) {
              auto t0 = steady_clock::now();
              c->sendMessage(g, "chat " + std::to_string(k++));
              mine.push_back(us_since(t0) / 1000.0);
              std::this_thread::sleep_for(25ms);
            }
            std::lock_guard<std::mutex> lk(mu);
            rtt.insert(rtt.end(), mine.begin(), mine.end());
            c->close();
          });
        if (flood)
          for (int i = 0; i < 6; ++i)
            th.emplace_back([&, i] {
              auto c = fx::client(*s, "flood" + std::to_string(i));
              uint32_t g = c->createGroup("fl-" + std::to_string(i));
              c->joinGroup(g);
              long k = 0;
              while (!stop) {
                try {
                  c->askBot(g, "unique " + std::to_string(i) + "-" + std::to_string(k++));
                } catch (const rpc::RpcError&) {
                }
                std::this_thread::sleep_for(5ms);
              }
              c->close();
            });
        std::this_thread::sleep_for(4s);
        stop = true;
        for (auto& t : th) t.join();
        auto q0 = s->sched_stats(Scheduler::Q0), q1 = s->sched_stats(Scheduler::Q1);
        const char* name = single ? "single" : "multilevel";
        f << name << "," << flood << "," << q0.completed << "," << q0.wait_p50_us << "," << q0.wait_p95_us << ","
          << q0.wait_p99_us << "," << q0.service_avg_us << "," << q1.completed << "," << q1.rejected << ","
          << q1.wait_p50_us << "," << q1.wait_p95_us << "," << pct(rtt, 95) << "\n";
        std::printf("   %-11s %-5s  %6.0f / %7.0f / %7.0f    %7.1f / %7.1f   %5llu / %5llu   %8.2f\n", name,
                    flood ? "yes" : "no", q0.wait_p50_us, q0.wait_p95_us, q0.wait_p99_us, q1.wait_p50_us / 1000,
                    q1.wait_p95_us / 1000, static_cast<unsigned long long>(q1.completed),
                    static_cast<unsigned long long>(q1.rejected), pct(rtt, 95));
      }
    }
  }
  std::printf("\nperf_bench done\n");
  return 0;
}
