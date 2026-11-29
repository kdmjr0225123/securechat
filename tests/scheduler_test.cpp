// Scheduler tests: SJF order, aging (no starvation), rate-limit penalty,
// Q1 bound -> BUSY, single-queue baseline, wait/service accounting.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

#include "chat/scheduler.h"
#include "test_util.h"

using namespace chat;
using namespace std::chrono;

namespace {
// Blocks the single Q0 worker so tasks pile up and the policy decides order.
struct Gate {
  std::mutex mu;
  std::condition_variable cv;
  bool open = false;
  void wait() {
    std::unique_lock<std::mutex> lk(mu);
    cv.wait(lk, [&] { return open; });
  }
  void release() {
    {
      std::lock_guard<std::mutex> lk(mu);
      open = true;
    }
    cv.notify_all();
  }
};

// Teach the scheduler a cost for `type` by running it once.
void train(Scheduler& s, uint16_t type, microseconds cost) {
  std::atomic<bool> done{false};
  s.submit_q0(type, 0, [&] {
    std::this_thread::sleep_for(cost);
    done = true;
  });
  while (!done) std::this_thread::sleep_for(milliseconds(1));
  std::this_thread::sleep_for(milliseconds(5));
}
}  // namespace

TEST("SJF: queued short jobs run before a queued long job") {
  SchedConfig cfg;
  cfg.q0_threads = 1;
  cfg.aging = milliseconds(10000);  // aging out of the picture
  Scheduler s(cfg);
  for (int i = 0; i < 5; ++i) train(s, 50, milliseconds(20));   // type 50 = long
  for (int i = 0; i < 5; ++i) train(s, 51, microseconds(100));  // type 51 = short
  CHECK(s.estimated_cost_us(50) > 10 * s.estimated_cost_us(51));

  Gate g;
  std::mutex mu;
  std::vector<int> order;
  s.submit_q0(0, 0, [&] { g.wait(); });
  s.submit_q0(50, 0, [&] { std::lock_guard<std::mutex> lk(mu); order.push_back(50); });
  for (int i = 0; i < 3; ++i) s.submit_q0(51, 0, [&] { std::lock_guard<std::mutex> lk(mu); order.push_back(51); });
  g.release();
  s.shutdown();
  CHECK(order.size() == 4 && order.back() == 50);  // long job last despite arriving first
}

TEST("AGING: a long job is not starved by a continuous stream of short jobs") {
  SchedConfig cfg;
  cfg.q0_threads = 1;
  cfg.aging = milliseconds(30);
  Scheduler s(cfg);
  for (int i = 0; i < 5; ++i) train(s, 50, milliseconds(5));
  for (int i = 0; i < 5; ++i) train(s, 51, milliseconds(1));

  std::atomic<bool> long_done{false};
  std::atomic<int> shorts_before{0};
  Gate g;
  s.submit_q0(0, 0, [&] { g.wait(); });  // occupy the worker so work queues up
  auto t0 = steady_clock::now();
  std::atomic<long> long_wait_ms{-1};
  s.submit_q0(50, 0, [&] {
    long_wait_ms = duration_cast<milliseconds>(steady_clock::now() - t0).count();
    long_done = true;
  });
  // Keep the queue full of cheaper work for 500 ms (sustained overload).
  std::thread feeder([&] {
    while (duration_cast<milliseconds>(steady_clock::now() - t0).count() < 500) {
      for (int k = 0; k < 2; ++k)  // arrivals outpace service: queue never empties
        s.submit_q0(51, 0, [&] {
          std::this_thread::sleep_for(milliseconds(1));
          if (!long_done) shorts_before++;
        });
      std::this_thread::sleep_for(microseconds(1500));
    }
  });
  std::this_thread::sleep_for(milliseconds(5));
  g.release();
  feeder.join();
  s.shutdown();
  std::printf("    -> long job ran after %ld ms (aging threshold 30 ms), %d short jobs ran ahead of it; aging boosts=%llu\n",
              long_wait_ms.load(), shorts_before.load(),
              static_cast<unsigned long long>(s.stats(Scheduler::Q0).aging_boosts));
  CHECK(long_done);
  CHECK(long_wait_ms >= 0 && long_wait_ms < 200);  // bounded wait, not "after the flood ends"
  CHECK(s.stats(Scheduler::Q0).aging_boosts >= 1);
}

TEST("CONTROL: without aging the same long job waits for the whole flood") {
  SchedConfig cfg;
  cfg.q0_threads = 1;
  cfg.aging = milliseconds(100000);
  Scheduler s(cfg);
  for (int i = 0; i < 5; ++i) train(s, 50, milliseconds(5));
  for (int i = 0; i < 5; ++i) train(s, 51, milliseconds(1));
  std::atomic<long> long_wait_ms{-1};
  Gate g;
  s.submit_q0(0, 0, [&] { g.wait(); });
  auto t0 = steady_clock::now();
  s.submit_q0(50, 0, [&] { long_wait_ms = duration_cast<milliseconds>(steady_clock::now() - t0).count(); });
  std::thread feeder([&] {
    while (duration_cast<milliseconds>(steady_clock::now() - t0).count() < 300) {
      for (int k = 0; k < 2; ++k) s.submit_q0(51, 0, [] { std::this_thread::sleep_for(milliseconds(1)); });
      std::this_thread::sleep_for(microseconds(1500));
    }
  });
  std::this_thread::sleep_for(milliseconds(5));
  g.release();
  feeder.join();
  s.shutdown();
  std::printf("    -> without aging the long job waited %ld ms (starved until the stream stopped)\n", long_wait_ms.load());
  CHECK(long_wait_ms >= 250);  // ran only once the stream of cheaper work stopped
}

TEST("PENALTY: a rate-limited user's tasks sort behind everyone else") {
  SchedConfig cfg;
  cfg.q0_threads = 1;
  cfg.aging = milliseconds(10000);
  Scheduler s(cfg);
  s.penalize(7);
  Gate g;
  std::mutex mu;
  std::vector<uint32_t> order;
  s.submit_q0(0, 0, [&] { g.wait(); });
  s.submit_q0(60, 7, [&] { std::lock_guard<std::mutex> lk(mu); order.push_back(7); });  // offender first
  s.submit_q0(60, 8, [&] { std::lock_guard<std::mutex> lk(mu); order.push_back(8); });
  s.submit_q0(60, 9, [&] { std::lock_guard<std::mutex> lk(mu); order.push_back(9); });
  g.release();
  s.shutdown();
  CHECK(order.size() == 3 && order.back() == 7);
  CHECK(s.stats(Scheduler::Q0).penalized == 1);
}

TEST("Q1: FCFS order and a hard bound (full => rejected, i.e. BUSY)") {
  SchedConfig cfg;
  cfg.q1_threads = 1;
  cfg.q1_capacity = 3;
  Scheduler s(cfg);
  Gate g;
  std::mutex mu;
  std::vector<int> order;
  CHECK(s.submit_q1(7, 1, [&] { g.wait(); std::lock_guard<std::mutex> lk(mu); order.push_back(0); }));
  CHECK(s.submit_q1(7, 1, [&] { std::lock_guard<std::mutex> lk(mu); order.push_back(1); }));
  CHECK(s.submit_q1(7, 1, [&] { std::lock_guard<std::mutex> lk(mu); order.push_back(2); }));
  CHECK(!s.submit_q1(7, 1, [] {}));  // 4th: over capacity
  CHECK(s.stats(Scheduler::Q1).rejected == 1);
  g.release();
  s.shutdown();
  CHECK((order == std::vector<int>{0, 1, 2}));
}

TEST("separate queues: chat tasks run while every LLM worker is busy") {
  SchedConfig cfg;
  cfg.q0_threads = 2;
  cfg.q1_threads = 2;
  Scheduler s(cfg);
  Gate g;
  for (int i = 0; i < 2; ++i) s.submit_q1(7, 1, [&] { g.wait(); });
  std::atomic<bool> chat_ran{false};
  s.submit_q0(5, 2, [&] { chat_ran = true; });
  std::this_thread::sleep_for(milliseconds(50));
  CHECK(chat_ran);  // not stuck behind the LLM work
  g.release();
  s.shutdown();  // join before the gate goes out of scope
}

TEST("single shared queue (baseline): chat waits behind LLM work") {
  SchedConfig cfg;
  cfg.q0_threads = 1;
  cfg.q1_threads = 1;
  cfg.single_queue = true;
  Scheduler s(cfg);
  Gate g;
  for (int i = 0; i < 2; ++i) s.submit_q1(7, 1, [&] { g.wait(); });
  std::atomic<bool> chat_ran{false};
  s.submit_q0(5, 2, [&] { chat_ran = true; });
  std::this_thread::sleep_for(milliseconds(50));
  CHECK(!chat_ran);  // both threads stuck on LLM tasks
  g.release();
  s.shutdown();
  CHECK(chat_ran);
}

TEST("wait and service times are recorded per queue") {
  SchedConfig cfg;
  Scheduler s(cfg);
  for (int i = 0; i < 20; ++i) s.submit_q0(5, 0, [] { std::this_thread::sleep_for(microseconds(200)); });
  for (int i = 0; i < 4; ++i) s.submit_q1(7, 0, [] { std::this_thread::sleep_for(milliseconds(5)); });
  s.shutdown();
  auto q0 = s.stats(Scheduler::Q0), q1 = s.stats(Scheduler::Q1);
  CHECK(q0.completed == 20 && q1.completed == 4);
  CHECK(q0.service_avg_us >= 150 && q1.service_avg_us >= 4000);
  CHECK(q0.wait_p95_us >= q0.wait_p50_us);
}

int main() { return t::run_all(); }
