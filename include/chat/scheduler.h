// Two-level scheduler replacing the plain FIFO pool.
//
//   Q0 (interactive): Login, List, Create, Join, Send, Leave, SetRole, AskBot
//       intake. Policy: shortest-job-first on an estimated cost per request
//       type (EWMA of measured service time). Aging: a task that has waited
//       longer than `aging` runs next regardless of cost (no starvation).
//       Penalty: tasks from users who recently exceeded their rate limit get
//       a large cost added, so they sort behind everyone else.
//   Q1 (LLM): bot answers / summaries. FCFS with a hard bound; when full,
//       submit_q1() returns false and the caller replies BUSY.
//
// single_queue = true collapses both into ONE FIFO served by all threads
// (same Q1 bound) — the baseline for the flood experiment.
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace chat {

struct SchedConfig {
  size_t q0_threads = 4;
  size_t q1_threads = 2;
  size_t q1_capacity = 32;
  std::chrono::milliseconds aging{100};
  std::chrono::milliseconds penalty_for{5000};
  bool single_queue = false;
};

struct QueueStats {
  uint64_t completed = 0;
  uint64_t rejected = 0;      // Q1 BUSY
  uint64_t aging_boosts = 0;  // Q0 tasks run early because they aged
  uint64_t penalized = 0;     // Q0 tasks that ran with a penalty
  double wait_p50_us = 0, wait_p95_us = 0, wait_p99_us = 0, wait_max_us = 0;
  double service_avg_us = 0;
  size_t depth = 0;
};

class Scheduler {
 public:
  using Fn = std::function<void()>;
  enum Level { Q0 = 0, Q1 = 1 };

  explicit Scheduler(SchedConfig cfg);
  ~Scheduler();
  Scheduler(const Scheduler&) = delete;
  Scheduler& operator=(const Scheduler&) = delete;

  // type = proc id (cost estimate key); user_id 0 = anonymous.
  bool submit_q0(uint16_t type, uint32_t user_id, Fn fn);
  bool submit_q1(uint16_t type, uint32_t user_id, Fn fn);  // false => BUSY
  void penalize(uint32_t user_id);
  void shutdown();  // drain and join

  QueueStats stats(Level l) const;
  double estimated_cost_us(uint16_t type) const;
  void reset_stats();
  const SchedConfig& config() const { return cfg_; }

 private:
  struct Task {
    uint16_t type;
    uint32_t user_id;
    Level level;
    std::chrono::steady_clock::time_point enqueued;
    double est_cost_us;
    uint64_t seq;
    Fn fn;
  };
  struct Lane {
    std::deque<Task> q;
    std::condition_variable cv;
    QueueStats st;
    std::vector<double> waits;  // ring of recent wait samples (us)
    size_t wpos = 0;
    double service_total_us = 0;
  };

  void worker(Lane* lane, bool sjf);
  bool pop(Lane& lane, bool sjf, std::unique_lock<std::mutex>& lk, Task& out);
  void record(Lane& lane, const Task& t, double wait_us, double service_us);
  bool is_penalized_locked(uint32_t uid, std::chrono::steady_clock::time_point now) const;

  SchedConfig cfg_;
  mutable std::mutex mu_;  // one lock for both lanes: tiny critical sections
  Lane lanes_[2];
  std::vector<std::thread> threads_;
  bool stopping_ = false;
  uint64_t next_seq_ = 0;
  size_t q1_outstanding_ = 0;  // queued + running LLM tasks (bound applies to both)
  std::unordered_map<uint16_t, double> cost_us_;  // EWMA per type
  std::unordered_map<uint32_t, std::chrono::steady_clock::time_point> penalty_until_;
};

}  // namespace chat
