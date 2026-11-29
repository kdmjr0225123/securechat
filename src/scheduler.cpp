#include "chat/scheduler.h"

#include <algorithm>

namespace chat {

using SteadyClock = std::chrono::steady_clock;
constexpr size_t WAIT_SAMPLES = 20000;
constexpr double PENALTY_COST_US = 1e9;  // sorts behind any real job

Scheduler::Scheduler(SchedConfig cfg) : cfg_(cfg) {
  for (auto& l : lanes_) l.waits.reserve(WAIT_SAMPLES);
  // Initial guesses (microseconds); replaced by measurements as tasks run.
  cost_us_[1] = 50000;  // Login: Argon2id verify dominates
  if (cfg_.single_queue) {
    for (size_t i = 0; i < cfg_.q0_threads + cfg_.q1_threads; ++i)
      threads_.emplace_back([this] { worker(&lanes_[Q0], false); });
  } else {
    for (size_t i = 0; i < cfg_.q0_threads; ++i) threads_.emplace_back([this] { worker(&lanes_[Q0], true); });
    for (size_t i = 0; i < cfg_.q1_threads; ++i) threads_.emplace_back([this] { worker(&lanes_[Q1], false); });
  }
}

Scheduler::~Scheduler() { shutdown(); }

double Scheduler::estimated_cost_us(uint16_t type) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = cost_us_.find(type);
  return it == cost_us_.end() ? 200.0 : it->second;
}

bool Scheduler::submit_q0(uint16_t type, uint32_t user_id, Fn fn) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (stopping_) return false;
    auto it = cost_us_.find(type);
    double est = it == cost_us_.end() ? 200.0 : it->second;
    lanes_[Q0].q.push_back(Task{type, user_id, Q0, SteadyClock::now(), est, next_seq_++, std::move(fn)});
  }
  lanes_[Q0].cv.notify_one();
  return true;
}

bool Scheduler::submit_q1(uint16_t type, uint32_t user_id, Fn fn) {
  Lane* target;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (stopping_) return false;
    if (q1_outstanding_ >= cfg_.q1_capacity) {
      lanes_[Q1].st.rejected++;
      return false;  // backpressure: caller answers BUSY
    }
    q1_outstanding_++;
    target = cfg_.single_queue ? &lanes_[Q0] : &lanes_[Q1];
    target->q.push_back(Task{type, user_id, Q1, SteadyClock::now(), 0, next_seq_++, std::move(fn)});
  }
  target->cv.notify_one();
  return true;
}

void Scheduler::penalize(uint32_t user_id) {
  std::lock_guard<std::mutex> lk(mu_);
  penalty_until_[user_id] = SteadyClock::now() + cfg_.penalty_for;
}

bool Scheduler::is_penalized_locked(uint32_t uid, SteadyClock::time_point now) const {
  if (!uid) return false;
  auto it = penalty_until_.find(uid);
  return it != penalty_until_.end() && it->second > now;
}

bool Scheduler::pop(Lane& lane, bool sjf, std::unique_lock<std::mutex>& lk, Task& out) {
  lane.cv.wait(lk, [&] { return stopping_ || !lane.q.empty(); });
  if (lane.q.empty()) return false;  // stopping and drained
  size_t pick = 0;                   // FCFS default: front
  if (sjf && lane.q.size() > 1) {
    auto now = SteadyClock::now();
    // 1) Aging: the oldest task (front, FIFO arrival order) wins if it has
    //    waited past the threshold — this is what prevents starvation.
    if (now - lane.q.front().enqueued >= cfg_.aging) {
      pick = 0;
      // Count it as a boost only if SJF would clearly have chosen something
      // cheaper (>10% lower estimate) — i.e. aging actually changed the order.
      double c0 = lane.q.front().est_cost_us + (is_penalized_locked(lane.q.front().user_id, now) ? PENALTY_COST_US : 0);
      for (size_t i = 1; i < lane.q.size(); ++i) {
        double ci = lane.q[i].est_cost_us + (is_penalized_locked(lane.q[i].user_id, now) ? PENALTY_COST_US : 0);
        if (ci * 1.1 < c0) {
          lane.st.aging_boosts++;
          break;
        }
      }
    } else {
      // 2) SJF on estimated cost; penalized users sort last; ties by arrival.
      double best = 0;
      for (size_t i = 0; i < lane.q.size(); ++i) {
        double c = lane.q[i].est_cost_us + (is_penalized_locked(lane.q[i].user_id, now) ? PENALTY_COST_US : 0);
        if (i == 0 || c < best) {
          best = c;
          pick = i;
        }
      }
    }
  }
  out = std::move(lane.q[pick]);
  lane.q.erase(lane.q.begin() + static_cast<long>(pick));
  if (is_penalized_locked(out.user_id, SteadyClock::now()) && out.level == Q0) lanes_[Q0].st.penalized++;
  return true;
}

void Scheduler::worker(Lane* lane, bool sjf) {
  for (;;) {
    Task t;
    {
      std::unique_lock<std::mutex> lk(mu_);
      if (!pop(*lane, sjf, lk, t)) return;
    }
    auto start = SteadyClock::now();
    double wait_us = std::chrono::duration<double, std::micro>(start - t.enqueued).count();
    try {
      t.fn();
    } catch (...) {
      // never let a task kill a worker
    }
    double svc_us = std::chrono::duration<double, std::micro>(SteadyClock::now() - start).count();
    std::lock_guard<std::mutex> lk(mu_);
    record(lanes_[t.level], t, wait_us, svc_us);
    if (t.level == Q1) q1_outstanding_--;
    else {
      double& c = cost_us_.try_emplace(t.type, svc_us).first->second;
      c = 0.8 * c + 0.2 * svc_us;  // EWMA estimate for SJF
    }
  }
}

void Scheduler::record(Lane& lane, const Task&, double wait_us, double service_us) {
  lane.st.completed++;
  lane.service_total_us += service_us;
  if (lane.waits.size() < WAIT_SAMPLES) lane.waits.push_back(wait_us);
  else lane.waits[lane.wpos++ % WAIT_SAMPLES] = wait_us;
  lane.st.wait_max_us = std::max(lane.st.wait_max_us, wait_us);
}

QueueStats Scheduler::stats(Level l) const {
  std::lock_guard<std::mutex> lk(mu_);
  const Lane& lane = lanes_[l];
  QueueStats s = lane.st;
  s.depth = lane.q.size();
  if (l == Q1 && cfg_.single_queue) s.depth = q1_outstanding_;
  s.service_avg_us = s.completed ? lane.service_total_us / double(s.completed) : 0;
  if (!lane.waits.empty()) {
    std::vector<double> w = lane.waits;
    std::sort(w.begin(), w.end());
    auto at = [&](double p) { return w[static_cast<size_t>(p * double(w.size() - 1))]; };
    s.wait_p50_us = at(0.50);
    s.wait_p95_us = at(0.95);
    s.wait_p99_us = at(0.99);
  }
  return s;
}

void Scheduler::reset_stats() {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto& l : lanes_) {
    l.st = QueueStats{};
    l.waits.clear();
    l.wpos = 0;
    l.service_total_us = 0;
  }
}

void Scheduler::shutdown() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (stopping_ && threads_.empty()) return;
    stopping_ = true;
  }
  for (auto& l : lanes_) l.cv.notify_all();
  for (auto& t : threads_)
    if (t.joinable()) t.join();
  threads_.clear();
}

}  // namespace chat
