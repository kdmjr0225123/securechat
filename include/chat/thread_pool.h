// Fixed-size worker pool with a FIFO task queue (mutex + condition variable).
// Step 6 replaces the single FIFO with the multilevel scheduler (Q0/Q1).
#pragma once

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace chat {

class ThreadPool {
 public:
  explicit ThreadPool(size_t n) {
    for (size_t i = 0; i < n; ++i) workers_.emplace_back([this] { run(); });
  }
  ~ThreadPool() { shutdown(); }
  ThreadPool(const ThreadPool&) = delete;
  ThreadPool& operator=(const ThreadPool&) = delete;

  // Returns false if the pool is shutting down.
  bool submit(std::function<void()> task) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (stopping_) return false;
      q_.push_back(std::move(task));
    }
    cv_.notify_one();
    return true;
  }

  // Drains queued tasks, then joins workers. Idempotent.
  void shutdown() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (stopping_ && workers_.empty()) return;
      stopping_ = true;
    }
    cv_.notify_all();
    for (auto& t : workers_)
      if (t.joinable()) t.join();
    workers_.clear();
  }

  size_t queued() const {
    std::lock_guard<std::mutex> lk(mu_);
    return q_.size();
  }

 private:
  void run() {
    for (;;) {
      std::function<void()> task;
      {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [this] { return stopping_ || !q_.empty(); });
        if (q_.empty()) return;  // stopping and drained
        task = std::move(q_.front());
        q_.pop_front();
      }
      try {
        task();
      } catch (...) {
        // A task must never kill a worker thread.
      }
    }
  }

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::function<void()>> q_;
  std::vector<std::thread> workers_;
  bool stopping_ = false;
};

}  // namespace chat
