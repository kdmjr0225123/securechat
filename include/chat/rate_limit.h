// Token buckets for rate limiting (messages per user, failed logins per IP)
// and a per-account lockout tracker for brute-force protection.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

namespace chat {

using Clock = std::chrono::steady_clock;

class TokenBucket {
 public:
  TokenBucket(double capacity = 10, double refill_per_sec = 5)
      : cap_(capacity), rate_(refill_per_sec), tokens_(capacity), last_(Clock::now()) {}
  bool try_take(double n = 1) {
    refill();
    if (tokens_ < n) return false;
    tokens_ -= n;
    return true;
  }
  double tokens() {
    refill();
    return tokens_;
  }

 private:
  void refill() {
    auto now = Clock::now();
    double dt = std::chrono::duration<double>(now - last_).count();
    tokens_ = std::min(cap_, tokens_ + dt * rate_);
    last_ = now;
  }
  double cap_, rate_, tokens_;
  Clock::time_point last_;
};

// Keyed buckets (by user id or IP). Leaf lock.
template <typename K>
class RateLimiter {
 public:
  RateLimiter(double capacity, double refill_per_sec) : cap_(capacity), rate_(refill_per_sec) {}
  bool allow(const K& key, double cost = 1) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.try_emplace(key, cap_, rate_).first;
    return it->second.try_take(cost);
  }
  // True if a cost-sized token is available, without consuming it.
  bool available(const K& key, double cost = 1) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.try_emplace(key, cap_, rate_).first;
    return it->second.tokens() >= cost;
  }
  void reconfigure(double capacity, double refill_per_sec) {
    std::lock_guard<std::mutex> lk(mu_);
    cap_ = capacity;
    rate_ = refill_per_sec;
    buckets_.clear();
  }

 private:
  std::mutex mu_;
  double cap_, rate_;
  std::unordered_map<K, TokenBucket> buckets_;
};

// N consecutive failures => account locked for a cool-down. A success resets.
class LoginLockout {
 public:
  LoginLockout(int threshold, std::chrono::seconds lock_for) : threshold_(threshold), lock_for_(lock_for) {}

  // Seconds remaining if locked, else 0.
  long locked_for(const std::string& user) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = st_.find(user);
    if (it == st_.end()) return 0;
    auto now = Clock::now();
    if (it->second.locked_until > now)
      return std::chrono::duration_cast<std::chrono::seconds>(it->second.locked_until - now).count() + 1;
    return 0;
  }
  // Returns true if this failure triggered a lock.
  bool record_failure(const std::string& user) {
    std::lock_guard<std::mutex> lk(mu_);
    auto& s = st_[user];
    if (++s.failures >= threshold_) {
      s.failures = 0;
      s.locked_until = Clock::now() + lock_for_;
      return true;
    }
    return false;
  }
  void record_success(const std::string& user) {
    std::lock_guard<std::mutex> lk(mu_);
    st_.erase(user);
  }

 private:
  struct State {
    int failures = 0;
    Clock::time_point locked_until{};
  };
  std::mutex mu_;
  int threshold_;
  std::chrono::seconds lock_for_;
  std::unordered_map<std::string, State> st_;
};

}  // namespace chat
