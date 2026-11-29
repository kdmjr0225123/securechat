// LRU + TTL cache. Fixed capacity: inserting into a full cache evicts the
// least recently used entry; entries older than the TTL are treated as misses
// and dropped. Entries are owned by std::unique_ptr inside a std::list (the
// recency order) with an index from key to list position, so get/put/evict
// are O(1) and nothing leaks (checked under ASan).
//
// Thread-safe with one internal mutex — a LEAF lock in our ordering: callers
// may hold a group lock when they call in, but the cache never calls out.
#pragma once

#include <chrono>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>

namespace chat {

struct CacheStats {
  uint64_t hits = 0, misses = 0, evictions = 0, expirations = 0, invalidations = 0;
  size_t size = 0, capacity = 0;
  double hit_rate() const { return hits + misses ? double(hits) / double(hits + misses) : 0.0; }
};

template <typename K, typename V, typename Hash = std::hash<K>>
class LruTtlCache {
 public:
  using Clock = std::chrono::steady_clock;

  LruTtlCache(size_t capacity, std::chrono::milliseconds ttl) : cap_(capacity ? capacity : 1), ttl_(ttl) {}

  std::optional<V> get(const K& k) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = idx_.find(k);
    if (it == idx_.end()) {
      stats_.misses++;
      return std::nullopt;
    }
    auto lit = it->second;
    if (Clock::now() >= (*lit)->expires) {
      stats_.expirations++;
      stats_.misses++;
      lru_.erase(lit);
      idx_.erase(it);
      return std::nullopt;
    }
    lru_.splice(lru_.begin(), lru_, lit);  // mark most recently used
    stats_.hits++;
    return (*lit)->value;
  }

  void put(const K& k, V v) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = idx_.find(k);
    if (it != idx_.end()) {
      (*it->second)->value = std::move(v);
      (*it->second)->expires = Clock::now() + ttl_;
      lru_.splice(lru_.begin(), lru_, it->second);
      return;
    }
    if (lru_.size() >= cap_) {
      idx_.erase(lru_.back()->key);
      lru_.pop_back();  // unique_ptr frees the entry
      stats_.evictions++;
    }
    lru_.push_front(std::make_unique<Entry>(Entry{k, std::move(v), Clock::now() + ttl_}));
    idx_[k] = lru_.begin();
  }

  void invalidate(const K& k) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = idx_.find(k);
    if (it == idx_.end()) return;
    lru_.erase(it->second);
    idx_.erase(it);
    stats_.invalidations++;
  }

  CacheStats stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    CacheStats s = stats_;
    s.size = lru_.size();
    s.capacity = cap_;
    return s;
  }

 private:
  struct Entry {
    K key;
    V value;
    Clock::time_point expires;
  };
  mutable std::mutex mu_;
  std::list<std::unique_ptr<Entry>> lru_;  // front = most recent
  std::unordered_map<K, typename std::list<std::unique_ptr<Entry>>::iterator, Hash> idx_;
  size_t cap_;
  std::chrono::milliseconds ttl_;
  CacheStats stats_;
};

}  // namespace chat
