// LRU+TTL cache and circular history buffer tests.
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "chat/cache.h"
#include "chat/ring_buffer.h"
#include "test_util.h"

using namespace chat;
using ms = std::chrono::milliseconds;

TEST("hit / miss accounting") {
  LruTtlCache<int, std::string> c(4, ms(10000));
  CHECK(!c.get(1));
  c.put(1, "one");
  CHECK(c.get(1) == std::string("one"));
  auto s = c.stats();
  CHECK(s.hits == 1 && s.misses == 1 && s.size == 1);
}

TEST("capacity bound: least recently USED is evicted, not least recently inserted") {
  LruTtlCache<int, int> c(3, ms(10000));
  c.put(1, 1);
  c.put(2, 2);
  c.put(3, 3);
  c.get(1);     // 1 is now most recent; 2 is LRU
  c.put(4, 4);  // evicts 2
  CHECK(c.get(1) && c.get(3) && c.get(4));
  CHECK(!c.get(2));
  CHECK(c.stats().evictions == 1 && c.stats().size == 3);
}

TEST("TTL: entries expire and count as misses") {
  LruTtlCache<int, int> c(8, ms(50));
  c.put(1, 1);
  CHECK(c.get(1));
  std::this_thread::sleep_for(ms(70));
  CHECK(!c.get(1));
  CHECK(c.stats().expirations == 1 && c.stats().size == 0);
}

TEST("put refreshes value and TTL; invalidate removes") {
  LruTtlCache<int, int> c(8, ms(80));
  c.put(1, 1);
  std::this_thread::sleep_for(ms(50));
  c.put(1, 2);  // refresh
  std::this_thread::sleep_for(ms(50));
  CHECK(c.get(1) == 2);
  c.invalidate(1);
  CHECK(!c.get(1));
  CHECK(c.stats().invalidations == 1);
}

TEST("unique_ptr ownership: shared values freed on eviction (no leaks under ASan)") {
  auto v = std::make_shared<std::vector<uint8_t>>(1000, 7);
  std::weak_ptr<std::vector<uint8_t>> watch = v;
  {
    LruTtlCache<int, std::shared_ptr<std::vector<uint8_t>>> c(1, ms(10000));
    c.put(1, v);
    v.reset();
    CHECK(!watch.expired());  // cache holds it
    c.put(2, std::make_shared<std::vector<uint8_t>>(1));  // evicts 1
    CHECK(watch.expired());   // freed on eviction
  }
}

TEST("concurrent get/put from 8 threads stays consistent") {
  LruTtlCache<int, int> c(64, ms(10000));
  std::vector<std::thread> ts;
  for (int t = 0; t < 8; ++t)
    ts.emplace_back([&, t] {
      for (int i = 0; i < 5000; ++i) {
        int k = (i * 7 + t) % 128;
        if (auto v = c.get(k)) CHECK(*v == k * 3);
        else c.put(k, k * 3);
      }
    });
  for (auto& t : ts) t.join();
  auto s = c.stats();
  CHECK(s.size <= 64 && s.hits + s.misses == 40000);
}

TEST("ring buffer: fixed size, oldest dropped, order preserved") {
  RingBuffer<int> rb(50);
  for (int i = 0; i < 120; ++i) rb.push(i);
  auto v = rb.snapshot();
  CHECK(v.size() == 50 && v.front() == 70 && v.back() == 119);
  for (size_t i = 1; i < v.size(); ++i) CHECK(v[i] == v[i - 1] + 1);
}

int main() { return t::run_all(); }
