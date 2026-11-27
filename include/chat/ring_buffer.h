// Fixed-capacity circular buffer for per-group history. Not thread-safe by
// itself — the owning Group's shared_mutex protects it.
#pragma once

#include <cstddef>
#include <vector>

namespace chat {

template <typename T>
class RingBuffer {
 public:
  explicit RingBuffer(size_t capacity) : buf_(capacity) {}

  void push(T v) {
    buf_[head_] = std::move(v);
    head_ = (head_ + 1) % buf_.size();
    if (size_ < buf_.size()) ++size_;
  }

  // Oldest -> newest.
  std::vector<T> snapshot() const {
    std::vector<T> out;
    out.reserve(size_);
    size_t start = (head_ + buf_.size() - size_) % buf_.size();
    for (size_t i = 0; i < size_; ++i) out.push_back(buf_[(start + i) % buf_.size()]);
    return out;
  }

  size_t size() const { return size_; }
  size_t capacity() const { return buf_.size(); }

 private:
  std::vector<T> buf_;
  size_t head_ = 0;
  size_t size_ = 0;
};

}  // namespace chat
