// Marshalling: Writer/Reader used by BOTH client stubs and server handlers.
// Integers are big-endian; strings and vectors are length-prefixed (u32).
// Reader throws MarshalError on any underrun, so a truncated or lying payload
// can never read past the buffer.
//
// Why not send raw pointers? A pointer is an address in the sender's address
// space; it is meaningless (and dangerous) in the receiver's process.
#pragma once

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace chat {

struct MarshalError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

class Writer {
 public:
  Writer& putU8(uint8_t v) { buf_.push_back(v); return *this; }
  Writer& putU16(uint16_t v) { return putBE(v, 2); }
  Writer& putU32(uint32_t v) { return putBE(v, 4); }
  Writer& putU64(uint64_t v) { return putBE(v, 8); }
  Writer& putString(const std::string& s) {
    putU32(static_cast<uint32_t>(s.size()));
    buf_.insert(buf_.end(), s.begin(), s.end());
    return *this;
  }
  template <typename T, typename Fn>
  Writer& putVector(const std::vector<T>& v, Fn&& putOne) {
    putU32(static_cast<uint32_t>(v.size()));
    for (const auto& e : v) putOne(*this, e);
    return *this;
  }
  const std::vector<uint8_t>& bytes() const { return buf_; }
  std::vector<uint8_t> take() { return std::move(buf_); }

 private:
  Writer& putBE(uint64_t v, int n) {
    for (int i = n - 1; i >= 0; --i) buf_.push_back(static_cast<uint8_t>(v >> (8 * i)));
    return *this;
  }
  std::vector<uint8_t> buf_;
};

class Reader {
 public:
  Reader(const uint8_t* data, size_t len) : p_(data), len_(len) {}
  explicit Reader(const std::vector<uint8_t>& v) : Reader(v.data(), v.size()) {}

  uint8_t getU8() { return static_cast<uint8_t>(getBE(1)); }
  uint16_t getU16() { return static_cast<uint16_t>(getBE(2)); }
  uint32_t getU32() { return static_cast<uint32_t>(getBE(4)); }
  uint64_t getU64() { return getBE(8); }

  std::string getString(size_t max_len = 64 * 1024) {
    uint32_t n = getU32();
    if (n > max_len) throw MarshalError("string too long");
    need(n);
    std::string s(reinterpret_cast<const char*>(p_ + off_), n);
    off_ += n;
    return s;
  }

  // max_count bounds allocation: a hostile count of 4 billion must not reserve memory.
  template <typename T, typename Fn>
  std::vector<T> getVector(Fn&& getOne, size_t max_count = 10000) {
    uint32_t n = getU32();
    if (n > max_count) throw MarshalError("vector too long");
    std::vector<T> v;
    v.reserve(n);
    for (uint32_t i = 0; i < n; ++i) v.push_back(getOne(*this));
    return v;
  }

  size_t remaining() const { return len_ - off_; }
  void expectEnd() const {
    if (off_ != len_) throw MarshalError("trailing bytes in payload");
  }

 private:
  void need(size_t n) const {
    if (n > len_ - off_) throw MarshalError("buffer underrun");
  }
  uint64_t getBE(int n) {
    need(static_cast<size_t>(n));
    uint64_t v = 0;
    for (int i = 0; i < n; ++i) v = (v << 8) | p_[off_ + i];
    off_ += n;
    return v;
  }
  const uint8_t* p_;
  size_t len_;
  size_t off_ = 0;
};

}  // namespace chat
