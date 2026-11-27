// Server side of the RPC layer: dispatch table + duplicate-request table.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "chat/marshal.h"
#include "chat/protocol.h"
#include "chat/rpc.h"

namespace chat {

// At-most-once support. Keyed by (session, request_id). Bounded in size
// (FIFO eviction) and by age (TTL). An entry is IN_PROGRESS while the handler
// runs, so a retry that races with the original execution is dropped instead
// of executing the handler a second time.
class DedupTable {
 public:
  struct Key {
    uint64_t session;
    uint32_t request_id;
    bool operator==(const Key& o) const { return session == o.session && request_id == o.request_id; }
  };
  enum class State { NEW, IN_PROGRESS, DONE };

  DedupTable(size_t capacity, std::chrono::seconds ttl) : cap_(capacity), ttl_(ttl) {}

  // Atomically: if key unseen, mark IN_PROGRESS and return NEW. If DONE, copy
  // the cached response into *cached.
  State begin(const Key& k, proto::Frame* cached);
  void complete(const Key& k, const proto::Frame& response);
  void erase_session(uint64_t session);

  uint64_t hits() const { return hits_.load(); }
  size_t size() const;

 private:
  struct KeyHash {
    size_t operator()(const Key& k) const {
      return std::hash<uint64_t>()(k.session * 0x9E3779B97F4A7C15ULL ^ k.request_id);
    }
  };
  struct Entry {
    State state;
    proto::Frame response;
    std::chrono::steady_clock::time_point created;
  };
  void evict_locked(std::chrono::steady_clock::time_point now);

  mutable std::mutex mu_;  // leaf lock
  std::unordered_map<Key, Entry, KeyHash> map_;
  std::deque<Key> order_;  // insertion order for FIFO/TTL eviction
  size_t cap_;
  std::chrono::seconds ttl_;
  std::atomic<uint64_t> hits_{0};
};

// proc_id -> handler. Handlers receive the unmarshalled request (a Reader over
// the payload) plus the caller's context, return the marshalled result, and
// signal failure by throwing rpc::RpcError.
template <typename Ctx>
class Dispatcher {
 public:
  using Handler = std::function<std::vector<uint8_t>(Ctx&, Reader&)>;

  void add(uint16_t proc, Handler h) { table_[proc] = std::move(h); }

  // Always returns a RESPONSE or ERROR frame for the given request.
  proto::Frame dispatch(Ctx& ctx, const proto::Frame& req) const {
    proto::Frame resp;
    resp.header.request_id = req.header.request_id;
    resp.header.proc_id = req.header.proc_id;
    auto fail = [&](rpc::ErrorCode c, const std::string& m) {
      resp.header.type = proto::MsgType::ERROR;
      resp.payload = rpc::encodeError(c, m);
      return resp;
    };
    auto it = table_.find(req.header.proc_id);
    if (it == table_.end()) return fail(rpc::ErrorCode::UNKNOWN_PROC, "unknown proc_id");
    try {
      Reader r(req.payload);
      resp.payload = it->second(ctx, r);
      resp.header.type = proto::MsgType::RESPONSE;
      return resp;
    } catch (const rpc::RpcError& e) {
      return fail(e.code, e.what());
    } catch (const MarshalError& e) {
      return fail(rpc::ErrorCode::BAD_REQUEST, e.what());
    } catch (const std::exception& e) {
      return fail(rpc::ErrorCode::INTERNAL, "internal error");
    }
  }

 private:
  std::unordered_map<uint16_t, Handler> table_;
};

}  // namespace chat
