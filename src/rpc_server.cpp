#include "chat/rpc_server.h"

namespace chat {

namespace rpc {
const char* to_string(ErrorCode c) {
  switch (c) {
    case ErrorCode::OK: return "OK";
    case ErrorCode::UNKNOWN_PROC: return "UNKNOWN_PROC";
    case ErrorCode::BAD_REQUEST: return "BAD_REQUEST";
    case ErrorCode::NOT_AUTHENTICATED: return "NOT_AUTHENTICATED";
    case ErrorCode::NOT_FOUND: return "NOT_FOUND";
    case ErrorCode::NOT_MEMBER: return "NOT_MEMBER";
    case ErrorCode::ALREADY_EXISTS: return "ALREADY_EXISTS";
    case ErrorCode::NOT_IMPLEMENTED: return "NOT_IMPLEMENTED";
    case ErrorCode::BUSY: return "BUSY";
    case ErrorCode::INTERNAL: return "INTERNAL";
    case ErrorCode::TIMEOUT: return "TIMEOUT";
    case ErrorCode::CONNECTION_LOST: return "CONNECTION_LOST";
  }
  return "?";
}
const char* proc_name(uint16_t p) {
  switch (p) {
    case LOGIN: return "Login";
    case LIST_GROUPS: return "ListGroups";
    case CREATE_GROUP: return "CreateGroup";
    case JOIN_GROUP: return "JoinGroup";
    case SEND_MESSAGE: return "SendMessage";
    case LEAVE_GROUP: return "LeaveGroup";
    case ASK_BOT: return "AskBot";
    case PUSH_NEW_MESSAGE: return "Push:NewMessage";
    case PUSH_MEMBER_EVENT: return "Push:MemberEvent";
  }
  return "Unknown";
}
}  // namespace rpc

DedupTable::State DedupTable::begin(const Key& k, proto::Frame* cached) {
  std::lock_guard<std::mutex> lk(mu_);
  auto now = std::chrono::steady_clock::now();
  auto it = map_.find(k);
  if (it != map_.end() && now - it->second.created <= ttl_) {
    hits_++;
    if (it->second.state == State::DONE && cached) *cached = it->second.response;
    return it->second.state;
  }
  if (it != map_.end()) map_.erase(it);  // expired
  evict_locked(now);
  map_[k] = Entry{State::IN_PROGRESS, {}, now};
  order_.push_back(k);
  return State::NEW;
}

void DedupTable::complete(const Key& k, const proto::Frame& response) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = map_.find(k);
  if (it == map_.end()) return;  // session erased meanwhile
  it->second.state = State::DONE;
  it->second.response = response;
}

void DedupTable::erase_session(uint64_t session) {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = map_.begin(); it != map_.end();) {
    if (it->first.session == session)
      it = map_.erase(it);
    else
      ++it;
  }
  // order_ may hold stale keys; evict_locked skips keys no longer in map_.
}

size_t DedupTable::size() const {
  std::lock_guard<std::mutex> lk(mu_);
  return map_.size();
}

void DedupTable::evict_locked(std::chrono::steady_clock::time_point now) {
  while (!order_.empty()) {
    const Key& k = order_.front();
    auto it = map_.find(k);
    if (it == map_.end()) {  // stale (erased session)
      order_.pop_front();
      continue;
    }
    bool expired = now - it->second.created > ttl_;
    bool over_cap = map_.size() >= cap_;
    if (!expired && !over_cap) break;
    map_.erase(it);
    order_.pop_front();
  }
}

}  // namespace chat
