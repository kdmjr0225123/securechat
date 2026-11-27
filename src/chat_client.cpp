#include "chat/chat_client.h"

#include "chat/logger.h"

namespace chat {

void ChatClient::connect(const std::string& host, uint16_t port) {
  install_push_router();
  rpc_.connect(host, port);
}

void ChatClient::connect_unix(const std::string& path) {
  install_push_router();
  rpc_.connect_unix(path);
}

void ChatClient::install_push_router() {
  rpc_.set_push_handler([this](const proto::Frame& f) {
    try {
      Reader r(f.payload);
      if (f.header.proc_id == rpc::PUSH_NEW_MESSAGE) {
        auto m = rpc::getChatMessage(r);
        if (on_msg_) on_msg_(m);
      } else if (f.header.proc_id == rpc::PUSH_MEMBER_EVENT) {
        auto e = rpc::getMemberEvent(r);
        if (on_member_) on_member_(e);
      }
    } catch (const MarshalError& e) {
      LOG_WARN("bad push payload: " << e.what());
    }
  });
}

void ChatClient::onMessage(std::function<void(const rpc::ChatMessage&)> f) { on_msg_ = std::move(f); }
void ChatClient::onMemberEvent(std::function<void(const rpc::MemberEvent&)> f) { on_member_ = std::move(f); }

ChatClient::LoginResult ChatClient::login(const std::string& username, const std::string& credential) {
  Writer w;
  w.putString(username).putString(credential);
  auto res = rpc_.call(rpc::LOGIN, w.bytes());
  Reader r(res);
  LoginResult out;
  out.token = r.getString(64);
  out.user_id = r.getU32();
  return out;
}

std::vector<rpc::GroupInfo> ChatClient::listGroups() {
  auto res = rpc_.call(rpc::LIST_GROUPS, {});
  Reader r(res);
  return r.getVector<rpc::GroupInfo>([](Reader& rr) { return rpc::getGroupInfo(rr); });
}

uint32_t ChatClient::createGroup(const std::string& name) {
  Writer w;
  w.putString(name);
  auto res = rpc_.call(rpc::CREATE_GROUP, w.bytes());
  Reader r(res);
  return r.getU32();
}

std::vector<rpc::ChatMessage> ChatClient::joinGroup(uint32_t group_id) {
  Writer w;
  w.putU32(group_id);
  auto res = rpc_.call(rpc::JOIN_GROUP, w.bytes());
  Reader r(res);
  return r.getVector<rpc::ChatMessage>([](Reader& rr) { return rpc::getChatMessage(rr); });
}

ChatClient::SendResult ChatClient::sendMessage(uint32_t group_id, const std::string& text) {
  Writer w;
  w.putU32(group_id).putString(text);
  auto res = rpc_.call(rpc::SEND_MESSAGE, w.bytes());
  Reader r(res);
  SendResult out;
  out.msg_id = r.getU64();
  out.timestamp_ms = r.getU64();
  return out;
}

void ChatClient::leaveGroup(uint32_t group_id) {
  Writer w;
  w.putU32(group_id);
  auto res = rpc_.call(rpc::LEAVE_GROUP, w.bytes());
  Reader r(res);
  (void)r.getU8();
}

uint64_t ChatClient::askBot(uint32_t group_id, const std::string& prompt) {
  Writer w;
  w.putU32(group_id).putString(prompt);
  auto res = rpc_.call(rpc::ASK_BOT, w.bytes());
  Reader r(res);
  return r.getU64();
}

}  // namespace chat
