// Client stubs: ordinary-looking C++ functions over the RPC layer.
//
//   std::vector<GroupInfo> groups = client.listGroups();
//   client.joinGroup(42);
//
// Each stub marshals its arguments, calls RpcClient::call (fresh request_id,
// blocks until the matching response or timeout, retries with backoff), and
// unmarshals the result. Errors surface as rpc::RpcError.
#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "chat/rpc.h"
#include "chat/rpc_client.h"
#include "chat/transport.h"

namespace chat {

class ChatClient {
 public:
  struct LoginResult {
    sec::Token token{};
    uint32_t user_id = 0;
    uint32_t ttl_s = 0;
  };
  struct SendResult {
    uint64_t msg_id = 0;
    uint64_t timestamp_ms = 0;
  };

  // tls == nullptr => plaintext TCP (capture demo only).
  void connect(const std::string& host, uint16_t port, std::shared_ptr<TlsContext> tls = nullptr);
  void connect_unix(const std::string& path);
  void close() { rpc_.close(); }

  LoginResult login(const std::string& username, const std::string& password);
  std::vector<rpc::GroupInfo> listGroups();
  uint32_t createGroup(const std::string& name);
  std::vector<rpc::ChatMessage> joinGroup(uint32_t group_id);
  SendResult sendMessage(uint32_t group_id, const std::string& text);
  void leaveGroup(uint32_t group_id);
  uint64_t askBot(uint32_t group_id, const std::string& prompt);  // "/summarize" => private summary
  void setRole(uint32_t group_id, const std::string& username, rpc::Role role);

  // PUSH callbacks run on the receiver thread.
  void onMessage(std::function<void(const rpc::ChatMessage&)> f);
  void onMemberEvent(std::function<void(const rpc::MemberEvent&)> f);
  void onBotPrivate(std::function<void(const rpc::ChatMessage&)> f);

  RpcClient& rpc() { return rpc_; }

 private:
  void install_push_router();
  RpcClient rpc_;
  std::function<void(const rpc::ChatMessage&)> on_msg_, on_private_;
  std::function<void(const rpc::MemberEvent&)> on_member_;
};

}  // namespace chat
