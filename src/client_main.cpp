// chat_client: line-oriented CLI over the RPC stubs. Works interactively or
// with piped stdin (used by tests/run_demo.sh).
//
//   /list                     list groups
//   /create <name>            create a group (you become its owner)
//   /join <id>                join a group (replays history) and make it current
//   /switch <id>              make an already-joined group current (replays history)
//   /leave <id>               leave a group
//   /role <user> <role>       set a role in the current group (banned|muted|member|moderator|owner)
//   @bot <question>           ask the assistant (answer is posted to the group)
//   /summarize                private summary of the current group
//   /sleep <ms>               pause (scripting)
//   /quit                     exit
//   anything else             send to the current group
//
// Password: $CHAT_PASSWORD if set, otherwise prompted with echo off.
#include <termios.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>

#include "chat/chat_client.h"

namespace {
std::mutex g_out_mu;

std::string hhmmss(uint64_t ms) {
  std::time_t t = static_cast<std::time_t>(ms / 1000);
  std::tm tm{};
  localtime_r(&t, &tm);
  char buf[16];
  std::strftime(buf, sizeof buf, "%H:%M:%S", &tm);
  return buf;
}

void print_msg(const chat::rpc::ChatMessage& m, const char* tag = "") {
  std::lock_guard<std::mutex> lk(g_out_mu);
  std::cout << tag << "[group " << m.group_id << "] " << hhmmss(m.timestamp_ms) << " " << m.sender_name << "(uid "
            << m.sender_id << "): " << m.text << "  #" << m.msg_id << std::endl;
}
void say(const std::string& s) {
  std::lock_guard<std::mutex> lk(g_out_mu);
  std::cout << s << std::endl;
}

std::string read_password() {
  if (const char* p = std::getenv("CHAT_PASSWORD")) return p;
  std::cerr << "password: " << std::flush;
  termios old{};
  bool tty = tcgetattr(STDIN_FILENO, &old) == 0;
  if (tty) {
    termios t = old;
    t.c_lflag &= static_cast<tcflag_t>(~ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &t);
  }
  std::string pw;
  std::getline(std::cin, pw);
  if (tty) tcsetattr(STDIN_FILENO, TCSANOW, &old);
  std::cerr << "\n";
  return pw;
}
}  // namespace

int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  std::string host = "127.0.0.1", user, unix_path, ca = "certs/server.crt";
  uint16_t port = 9000;
  bool use_tls = true;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--host" && i + 1 < argc) host = argv[++i];
    else if (a == "--port" && i + 1 < argc) port = static_cast<uint16_t>(std::stoi(argv[++i]));
    else if (a == "--unix" && i + 1 < argc) unix_path = argv[++i];
    else if (a == "--user" && i + 1 < argc) user = argv[++i];
    else if (a == "--ca" && i + 1 < argc) ca = argv[++i];
    else if (a == "--no-tls") use_tls = false;
  }
  if (user.empty()) {
    std::cerr << "usage: chat_client --user NAME [--host H] [--port P | --unix PATH] [--ca server.crt] [--no-tls]\n";
    return 2;
  }

  chat::ChatClient c;
  c.onMessage([](const chat::rpc::ChatMessage& m) { print_msg(m); });
  c.onBotPrivate([](const chat::rpc::ChatMessage& m) { print_msg(m, "(private) "); });
  c.onMemberEvent([](const chat::rpc::MemberEvent& e) {
    say("* " + e.username + (e.joined ? " joined" : " left") + " group " + std::to_string(e.group_id));
  });

  try {
    if (!unix_path.empty()) c.connect_unix(unix_path);
    else c.connect(host, port, use_tls ? chat::TlsContext::client(ca) : nullptr);
    std::string pw = read_password();
    auto lr = c.login(user, pw);
    say("logged in as " + user + " (uid " + std::to_string(lr.user_id) + ", " + c.rpc().transport_info() +
        ", session " + std::to_string(lr.ttl_s / 60) + " min)");
  } catch (const chat::rpc::RpcError& e) {
    std::cerr << "login failed: " << chat::rpc::to_string(e.code) << ": " << e.what() << "\n";
    return 1;
  } catch (const std::exception& e) {
    std::cerr << "connect failed: " << e.what() << "\n";
    return 1;
  }

  uint32_t current = 0;
  std::set<uint32_t> joined;
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    std::istringstream ss(line);
    std::string cmd;
    ss >> cmd;
    std::string rest;
    std::getline(ss, rest);
    if (!rest.empty() && rest[0] == ' ') rest.erase(0, 1);
    try {
      if (cmd == "/quit") break;
      else if (cmd == "/list") {
        auto gs = c.listGroups();
        say("groups (" + std::to_string(gs.size()) + "):");
        for (auto& g : gs)
          say("  " + std::to_string(g.id) + "  " + g.name + "  members=" + std::to_string(g.member_count) +
              (joined.count(g.id) ? "  [joined]" : "") + (g.id == current ? "  <- current" : ""));
      } else if (cmd == "/create") {
        say("created group " + rest + " id=" + std::to_string(c.createGroup(rest)));
      } else if (cmd == "/join" || cmd == "/switch") {
        uint32_t gid = static_cast<uint32_t>(std::stoul(rest));
        if (cmd == "/switch" && !joined.count(gid)) {
          say("not a member of " + rest + "; use /join");
          continue;
        }
        auto hist = c.joinGroup(gid);
        joined.insert(gid);
        current = gid;
        say("== now in group " + rest + " — " + std::to_string(hist.size()) + " messages of history ==");
        for (auto& m : hist) print_msg(m, "  (history) ");
      } else if (cmd == "/leave") {
        uint32_t gid = static_cast<uint32_t>(std::stoul(rest));
        c.leaveGroup(gid);
        joined.erase(gid);
        if (current == gid) current = 0;
        say("left group " + rest);
      } else if (cmd == "/role") {
        std::istringstream rs(rest);
        std::string who, role_s;
        rs >> who >> role_s;
        chat::rpc::Role role;
        if (!chat::rpc::parse_role(role_s, role)) {
          say("roles: banned muted member moderator owner");
          continue;
        }
        c.setRole(current, who, role);
        say("set " + who + " to " + role_s + " in group " + std::to_string(current));
      } else if (cmd == "@bot" || cmd == "/summarize") {
        if (!current) {
          say("join a group first");
          continue;
        }
        c.askBot(current, cmd == "/summarize" ? "/summarize" : rest);
        say("  (asked the assistant; answer will appear shortly)");
      } else if (cmd == "/sleep") {
        std::this_thread::sleep_for(std::chrono::milliseconds(std::stoi(rest)));
      } else if (cmd[0] == '/') {
        say("unknown command " + cmd);
      } else {
        if (!current) {
          say("join a group first (/join <id>)");
          continue;
        }
        auto r = c.sendMessage(current, line);
        say("  sent #" + std::to_string(r.msg_id) + " to group " + std::to_string(current));
      }
    } catch (const chat::rpc::RpcError& e) {
      say(std::string("error: ") + chat::rpc::to_string(e.code) + ": " + e.what());
    } catch (const std::exception& e) {
      say(std::string("error: ") + e.what());
    }
  }
  c.close();
  return 0;
}
