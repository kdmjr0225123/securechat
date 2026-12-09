// Scripted HTTP/1.1 server on 127.0.0.1 for Vertex AI client tests.
// Each accepted request pops the next scripted reply (status, body, delay);
// when the script is empty it answers with `fallback`. Requests are recorded.
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct FakeReply {
  int status = 200;
  std::string body;
  int delay_ms = 0;
};

inline std::string vertex_ok(const std::string& text, int in_tok = 12, int out_tok = 7) {
  std::string esc;
  for (char c : text) {
    if (c == '"' || c == '\\') esc += '\\', esc += c;
    else if (static_cast<unsigned char>(c) < 0x20) {
      char b[8];
      std::snprintf(b, sizeof b, "\\u%04x", static_cast<unsigned char>(c));
      esc += b;
    } else esc += c;
  }
  return "{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"" + esc +
         "\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":" + std::to_string(in_tok) +
         ",\"candidatesTokenCount\":" + std::to_string(out_tok) + "}}";
}

class FakeHttp {
 public:
  struct Request {
    std::string head, body;
  };

  FakeHttp() {
    fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::listen(fd_, 64);
    socklen_t len = sizeof a;
    ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len);
    port_ = ntohs(a.sin_port);
    th_ = std::thread([this] { loop(); });
  }
  ~FakeHttp() {
    stop_ = true;
    th_.join();
    for (auto& t : workers_) t.join();
    ::close(fd_);
  }

  std::string base() const { return "http://127.0.0.1:" + std::to_string(port_); }
  void script(std::vector<FakeReply> r) {
    std::lock_guard<std::mutex> lk(mu_);
    script_.assign(r.begin(), r.end());
  }
  void fallback(FakeReply r) {
    std::lock_guard<std::mutex> lk(mu_);
    fallback_ = std::move(r);
  }
  std::vector<Request> requests() {
    std::lock_guard<std::mutex> lk(mu_);
    return reqs_;
  }
  size_t count() {
    std::lock_guard<std::mutex> lk(mu_);
    return reqs_.size();
  }

 private:
  void loop() {
    while (!stop_) {
      pollfd p{fd_, POLLIN, 0};
      if (::poll(&p, 1, 50) <= 0) continue;
      int c = ::accept(fd_, nullptr, nullptr);
      if (c < 0) continue;
      std::lock_guard<std::mutex> lk(wmu_);
      workers_.emplace_back([this, c] { serve(c); });
    }
  }
  void serve(int c) {
    std::string buf;
    char tmp[4096];
    size_t hdr_end = std::string::npos, need = 0;
    for (;;) {
      ssize_t n = ::recv(c, tmp, sizeof tmp, 0);
      if (n <= 0) {
        ::close(c);
        return;
      }
      buf.append(tmp, static_cast<size_t>(n));
      if (hdr_end == std::string::npos) {
        hdr_end = buf.find("\r\n\r\n");
        if (hdr_end != std::string::npos) {
          auto cl = buf.find("Content-Length:");
          if (cl == std::string::npos) cl = buf.find("content-length:");
          need = cl == std::string::npos ? 0 : std::stoul(buf.substr(cl + 15));
        }
      }
      if (hdr_end != std::string::npos && buf.size() >= hdr_end + 4 + need) break;
    }
    FakeReply r;
    {
      std::lock_guard<std::mutex> lk(mu_);
      reqs_.push_back({buf.substr(0, hdr_end), buf.substr(hdr_end + 4, need)});
      if (!script_.empty()) {
        r = script_.front();
        script_.pop_front();
      } else {
        r = fallback_;
      }
    }
    if (r.delay_ms) std::this_thread::sleep_for(std::chrono::milliseconds(r.delay_ms));
    std::string resp = "HTTP/1.1 " + std::to_string(r.status) + " X\r\nContent-Type: application/json\r\nContent-Length: " +
                       std::to_string(r.body.size()) + "\r\nConnection: close\r\n\r\n" + r.body;
    ::send(c, resp.data(), resp.size(), MSG_NOSIGNAL);
    ::close(c);
  }

  int fd_ = -1;
  uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread th_;
  std::mutex wmu_;
  std::vector<std::thread> workers_;
  std::mutex mu_;
  std::deque<FakeReply> script_;
  FakeReply fallback_{200, vertex_ok("fallback answer"), 0};
  std::vector<Request> reqs_;
};
