#include "chat/logger.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <mutex>

namespace chat::log {

namespace {
std::mutex g_mu;
std::atomic<int> g_level{static_cast<int>(Level::INFO)};
const char* name(Level l) {
  switch (l) {
    case Level::DEBUG: return "DEBUG";
    case Level::INFO: return "INFO ";
    case Level::WARN: return "WARN ";
    case Level::ERROR: return "ERROR";
  }
  return "?";
}
}  // namespace

void set_level(Level l) { g_level = static_cast<int>(l); }

void write(Level l, const std::string& msg) {
  if (static_cast<int>(l) < g_level.load()) return;
  using namespace std::chrono;
  auto now = system_clock::now();
  std::time_t t = system_clock::to_time_t(now);
  auto ms = duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000;
  std::tm tm{};
  localtime_r(&t, &tm);
  char ts[32];
  std::strftime(ts, sizeof ts, "%H:%M:%S", &tm);
  std::lock_guard<std::mutex> lk(g_mu);
  std::fprintf(stderr, "%s.%03lld [%s] %s\n", ts, static_cast<long long>(ms), name(l), msg.c_str());
}

std::string sanitize(const std::string& s, size_t max_len) {
  std::string out;
  out.reserve(s.size() < max_len ? s.size() : max_len);
  for (char c : s) {
    if (out.size() >= max_len) {
      out += "...";
      break;
    }
    unsigned char u = static_cast<unsigned char>(c);
    out += (u < 0x20 || u == 0x7f) ? '?' : c;
  }
  return out;
}

}  // namespace chat::log
