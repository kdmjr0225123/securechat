// Minimal thread-safe stderr logger. Replaced by the separate log-service
// process (Step 5); call sites stay the same.
#pragma once

#include <sstream>
#include <string>

namespace chat::log {

enum class Level { DEBUG, INFO, WARN, ERROR };
void set_level(Level l);
void write(Level l, const std::string& msg);

// Strip newlines/control chars so user text cannot forge log lines.
std::string sanitize(const std::string& s, size_t max_len = 200);

}  // namespace chat::log

#define CHAT_LOG(level, expr)                         \
  do {                                                \
    std::ostringstream _chat_log_os;                  \
    _chat_log_os << expr;                             \
    ::chat::log::write(level, _chat_log_os.str());    \
  } while (0)
#define LOG_DEBUG(e) CHAT_LOG(::chat::log::Level::DEBUG, e)
#define LOG_INFO(e) CHAT_LOG(::chat::log::Level::INFO, e)
#define LOG_WARN(e) CHAT_LOG(::chat::log::Level::WARN, e)
#define LOG_ERROR(e) CHAT_LOG(::chat::log::Level::ERROR, e)
