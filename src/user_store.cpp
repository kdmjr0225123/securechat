#include "chat/user_store.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <stdexcept>

#include "chat/security.h"

namespace chat {

void UserStore::load(const std::string& path) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) return;  // no users yet
  if (st.st_mode & (S_IWGRP | S_IWOTH))
    throw std::runtime_error(path + " is group/world-writable; run: chmod 600 " + path);
  std::ifstream in(path);
  std::unordered_map<std::string, std::string> m;
  std::string line;
  int n = 0;
  while (std::getline(in, line)) {
    ++n;
    if (line.empty() || line[0] == '#') continue;
    auto colon = line.find(':');
    if (colon == std::string::npos || colon == 0 || line.compare(colon + 1, 10, "$argon2id$") != 0)
      throw std::runtime_error(path + ":" + std::to_string(n) + ": expected username:$argon2id$...");
    m[line.substr(0, colon)] = line.substr(colon + 1);
  }
  std::lock_guard<std::mutex> lk(mu_);
  users_ = std::move(m);
}

void UserStore::add_user(const std::string& path, const std::string& username, const std::string& password,
                         bool fast_hash) {
  UserStore cur;
  cur.load(path);
  if (cur.hash_of(username)) throw std::runtime_error("user '" + username + "' already exists");
  std::string line = username + ":" + sec::hash_password(password, fast_hash) + "\n";
  int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (fd < 0) throw std::runtime_error("cannot open " + path);
  bool ok = ::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size());
  ::fsync(fd);
  ::close(fd);
  if (!ok) throw std::runtime_error("write failed: " + path);
}

std::optional<std::string> UserStore::hash_of(const std::string& username) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = users_.find(username);
  if (it == users_.end()) return std::nullopt;
  return it->second;
}

size_t UserStore::size() const {
  std::lock_guard<std::mutex> lk(mu_);
  return users_.size();
}

}  // namespace chat
