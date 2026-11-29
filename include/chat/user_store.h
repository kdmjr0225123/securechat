// User database: one "username:argon2id-hash" line per user. Plaintext
// passwords are never stored. The file is created 0600; the server refuses to
// start if it is group/world-writable.
#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace chat {

class UserStore {
 public:
  // Loads the file (missing file = empty store). Throws on unsafe permissions
  // or malformed lines.
  void load(const std::string& path);
  // Appends a user (admin tool). Throws if the user exists.
  static void add_user(const std::string& path, const std::string& username, const std::string& password,
                       bool fast_hash = false);

  // Returns the stored hash, if any.
  std::optional<std::string> hash_of(const std::string& username) const;
  size_t size() const;

 private:
  mutable std::mutex mu_;  // leaf
  std::unordered_map<std::string, std::string> users_;
};

}  // namespace chat
