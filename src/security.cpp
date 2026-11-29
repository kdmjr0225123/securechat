#include "chat/security.h"

#include <sodium.h>

#include <mutex>
#include <stdexcept>

namespace chat::sec {

void init() {
  static std::once_flag once;
  std::call_once(once, [] {
    if (sodium_init() < 0) throw std::runtime_error("sodium_init failed");
  });
}

std::string hash_password(const std::string& password, bool fast) {
  init();
  char out[crypto_pwhash_STRBYTES];
  unsigned long long ops = fast ? crypto_pwhash_OPSLIMIT_MIN : crypto_pwhash_OPSLIMIT_INTERACTIVE;
  size_t mem = fast ? crypto_pwhash_MEMLIMIT_MIN : crypto_pwhash_MEMLIMIT_INTERACTIVE;
  // crypto_pwhash_str generates a random 16-byte salt per call and embeds it,
  // together with the algorithm (argon2id) and cost parameters, in the string.
  if (crypto_pwhash_str_alg(out, password.data(), password.size(), ops, mem, crypto_pwhash_ALG_ARGON2ID13) != 0)
    throw std::runtime_error("crypto_pwhash_str: out of memory");
  return out;
}

bool verify_password(const std::string& hash, const std::string& password) {
  init();
  if (hash.size() >= crypto_pwhash_STRBYTES) return false;
  return crypto_pwhash_str_verify(hash.c_str(), password.data(), password.size()) == 0;
}

void dummy_verify(const std::string& password) {
  static const std::string dummy = hash_password("dummy-password-for-timing", false);
  (void)verify_password(dummy, password);
}

Token random_token() {
  init();
  Token t;
  randombytes_buf(t.data(), t.size());
  return t;
}

Key derive_mac_key(const Token& token) {
  init();
  static_assert(TOKEN_BYTES == crypto_kdf_KEYBYTES, "token doubles as KDF master key");
  Key k;
  crypto_kdf_derive_from_key(k.data(), k.size(), 1, "SCHATMAC", token.data());
  return k;
}

bool tokens_equal(const uint8_t* a, const uint8_t* b) { return sodium_memcmp(a, b, TOKEN_BYTES) == 0; }

std::string to_hex(const uint8_t* p, size_t n) {
  std::string s(n * 2 + 1, '\0');
  sodium_bin2hex(&s[0], s.size(), p, n);
  s.pop_back();
  return s;
}

namespace {
std::array<uint8_t, 32> compute(const proto::Header& h_in, const std::vector<uint8_t>& payload, const Key& key) {
  proto::Header h = h_in;
  h.flags |= proto::FLAG_HAS_MAC;
  h.payload_len = static_cast<uint32_t>(payload.size());
  uint8_t hdr[proto::HEADER_SIZE];
  proto::encode_header(h, hdr);
  crypto_auth_hmacsha256_state st;
  crypto_auth_hmacsha256_init(&st, key.data(), key.size());
  crypto_auth_hmacsha256_update(&st, hdr, sizeof hdr);
  if (!payload.empty()) crypto_auth_hmacsha256_update(&st, payload.data(), payload.size());
  std::array<uint8_t, 32> mac;
  crypto_auth_hmacsha256_final(&st, mac.data());
  return mac;
}
}  // namespace

void seal(proto::Frame& f, const Key& key) {
  f.header.flags |= proto::FLAG_HAS_MAC;
  f.header.payload_len = static_cast<uint32_t>(f.payload.size());
  auto mac = compute(f.header, f.payload, key);
  f.mac.assign(mac.begin(), mac.end());
}

bool verify(const proto::Frame& f, const Key& key) {
  if (!(f.header.flags & proto::FLAG_HAS_MAC) || f.mac.size() != proto::MAC_SIZE) return false;
  auto mac = compute(f.header, f.payload, key);
  return crypto_verify_32(mac.data(), f.mac.data()) == 0;
}

}  // namespace chat::sec
