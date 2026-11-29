// Cryptographic building blocks (libsodium):
//   * Argon2id password hashing (crypto_pwhash_str / _verify)
//   * 32-byte session tokens from randombytes_buf
//   * per-session MAC key derived from the token (crypto_kdf)
//   * HMAC-SHA256 over header + payload (crypto_auth_hmacsha256)
//   * constant-time comparisons (sodium_memcmp / crypto_verify_32)
#pragma once

#include <array>
#include <cstdint>
#include <string>

#include "chat/protocol.h"

namespace chat::sec {

constexpr size_t TOKEN_BYTES = 32;
constexpr size_t KEY_BYTES = 32;
using Token = std::array<uint8_t, TOKEN_BYTES>;
using Key = std::array<uint8_t, KEY_BYTES>;

// Must be called once before any other function (idempotent, thread-safe).
void init();

// ---- passwords ----
// fast=true uses the minimum Argon2id cost; ONLY for test fixtures. The cost
// parameters are stored inside the hash string, so verify() needs no flag.
std::string hash_password(const std::string& password, bool fast = false);
bool verify_password(const std::string& hash, const std::string& password);
// Burns roughly the same CPU as a real verify, so "unknown user" and "wrong
// password" take the same time (no username enumeration by timing).
void dummy_verify(const std::string& password);

// ---- tokens & keys ----
Token random_token();
Key derive_mac_key(const Token& token);
bool tokens_equal(const uint8_t* a, const uint8_t* b);  // constant time
std::string to_hex(const uint8_t* p, size_t n);

// ---- message integrity ----
// MAC = HMAC-SHA256(key, header[20] || payload) where the header is encoded
// with FLAG_HAS_MAC set and the final payload_len — so flipping any header
// field (seq, proc, type, flags) or payload byte invalidates it.
void seal(proto::Frame& f, const Key& key);
bool verify(const proto::Frame& f, const Key& key);

}  // namespace chat::sec
