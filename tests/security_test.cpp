// Unit tests: Argon2id hashing, tokens, HMAC seal/verify, rate limiting,
// lockout, user store.
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <set>
#include <thread>

#include "chat/rate_limit.h"
#include "chat/security.h"
#include "chat/user_store.h"
#include "test_util.h"

using namespace chat;

TEST("Argon2id: correct password verifies, wrong one doesn't, salts differ") {
  auto h1 = sec::hash_password("correct horse", true);
  auto h2 = sec::hash_password("correct horse", true);
  CHECK(h1.rfind("$argon2id$", 0) == 0);  // algorithm recorded in the string
  CHECK(h1 != h2);                         // random salt per hash
  CHECK(sec::verify_password(h1, "correct horse"));
  CHECK(!sec::verify_password(h1, "correct horsE"));
  CHECK(!sec::verify_password(h1, ""));
  CHECK(h1.find("correct") == std::string::npos);  // no plaintext in the hash
}

TEST("Argon2id interactive cost is real work (>= 10 ms per verify)") {
  auto h = sec::hash_password("pw", false);
  auto t0 = std::chrono::steady_clock::now();
  sec::verify_password(h, "nope");
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  std::printf("    -> one interactive Argon2id verify: %lld ms\n", static_cast<long long>(ms));
  CHECK(ms >= 10);
}

TEST("tokens: 32 random bytes, unique; constant-time compare") {
  std::set<std::string> seen;
  for (int i = 0; i < 1000; ++i) {
    auto t = sec::random_token();
    seen.insert(std::string(t.begin(), t.end()));
  }
  CHECK(seen.size() == 1000);
  auto a = sec::random_token(), b = a;
  CHECK(sec::tokens_equal(a.data(), b.data()));
  b[31] ^= 1;
  CHECK(!sec::tokens_equal(a.data(), b.data()));
}

TEST("MAC key derivation is deterministic per token and differs across tokens") {
  auto t1 = sec::random_token(), t2 = sec::random_token();
  CHECK(sec::derive_mac_key(t1) == sec::derive_mac_key(t1));
  CHECK(sec::derive_mac_key(t1) != sec::derive_mac_key(t2));
}

TEST("HMAC: sealed frame verifies; ANY header or payload change breaks it") {
  auto key = sec::derive_mac_key(sec::random_token());
  proto::Frame f;
  f.header.type = proto::MsgType::REQUEST;
  f.header.request_id = 9;
  f.header.proc_id = 5;
  f.header.seq_num = 42;
  f.payload = {1, 2, 3, 4, 5};
  sec::seal(f, key);
  CHECK(f.mac.size() == 32);
  CHECK(sec::verify(f, key));
  // Round-trip through the wire encoding still verifies.
  proto::FrameParser p;
  auto b = proto::encode_frame(f);
  p.feed(b.data(), b.size());
  proto::Frame g;
  CHECK(p.next(g) == proto::ParseStatus::OK && sec::verify(g, key));

  auto tamper = [&](auto mutate) {
    proto::Frame t = f;
    mutate(t);
    return sec::verify(t, key);
  };
  CHECK(!tamper([](proto::Frame& t) { t.header.seq_num++; }));        // replay with bumped seq
  CHECK(!tamper([](proto::Frame& t) { t.header.proc_id = 6; }));      // retarget the call
  CHECK(!tamper([](proto::Frame& t) { t.header.request_id = 1; }));
  CHECK(!tamper([](proto::Frame& t) { t.payload[0] ^= 1; }));
  CHECK(!tamper([](proto::Frame& t) { t.mac[0] ^= 1; }));
  CHECK(!tamper([](proto::Frame& t) { t.mac.clear(); t.header.flags = 0; }));  // strip the MAC
  auto other = sec::derive_mac_key(sec::random_token());
  CHECK(!sec::verify(f, other));  // other session's key
}

TEST("token bucket: burst then steady rate") {
  TokenBucket b(10, 5);
  int ok = 0;
  for (int i = 0; i < 20; ++i) ok += b.try_take();
  CHECK(ok == 10);  // burst
  std::this_thread::sleep_for(std::chrono::milliseconds(420));
  ok = 0;
  for (int i = 0; i < 10; ++i) ok += b.try_take();
  CHECK(ok == 2);  // ~5/s refill
}

TEST("rate limiter is per key") {
  RateLimiter<uint32_t> rl(2, 0.001);
  CHECK(rl.allow(1) && rl.allow(1) && !rl.allow(1));
  CHECK(rl.allow(2));  // another user unaffected
  CHECK(!rl.available(1) && rl.available(2));
}

TEST("lockout after N consecutive failures; success resets") {
  LoginLockout lo(3, std::chrono::seconds(1));
  CHECK(!lo.record_failure("u") && !lo.record_failure("u"));
  CHECK(lo.record_failure("u"));  // third failure locks
  CHECK(lo.locked_for("u") > 0);
  CHECK(lo.locked_for("someone-else") == 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  CHECK(lo.locked_for("u") == 0);
  lo.record_failure("v");
  lo.record_success("v");
  CHECK(!lo.record_failure("v") && !lo.record_failure("v"));  // counter was reset
}

TEST("user store: 0600 file, hashes only, rejects world-writable file") {
  std::string path = "/tmp/securechat_userstore_test.db";
  ::unlink(path.c_str());
  UserStore::add_user(path, "kj", "s3cret-pass", true);
  CHECK_THROWS(UserStore::add_user(path, "kj", "again", true));
  struct stat st {};
  ::stat(path.c_str(), &st);
  CHECK((st.st_mode & 0777) == 0600);
  UserStore s;
  s.load(path);
  auto h = s.hash_of("kj");
  CHECK(h && h->rfind("$argon2id$", 0) == 0 && sec::verify_password(*h, "s3cret-pass"));
  ::chmod(path.c_str(), 0666);
  UserStore bad;
  CHECK_THROWS(bad.load(path));
  ::unlink(path.c_str());
}

int main() { return t::run_all(); }
