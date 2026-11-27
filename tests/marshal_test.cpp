// Writer/Reader unit tests (Step 3b): round trips, underrun, hostile lengths,
// dedup table behaviour.
#include <thread>

#include "chat/marshal.h"
#include "chat/rpc.h"
#include "chat/rpc_server.h"
#include "test_util.h"

using namespace chat;

TEST("integers are big-endian and round-trip") {
  Writer w;
  w.putU8(0xAB).putU16(0x1234).putU32(0xDEADBEEF).putU64(0x0102030405060708ULL);
  auto& b = w.bytes();
  CHECK(b.size() == 15);
  CHECK(b[1] == 0x12 && b[2] == 0x34);
  CHECK(b[3] == 0xDE && b[6] == 0xEF);
  CHECK(b[7] == 0x01 && b[14] == 0x08);
  Reader r(b);
  CHECK(r.getU8() == 0xAB);
  CHECK(r.getU16() == 0x1234);
  CHECK(r.getU32() == 0xDEADBEEF);
  CHECK(r.getU64() == 0x0102030405060708ULL);
  CHECK(r.remaining() == 0);
}

TEST("length-prefixed strings incl. empty and embedded NUL") {
  std::string weird("a\0b", 3);
  Writer w;
  w.putString("").putString("hello").putString(weird);
  Reader r(w.bytes());
  CHECK(r.getString() == "");
  CHECK(r.getString() == "hello");
  CHECK(r.getString() == weird);
  r.expectEnd();
}

TEST("vectors of structs round-trip (GroupInfo, ChatMessage)") {
  std::vector<rpc::GroupInfo> gs = {{1, "os-class", 3}, {2, "random", 0}};
  Writer w;
  w.putVector(gs, [](Writer& ww, const rpc::GroupInfo& g) { rpc::put(ww, g); });
  Reader r(w.bytes());
  auto out = r.getVector<rpc::GroupInfo>([](Reader& rr) { return rpc::getGroupInfo(rr); });
  CHECK(out.size() == 2 && out[0].name == "os-class" && out[1].id == 2 && out[0].member_count == 3);

  rpc::ChatMessage m{99, 1700000000123ULL, 4, 7, "kj", "hi there"};
  Writer w2;
  rpc::put(w2, m);
  Reader r2(w2.bytes());
  auto m2 = rpc::getChatMessage(r2);
  CHECK(m2.msg_id == 99 && m2.timestamp_ms == 1700000000123ULL && m2.group_id == 4 && m2.sender_id == 7);
  CHECK(m2.sender_name == "kj" && m2.text == "hi there");
}

TEST("buffer underrun throws (truncated payload)") {
  Writer w;
  w.putU32(5).putString("hello");
  auto b = w.bytes();
  for (size_t cut = 0; cut < b.size(); ++cut) {
    Reader r(b.data(), cut);
    CHECK_THROWS((r.getU32(), r.getString()));
  }
}

TEST("lying string length (claims 4 GB) throws, no allocation") {
  std::vector<uint8_t> b = {0xFF, 0xFF, 0xFF, 0xFF, 'x'};
  Reader r(b);
  CHECK_THROWS(r.getString());
}

TEST("lying vector count is bounded") {
  std::vector<uint8_t> b = {0x7F, 0xFF, 0xFF, 0xFF};
  Reader r(b);
  CHECK_THROWS(r.getVector<uint32_t>([](Reader& rr) { return rr.getU32(); }));
}

TEST("trailing bytes detected by expectEnd") {
  Writer w;
  w.putU32(1).putU8(0);
  Reader r(w.bytes());
  r.getU32();
  CHECK_THROWS(r.expectEnd());
}

TEST("DedupTable: NEW -> IN_PROGRESS -> DONE replays cached response") {
  DedupTable d(16, std::chrono::seconds(60));
  DedupTable::Key k{1, 100};
  proto::Frame cached;
  CHECK(d.begin(k, &cached) == DedupTable::State::NEW);
  CHECK(d.begin(k, &cached) == DedupTable::State::IN_PROGRESS);
  proto::Frame resp;
  resp.header.request_id = 100;
  resp.payload = {1, 2, 3};
  d.complete(k, resp);
  CHECK(d.begin(k, &cached) == DedupTable::State::DONE);
  CHECK(cached.payload == resp.payload);
  CHECK(d.hits() == 2);
  // Same request_id, different session -> independent.
  CHECK(d.begin({2, 100}, &cached) == DedupTable::State::NEW);
}

TEST("DedupTable: bounded size (FIFO eviction)") {
  DedupTable d(8, std::chrono::seconds(60));
  for (uint32_t i = 0; i < 100; ++i) {
    d.begin({1, i}, nullptr);
    d.complete({1, i}, proto::Frame{});
  }
  CHECK(d.size() <= 8);
  CHECK(d.begin({1, 99}, nullptr) == DedupTable::State::DONE);  // newest kept
  CHECK(d.begin({1, 0}, nullptr) == DedupTable::State::NEW);    // oldest evicted
}

TEST("DedupTable: TTL expiry") {
  DedupTable d(8, std::chrono::seconds(1));
  d.begin({1, 1}, nullptr);
  d.complete({1, 1}, proto::Frame{});
  CHECK(d.begin({1, 1}, nullptr) == DedupTable::State::DONE);
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  CHECK(d.begin({1, 1}, nullptr) == DedupTable::State::NEW);
}

TEST("DedupTable: erase_session on disconnect") {
  DedupTable d(8, std::chrono::seconds(60));
  d.begin({5, 1}, nullptr);
  d.begin({6, 1}, nullptr);
  d.erase_session(5);
  CHECK(d.size() == 1);
}

int main() { return t::run_all(); }
