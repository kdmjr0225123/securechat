// Parser unit tests: fragmented, coalesced, truncated, malformed and
// oversized input (Step 2 deliverable).
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <thread>

#include "chat/net.h"
#include "chat/protocol.h"
#include "test_util.h"

using namespace chat::proto;

static Frame sample(uint32_t req, size_t payload_size = 11, bool mac = false) {
  Frame f;
  f.header.type = MsgType::REQUEST;
  f.header.request_id = req;
  f.header.proc_id = 5;
  f.header.seq_num = 42;
  for (size_t i = 0; i < payload_size; ++i) f.payload.push_back(static_cast<uint8_t>(i * 7));
  if (mac) f.mac.assign(MAC_SIZE, 0xAB);
  return f;
}

TEST("header layout matches spec offsets, network byte order") {
  auto b = encode_frame(sample(0x01020304));
  CHECK(b.size() == HEADER_SIZE + 11);
  CHECK(b[0] == 0xC4 && b[1] == 0xA7);                              // magic
  CHECK(b[2] == 2);                                                  // version
  CHECK(b[3] == 1);                                                  // REQUEST
  CHECK(b[4] == 1 && b[5] == 2 && b[6] == 3 && b[7] == 4);           // request_id BE
  CHECK(b[8] == 0 && b[9] == 5);                                     // proc_id
  CHECK(b[10] == 0 && b[11] == 0);                                   // flags
  CHECK(b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 42);      // seq_num
  CHECK(b[16] == 0 && b[17] == 0 && b[18] == 0 && b[19] == 11);      // payload_len
}

TEST("round trip, including MAC trailer") {
  for (bool mac : {false, true}) {
    auto in = sample(9, 100, mac);
    auto b = encode_frame(in);
    FrameParser p;
    p.feed(b.data(), b.size());
    Frame out;
    CHECK(p.next(out) == ParseStatus::OK);
    CHECK(out.header.request_id == 9 && out.header.seq_num == 42 && out.header.proc_id == 5);
    CHECK(out.payload == in.payload);
    CHECK(out.mac.size() == (mac ? MAC_SIZE : 0u));
    CHECK(p.buffered() == 0);
  }
}

TEST("fragmented: frame delivered one byte at a time") {
  auto b = encode_frame(sample(1, 300));
  FrameParser p;
  Frame out;
  for (size_t i = 0; i + 1 < b.size(); ++i) {
    p.feed(&b[i], 1);
    CHECK(p.next(out) == ParseStatus::NEED_MORE);
  }
  p.feed(&b.back(), 1);
  CHECK(p.next(out) == ParseStatus::OK);
  CHECK(out.payload.size() == 300);
}

TEST("coalesced: three frames in one recv() buffer") {
  std::vector<uint8_t> all;
  for (uint32_t r = 1; r <= 3; ++r) {
    auto b = encode_frame(sample(r, r * 10));
    all.insert(all.end(), b.begin(), b.end());
  }
  FrameParser p;
  p.feed(all.data(), all.size());
  Frame out;
  for (uint32_t r = 1; r <= 3; ++r) {
    CHECK(p.next(out) == ParseStatus::OK);
    CHECK(out.header.request_id == r && out.payload.size() == r * 10);
  }
  CHECK(p.next(out) == ParseStatus::NEED_MORE);
}

TEST("split across a frame boundary (1.5 frames, then the rest)") {
  auto a = encode_frame(sample(1, 50)), b = encode_frame(sample(2, 50));
  std::vector<uint8_t> all(a);
  all.insert(all.end(), b.begin(), b.end());
  size_t cut = a.size() + 7;  // mid-header of the 2nd frame
  FrameParser p;
  p.feed(all.data(), cut);
  Frame out;
  CHECK(p.next(out) == ParseStatus::OK && out.header.request_id == 1);
  CHECK(p.next(out) == ParseStatus::NEED_MORE);
  p.feed(all.data() + cut, all.size() - cut);
  CHECK(p.next(out) == ParseStatus::OK && out.header.request_id == 2);
}

TEST("truncated: header only, body never arrives") {
  auto b = encode_frame(sample(1, 100));
  FrameParser p;
  p.feed(b.data(), HEADER_SIZE + 40);
  Frame out;
  CHECK(p.next(out) == ParseStatus::NEED_MORE);
}

TEST("malformed: bad magic rejected after only 2 bytes") {
  uint8_t junk[2] = {'G', 'E'};  // e.g. an HTTP "GET" hitting our port
  Header h;
  CHECK(decode_header(junk, 2, h) == ParseStatus::BAD_MAGIC);
}

TEST("malformed: bad version, bad type, unknown flags") {
  auto b = encode_frame(sample(1));
  Header h;
  auto v = b;
  v[2] = 1;
  CHECK(decode_header(v.data(), v.size(), h) == ParseStatus::BAD_VERSION);
  auto t = b;
  t[3] = 9;
  CHECK(decode_header(t.data(), t.size(), h) == ParseStatus::BAD_TYPE);
  auto f = b;
  f[10] = 0x80;
  CHECK(decode_header(f.data(), f.size(), h) == ParseStatus::BAD_FLAGS);
}

TEST("oversized: payload_len > MAX_PAYLOAD rejected from the header alone") {
  auto b = encode_frame(sample(1, 0));
  b[16] = 0xFF; b[17] = 0xFF; b[18] = 0xFF; b[19] = 0xFF;  // claims 4 GB
  FrameParser p;
  p.feed(b.data(), HEADER_SIZE);  // body never sent — must not wait for / allocate it
  Frame out;
  CHECK(p.next(out) == ParseStatus::TOO_LARGE);
  CHECK(out.payload.capacity() == 0);  // nothing allocated
  // Boundary: exactly MAX_PAYLOAD is legal.
  uint32_t m = MAX_PAYLOAD;
  b[16] = m >> 24; b[17] = (m >> 16) & 0xFF; b[18] = (m >> 8) & 0xFF; b[19] = m & 0xFF;
  Header h;
  CHECK(decode_header(b.data(), HEADER_SIZE, h) == ParseStatus::OK);
  m = MAX_PAYLOAD + 1;
  b[16] = m >> 24; b[17] = (m >> 16) & 0xFF; b[18] = (m >> 8) & 0xFF; b[19] = m & 0xFF;
  CHECK(decode_header(b.data(), HEADER_SIZE, h) == ParseStatus::TOO_LARGE);
}

TEST("recv_exact loops over short reads; read_frame over a socketpair") {
  int sv[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  auto b = encode_frame(sample(77, 5000));
  std::thread writer([&] {
    for (size_t i = 0; i < b.size(); i += 333) {  // dribble it out
      chat::net::send_all(sv[1], b.data() + i, std::min<size_t>(333, b.size() - i));
      std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
  });
  Frame out;
  ParseStatus err;
  CHECK(chat::net::read_frame(sv[0], out, err));
  CHECK(out.header.request_id == 77 && out.payload.size() == 5000);
  writer.join();
  ::close(sv[1]);
  CHECK(!chat::net::read_frame(sv[0], out, err));  // peer closed
  ::close(sv[0]);
}

TEST("read_frame rejects oversized header before allocating") {
  int sv[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  auto b = encode_frame(sample(1, 0));
  b[16] = 0x7F;  // ~2 GB
  chat::net::send_all(sv[1], b.data(), HEADER_SIZE);
  Frame out;
  ParseStatus err;
  CHECK(!chat::net::read_frame(sv[0], out, err));
  CHECK(err == ParseStatus::TOO_LARGE);
  ::close(sv[0]);
  ::close(sv[1]);
}

int main() { return t::run_all(); }
