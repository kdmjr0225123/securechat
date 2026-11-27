// Binary Protocol v2 — framing, header (de)serialization, validation.
//
// Wire layout (all multi-byte integers in network byte order):
//   off size field
//    0   2   magic        0xC4A7
//    2   1   version      2
//    3   1   msg_type     REQUEST=1 RESPONSE=2 PUSH=3 ERROR=4
//    4   4   request_id
//    8   2   proc_id
//   10   2   flags        bit0 = encrypted, bit1 = has MAC
//   12   4   seq_num      per-connection counter (anti-replay, Step 4d)
//   16   4   payload_len  <= MAX_PAYLOAD
//   20   N   payload
//   20+N 32  mac          only if FLAG_HAS_MAC
//
// The header is serialized field by field; a C struct is never memcpy'd onto
// the wire (padding and endianness differ between machines).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace chat::proto {

constexpr uint16_t MAGIC = 0xC4A7;
constexpr uint8_t VERSION = 2;
constexpr size_t HEADER_SIZE = 20;
constexpr size_t MAC_SIZE = 32;
constexpr uint32_t MAX_PAYLOAD = 64 * 1024;  // 64 KB

enum class MsgType : uint8_t { REQUEST = 1, RESPONSE = 2, PUSH = 3, ERROR = 4 };

enum Flags : uint16_t {
  FLAG_ENCRYPTED = 1u << 0,
  FLAG_HAS_MAC = 1u << 1,
};
constexpr uint16_t KNOWN_FLAGS = FLAG_ENCRYPTED | FLAG_HAS_MAC;

struct Header {
  uint16_t magic = MAGIC;
  uint8_t version = VERSION;
  MsgType type = MsgType::REQUEST;
  uint32_t request_id = 0;
  uint16_t proc_id = 0;
  uint16_t flags = 0;
  uint32_t seq_num = 0;
  uint32_t payload_len = 0;
};

struct Frame {
  Header header;
  std::vector<uint8_t> payload;
  std::vector<uint8_t> mac;  // empty unless FLAG_HAS_MAC
};

enum class ParseStatus {
  OK,
  NEED_MORE,     // not enough bytes yet (normal on a byte stream)
  BAD_MAGIC,
  BAD_VERSION,
  BAD_TYPE,
  BAD_FLAGS,
  TOO_LARGE,     // payload_len > MAX_PAYLOAD — rejected BEFORE allocating
};

const char* to_string(ParseStatus s);
bool is_fatal(ParseStatus s);

// Serialize header into exactly HEADER_SIZE bytes.
void encode_header(const Header& h, uint8_t out[HEADER_SIZE]);

// Decode + validate a header from the first HEADER_SIZE bytes of buf.
// Validation (magic, version, type, flags, size) happens here so that no
// caller ever allocates a body buffer based on an unchecked length.
ParseStatus decode_header(const uint8_t* buf, size_t len, Header& out);

// Full frame -> bytes. Sets payload_len from payload.size().
std::vector<uint8_t> encode_frame(const Frame& f);

// Total on-wire size of a frame with this (validated) header.
size_t frame_size(const Header& h);

// Incremental parser for the poll() I/O thread: TCP is a byte stream, so one
// recv() may contain half a frame or several frames. feed() appends bytes;
// next() extracts one complete frame at a time.
class FrameParser {
 public:
  void feed(const uint8_t* data, size_t n);
  // OK: frame filled. NEED_MORE: wait for more bytes. Anything else: fatal,
  // the connection must be dropped.
  ParseStatus next(Frame& out);
  size_t buffered() const { return buf_.size() - off_; }

 private:
  std::vector<uint8_t> buf_;
  size_t off_ = 0;
};

}  // namespace chat::proto
