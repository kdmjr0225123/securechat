#include "chat/protocol.h"

#include <arpa/inet.h>

#include <cstring>

namespace chat::proto {

namespace {
void put16(uint8_t* p, uint16_t v) {
  uint16_t n = htons(v);
  std::memcpy(p, &n, 2);
}
void put32(uint8_t* p, uint32_t v) {
  uint32_t n = htonl(v);
  std::memcpy(p, &n, 4);
}
uint16_t get16(const uint8_t* p) {
  uint16_t n;
  std::memcpy(&n, p, 2);
  return ntohs(n);
}
uint32_t get32(const uint8_t* p) {
  uint32_t n;
  std::memcpy(&n, p, 4);
  return ntohl(n);
}
}  // namespace

const char* to_string(ParseStatus s) {
  switch (s) {
    case ParseStatus::OK: return "OK";
    case ParseStatus::NEED_MORE: return "NEED_MORE";
    case ParseStatus::BAD_MAGIC: return "BAD_MAGIC";
    case ParseStatus::BAD_VERSION: return "BAD_VERSION";
    case ParseStatus::BAD_TYPE: return "BAD_TYPE";
    case ParseStatus::BAD_FLAGS: return "BAD_FLAGS";
    case ParseStatus::TOO_LARGE: return "TOO_LARGE";
  }
  return "?";
}

bool is_fatal(ParseStatus s) { return s != ParseStatus::OK && s != ParseStatus::NEED_MORE; }

void encode_header(const Header& h, uint8_t out[HEADER_SIZE]) {
  put16(out + 0, h.magic);
  out[2] = h.version;
  out[3] = static_cast<uint8_t>(h.type);
  put32(out + 4, h.request_id);
  put16(out + 8, h.proc_id);
  put16(out + 10, h.flags);
  put32(out + 12, h.seq_num);
  put32(out + 16, h.payload_len);
}

ParseStatus decode_header(const uint8_t* buf, size_t len, Header& out) {
  // Validate each field as soon as it is available, so garbage is rejected
  // even before a full header arrives.
  if (len >= 2 && get16(buf) != MAGIC) return ParseStatus::BAD_MAGIC;
  if (len >= 3 && buf[2] != VERSION) return ParseStatus::BAD_VERSION;
  if (len >= 4 && (buf[3] < 1 || buf[3] > 4)) return ParseStatus::BAD_TYPE;
  if (len < HEADER_SIZE) return ParseStatus::NEED_MORE;

  out.magic = get16(buf + 0);
  out.version = buf[2];
  out.type = static_cast<MsgType>(buf[3]);
  out.request_id = get32(buf + 4);
  out.proc_id = get16(buf + 8);
  out.flags = get16(buf + 10);
  out.seq_num = get32(buf + 12);
  out.payload_len = get32(buf + 16);

  if (out.flags & ~KNOWN_FLAGS) return ParseStatus::BAD_FLAGS;
  if (out.payload_len > MAX_PAYLOAD) return ParseStatus::TOO_LARGE;
  return ParseStatus::OK;
}

size_t frame_size(const Header& h) {
  return HEADER_SIZE + h.payload_len + ((h.flags & FLAG_HAS_MAC) ? MAC_SIZE : 0);
}

std::vector<uint8_t> encode_frame(const Frame& f) {
  Header h = f.header;
  h.payload_len = static_cast<uint32_t>(f.payload.size());
  if (!f.mac.empty()) h.flags |= FLAG_HAS_MAC;
  std::vector<uint8_t> out(frame_size(h));
  encode_header(h, out.data());
  if (!f.payload.empty()) std::memcpy(out.data() + HEADER_SIZE, f.payload.data(), f.payload.size());
  if (h.flags & FLAG_HAS_MAC) {
    // Caller must supply exactly MAC_SIZE bytes; pad/truncate defensively.
    std::memset(out.data() + HEADER_SIZE + f.payload.size(), 0, MAC_SIZE);
    std::memcpy(out.data() + HEADER_SIZE + f.payload.size(), f.mac.data(),
                f.mac.size() < MAC_SIZE ? f.mac.size() : MAC_SIZE);
  }
  return out;
}

void FrameParser::feed(const uint8_t* data, size_t n) {
  // Compact consumed bytes occasionally so the buffer does not grow forever.
  if (off_ > 0 && off_ >= buf_.size() / 2) {
    buf_.erase(buf_.begin(), buf_.begin() + static_cast<long>(off_));
    off_ = 0;
  }
  buf_.insert(buf_.end(), data, data + n);
}

ParseStatus FrameParser::next(Frame& out) {
  const size_t avail = buf_.size() - off_;
  Header h;
  ParseStatus st = decode_header(buf_.data() + off_, avail, h);
  if (st != ParseStatus::OK) return st;  // NEED_MORE or fatal

  const size_t total = frame_size(h);
  if (avail < total) return ParseStatus::NEED_MORE;

  const uint8_t* p = buf_.data() + off_;
  out.header = h;
  out.payload.assign(p + HEADER_SIZE, p + HEADER_SIZE + h.payload_len);
  if (h.flags & FLAG_HAS_MAC)
    out.mac.assign(p + HEADER_SIZE + h.payload_len, p + total);
  else
    out.mac.clear();
  off_ += total;
  return ParseStatus::OK;
}

}  // namespace chat::proto
