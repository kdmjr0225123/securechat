// Prints the exact wire bytes of a sample SendMessage REQUEST, annotated by
// header field. Used in the report next to the packet capture so the bytes in
// the pcap can be matched field by field.
#include <cstdio>

#include "chat/marshal.h"
#include "chat/protocol.h"
#include "chat/rpc.h"

int main() {
  using namespace chat;
  Writer w;
  w.putU32(1).putString("hello group");
  proto::Frame f;
  f.header.type = proto::MsgType::REQUEST;
  f.header.request_id = 7;
  f.header.proc_id = rpc::SEND_MESSAGE;
  f.header.seq_num = 3;
  f.payload = w.take();
  auto b = proto::encode_frame(f);

  const char* names[] = {"magic", "version", "msg_type", "request_id", "proc_id", "flags", "seq_num", "payload_len"};
  const int sizes[] = {2, 1, 1, 4, 2, 2, 4, 4};
  size_t off = 0;
  std::printf("SendMessage(group=1, \"hello group\") — %zu bytes on the wire\n\n", b.size());
  for (int i = 0; i < 8; ++i) {
    std::printf("  off %2zu  %-12s", off, names[i]);
    for (int j = 0; j < sizes[i]; ++j) std::printf(" %02x", b[off + j]);
    std::printf("\n");
    off += static_cast<size_t>(sizes[i]);
  }
  std::printf("  off %2zu  %-12s", off, "payload");
  for (; off < b.size(); ++off) std::printf(" %02x", b[off]);
  std::printf("\n            (u32 group_id=1 | u32 len=11 | \"hello group\")\n");
  return 0;
}
