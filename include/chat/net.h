// Blocking socket helpers shared by client and server.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "chat/protocol.h"

namespace chat::net {

// Loop until exactly n bytes arrive. Returns false if the peer closed or an
// error occurred (EINTR is retried).
bool recv_exact(int fd, void* buf, size_t n);

// Loop until all n bytes are written. Uses MSG_NOSIGNAL so a dead peer gives
// EPIPE instead of killing the process with SIGPIPE.
bool send_all(int fd, const void* buf, size_t n);

// Blocking read of one full frame. Header is validated BEFORE the body buffer
// is allocated. On failure `err` says why (NEED_MORE means the peer closed).
bool read_frame(int fd, proto::Frame& out, proto::ParseStatus& err);

int listen_tcp(uint16_t port, int backlog = 64);  // port 0 = ephemeral
uint16_t local_port(int fd);
int connect_tcp(const std::string& host, uint16_t port);

// Unix domain sockets (local IPC). Same framing, same RPC library.
int listen_unix(const std::string& path, int backlog = 64);
int connect_unix(const std::string& path);

}  // namespace chat::net
