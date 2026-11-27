// Step 0: the sample thread-pool echo server, building under CMake.
//
// Kept deliberately in its original shape — one pool task per connection that
// reads, echoes, and closes. That is fine for echo but WRONG for chat: a chat
// client stays connected, so a task blocked in read() pins a pool thread
// forever. chat_server fixes this with a poll() I/O thread (Step 1, option b).
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdlib>
#include <iostream>

#include "chat/net.h"
#include "chat/thread_pool.h"

int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  uint16_t port = argc > 1 ? static_cast<uint16_t>(std::atoi(argv[1])) : 9100;
  int lfd = chat::net::listen_tcp(port);
  std::cout << "echo server on port " << chat::net::local_port(lfd) << std::endl;
  chat::ThreadPool pool(4);
  for (;;) {
    int fd = ::accept(lfd, nullptr, nullptr);
    if (fd < 0) continue;
    pool.submit([fd] {
      char buf[1024];
      ssize_t n = ::recv(fd, buf, sizeof buf, 0);  // handle_client: one read...
      if (n > 0) chat::net::send_all(fd, buf, static_cast<size_t>(n));
      ::close(fd);                                  // ...then close
    });
  }
}
