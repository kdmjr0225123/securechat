// Byte transport under the RPC layer: plain TCP / Unix socket, or TLS
// (OpenSSL). The same class is used by the server and the client.
//
// Sockets are NON-BLOCKING after setup. An OpenSSL SSL object must not be
// used by two threads at once, but we have a reader (I/O thread or client
// receiver) and writers (workers / callers) on the same connection — so every
// SSL_read / SSL_write happens under one per-transport mutex, and a writer
// that would block drops the mutex while it waits in poll().
#pragma once

#include <openssl/ssl.h>

#include <memory>
#include <mutex>
#include <string>
#include <sys/types.h>

namespace chat {

class TlsContext {
 public:
  // Server: certificate chain + private key (PEM).
  static std::shared_ptr<TlsContext> server(const std::string& cert_pem, const std::string& key_pem);
  // Client: trust ONLY this CA/cert file (we pin our self-signed cert) and
  // always verify the peer + hostname/IP. Verification is never disabled.
  static std::shared_ptr<TlsContext> client(const std::string& ca_pem);
  ~TlsContext();
  SSL_CTX* get() const { return ctx_; }
  bool is_server() const { return server_; }

 private:
  TlsContext(SSL_CTX* c, bool s) : ctx_(c), server_(s) {}
  SSL_CTX* ctx_;
  bool server_;
};

class Transport {
 public:
  enum : ssize_t { CLOSED = 0, WOULD_BLOCK = -1, FAILED = -2 };

  // Takes ownership of fd.
  static std::unique_ptr<Transport> plain(int fd);
  // Blocking handshake bounded by timeout_ms, then switches to non-blocking.
  // Returns nullptr and fills err on failure (fd is closed).
  static std::unique_ptr<Transport> tls_accept(int fd, TlsContext& ctx, int timeout_ms, std::string& err);
  static std::unique_ptr<Transport> tls_connect(int fd, TlsContext& ctx, const std::string& host, int timeout_ms,
                                                std::string& err);
  ~Transport();
  Transport(const Transport&) = delete;
  Transport& operator=(const Transport&) = delete;

  int fd() const { return fd_; }
  bool is_tls() const { return ssl_ != nullptr; }
  std::string describe() const;  // e.g. "TLSv1.3 TLS_AES_256_GCM_SHA384"

  // Non-blocking read. >0 bytes, CLOSED, WOULD_BLOCK or FAILED.
  ssize_t read_some(void* buf, size_t n);
  // True if TLS has already-decrypted bytes buffered (poll() can't see them).
  bool pending();
  // Writes everything or fails; waits (lock released) up to timeout_ms total.
  bool write_all(const void* buf, size_t n, int timeout_ms = 5000);
  void shutdown();  // shutdown(fd, SHUT_RDWR): unblocks peers/readers

 private:
  Transport(int fd, SSL* ssl) : fd_(fd), ssl_(ssl) {}
  int fd_;
  SSL* ssl_;
  std::mutex mu_;
};

bool set_nonblocking(int fd, bool on);

}  // namespace chat
