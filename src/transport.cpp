#include "chat/transport.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <stdexcept>
#include <thread>

namespace chat {

namespace {
std::string ssl_errors() {
  std::string s;
  unsigned long e;
  char buf[256];
  while ((e = ERR_get_error()) != 0) {
    ERR_error_string_n(e, buf, sizeof buf);
    if (!s.empty()) s += "; ";
    s += buf;
  }
  return s.empty() ? "unknown TLS error" : s;
}

void set_timeouts(int fd, int ms) {
  timeval tv{ms / 1000, (ms % 1000) * 1000};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}
}  // namespace

bool set_nonblocking(int fd, bool on) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0) return false;
  fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
  return fcntl(fd, F_SETFL, fl) == 0;
}

// ---------------- TlsContext ----------------

std::shared_ptr<TlsContext> TlsContext::server(const std::string& cert_pem, const std::string& key_pem) {
  SSL_CTX* c = SSL_CTX_new(TLS_server_method());
  if (!c) throw std::runtime_error("SSL_CTX_new: " + ssl_errors());
  SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
  SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  if (SSL_CTX_use_certificate_chain_file(c, cert_pem.c_str()) != 1 ||
      SSL_CTX_use_PrivateKey_file(c, key_pem.c_str(), SSL_FILETYPE_PEM) != 1 || SSL_CTX_check_private_key(c) != 1) {
    std::string e = ssl_errors();
    SSL_CTX_free(c);
    throw std::runtime_error("loading TLS cert/key: " + e);
  }
  return std::shared_ptr<TlsContext>(new TlsContext(c, true));
}

std::shared_ptr<TlsContext> TlsContext::client(const std::string& ca_pem) {
  SSL_CTX* c = SSL_CTX_new(TLS_client_method());
  if (!c) throw std::runtime_error("SSL_CTX_new: " + ssl_errors());
  SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
  SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  // Trust store = exactly our server certificate (pinning). No system CAs.
  if (SSL_CTX_load_verify_locations(c, ca_pem.c_str(), nullptr) != 1) {
    std::string e = ssl_errors();
    SSL_CTX_free(c);
    throw std::runtime_error("loading CA file " + ca_pem + ": " + e);
  }
  SSL_CTX_set_verify(c, SSL_VERIFY_PEER, nullptr);
  return std::shared_ptr<TlsContext>(new TlsContext(c, false));
}

TlsContext::~TlsContext() { SSL_CTX_free(ctx_); }

// ---------------- Transport ----------------

std::unique_ptr<Transport> Transport::plain(int fd) {
  set_nonblocking(fd, true);
  return std::unique_ptr<Transport>(new Transport(fd, nullptr));
}

std::unique_ptr<Transport> Transport::tls_accept(int fd, TlsContext& ctx, int timeout_ms, std::string& err) {
  set_nonblocking(fd, false);
  set_timeouts(fd, timeout_ms);  // bounds a client that connects and never speaks
  SSL* ssl = SSL_new(ctx.get());
  SSL_set_fd(ssl, fd);
  if (SSL_accept(ssl) != 1) {
    err = ssl_errors();
    SSL_free(ssl);
    ::close(fd);
    return nullptr;
  }
  set_nonblocking(fd, true);
  return std::unique_ptr<Transport>(new Transport(fd, ssl));
}

std::unique_ptr<Transport> Transport::tls_connect(int fd, TlsContext& ctx, const std::string& host, int timeout_ms,
                                                  std::string& err) {
  set_nonblocking(fd, false);
  set_timeouts(fd, timeout_ms);
  SSL* ssl = SSL_new(ctx.get());
  SSL_set_fd(ssl, fd);
  // Check the certificate is for the host we meant to reach.
  X509_VERIFY_PARAM* vp = SSL_get0_param(ssl);
  in_addr a4;
  if (inet_pton(AF_INET, host.c_str(), &a4) == 1) {
    X509_VERIFY_PARAM_set1_ip_asc(vp, host.c_str());
  } else {
    SSL_set_tlsext_host_name(ssl, host.c_str());
    X509_VERIFY_PARAM_set1_host(vp, host.c_str(), 0);
  }
  if (SSL_connect(ssl) != 1) {
    long vr = SSL_get_verify_result(ssl);
    err = ssl_errors();
    if (vr != X509_V_OK) err = std::string("certificate verification failed: ") + X509_verify_cert_error_string(vr);
    SSL_free(ssl);
    ::close(fd);
    return nullptr;
  }
  set_nonblocking(fd, true);
  return std::unique_ptr<Transport>(new Transport(fd, ssl));
}

Transport::~Transport() {
  if (ssl_) {
    std::lock_guard<std::mutex> lk(mu_);
    SSL_shutdown(ssl_);  // best-effort close_notify; non-blocking
    SSL_free(ssl_);
  }
  if (fd_ >= 0) ::close(fd_);
}

std::string Transport::describe() const {
  if (!ssl_) return "plaintext";
  return std::string(SSL_get_version(ssl_)) + " " + SSL_get_cipher_name(ssl_);
}

ssize_t Transport::read_some(void* buf, size_t n) {
  std::lock_guard<std::mutex> lk(mu_);
  if (ssl_) {
    ERR_clear_error();
    int r = SSL_read(ssl_, buf, static_cast<int>(n));
    if (r > 0) return r;
    switch (SSL_get_error(ssl_, r)) {
      case SSL_ERROR_WANT_READ:
      case SSL_ERROR_WANT_WRITE: return WOULD_BLOCK;
      case SSL_ERROR_ZERO_RETURN: return CLOSED;
      case SSL_ERROR_SYSCALL: return (errno == 0 || errno == ECONNRESET || errno == EPIPE) ? CLOSED : FAILED;
      default: return FAILED;
    }
  }
  for (;;) {
    ssize_t r = ::recv(fd_, buf, n, 0);
    if (r > 0) return r;
    if (r == 0) return CLOSED;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return WOULD_BLOCK;
    return errno == ECONNRESET ? CLOSED : FAILED;
  }
}

bool Transport::pending() {
  if (!ssl_) return false;
  std::lock_guard<std::mutex> lk(mu_);
  return SSL_pending(ssl_) > 0;
}

bool Transport::write_all(const void* buf, size_t n, int timeout_ms) {
  const auto* p = static_cast<const uint8_t*>(buf);
  size_t off = 0;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (off < n) {
    short wait_for = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (ssl_) {
        ERR_clear_error();
        int r = SSL_write(ssl_, p + off, static_cast<int>(n - off));
        if (r > 0) {
          off += static_cast<size_t>(r);
          continue;
        }
        int e = SSL_get_error(ssl_, r);
        if (e == SSL_ERROR_WANT_WRITE) wait_for = POLLOUT;
        else if (e == SSL_ERROR_WANT_READ) wait_for = POLLIN;
        else return false;
      } else {
        ssize_t r = ::send(fd_, p + off, n - off, MSG_NOSIGNAL);
        if (r > 0) {
          off += static_cast<size_t>(r);
          continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) wait_for = POLLOUT;
        else return false;
      }
    }
    // Lock released while waiting, so the reader can keep draining.
    auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    if (left.count() <= 0) return false;
    pollfd pf{fd_, wait_for, 0};
    int pr = ::poll(&pf, 1, static_cast<int>(left.count()));
    if (pr < 0 && errno != EINTR) return false;
    if (pr == 0) return false;  // timed out: slow / stuck peer
    if (wait_for == POLLIN) std::this_thread::yield();
  }
  return true;
}

void Transport::shutdown() { ::shutdown(fd_, SHUT_RDWR); }

}  // namespace chat
