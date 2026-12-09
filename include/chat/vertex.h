// Vertex AI backend (Step 7): REST generateContent over HTTPS with libcurl.
//
//   POST https://{LOCATION}-aiplatform.googleapis.com/v1/projects/{PROJECT}/
//        locations/{LOCATION}/publishers/google/models/{MODEL}:generateContent
//
// Robustness:
//   * connect + total timeouts, so a slow API can never hold a Q1 worker forever
//   * retries with exponential backoff + jitter on 429 / 5xx / transport errors;
//     NO retry on other 4xx (auth / bad request)
//   * TokenManager: access tokens expire (~1 h). A refresher thread replaces the
//     token under a std::shared_mutex (many readers, one writer)
//   * a global outbound token bucket keeps the whole server within quota
//
// Security / privacy:
//   * the access token only ever appears in the Authorization header; it is
//     never logged and never placed in the request body
//   * project / location / model come from config (flags or env), never code
//   * the reply is untrusted: candidates[0].content.parts[0].text is checked to
//     exist, and the caller passes it through clean_llm_output()
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>

#include "chat/llm.h"

namespace chat {

struct VertexConfig {
  std::string project, location, model;  // required for live mode (flags / env)
  std::string endpoint_override;         // tests: e.g. "http://127.0.0.1:PORT" (replaces scheme+host)
  long connect_timeout_ms = 5000;
  long total_timeout_ms = 20000;
  int max_retries = 3;                   // retries after the first attempt
  int backoff_base_ms = 250;             // 250, 500, 1000 ... (+ up to 100% jitter)
  int backoff_max_ms = 4000;
  double outbound_rps = 2.0;             // global limiter for the whole server
  double outbound_burst = 5.0;
  long limiter_wait_ms = 10000;          // give up (BUSY-like error) if no token by then
  int max_output_tokens = 512;
  double temperature = 0.3;
  int token_refresh_s = 45 * 60;         // tokens live ~60 min; refresh well before
};

// Thread-safe access token holder with a background refresher.
class TokenManager {
 public:
  using Fetcher = std::function<std::string()>;  // returns a fresh token or throws
  TokenManager(Fetcher fetch, std::chrono::seconds refresh_every);
  ~TokenManager();
  TokenManager(const TokenManager&) = delete;
  TokenManager& operator=(const TokenManager&) = delete;

  std::string get();      // shared lock; fetches synchronously if empty
  void refresh();         // unique lock; replaces the token
  void start();           // spawn refresher thread
  void stop();
  uint64_t refresh_count() const { return refreshes_.load(); }

  // Default fetchers, tried in order by default_fetcher():
  //   1. $VERTEX_ACCESS_TOKEN (pre-minted token; never written to disk by us)
  //   2. GCE metadata server (service account attached to the VM; no key file)
  //   3. `gcloud auth application-default print-access-token`
  static Fetcher default_fetcher();

 private:
  Fetcher fetch_;
  std::chrono::seconds every_;
  mutable std::shared_mutex mu_;  // leaf lock
  std::string token_;
  std::atomic<uint64_t> refreshes_{0};
  std::mutex cv_mu_;
  std::condition_variable cv_;
  bool stop_ = false;
  std::thread th_;
};

struct VertexStats {
  uint64_t calls = 0, ok = 0, retries = 0, errors = 0, prompt_tokens = 0, output_tokens = 0;
  uint64_t total_latency_ms = 0;
};

class VertexClient : public LlmBackend {
 public:
  VertexClient(VertexConfig cfg, std::shared_ptr<TokenManager> tokens);
  ~VertexClient() override;
  std::string complete(const LlmRequest& req) override;  // throws on failure
  const char* name() const override { return "vertex"; }
  VertexStats stats() const;
  std::string url() const { return url_; }

  // Exposed for tests: the JSON body we would send.
  static std::string build_body(const LlmRequest& req, const VertexConfig& cfg);
  // Parse a generateContent response; throws if the text field is missing.
  static std::string parse_reply(const std::string& body, uint64_t* prompt_tokens = nullptr,
                                 uint64_t* output_tokens = nullptr);

 private:
  bool acquire_outbound();
  VertexConfig cfg_;
  std::shared_ptr<TokenManager> tokens_;
  std::string url_;

  std::mutex limiter_mu_;  // leaf lock
  double bucket_tokens_;
  std::chrono::steady_clock::time_point bucket_last_;

  mutable std::mutex stats_mu_;  // leaf lock
  VertexStats stats_;
};

// Reads VERTEX_PROJECT / VERTEX_LOCATION / VERTEX_MODEL if the fields are empty.
void vertex_config_from_env(VertexConfig& cfg);

}  // namespace chat
