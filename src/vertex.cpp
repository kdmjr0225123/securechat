#include "chat/vertex.h"

#include <curl/curl.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <nlohmann/json.hpp>
#include <random>
#include <stdexcept>

namespace chat {

using json = nlohmann::json;
using namespace std::chrono;

namespace {

void curl_global_once() {
  static const bool ok = [] { return curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK; }();
  if (!ok) throw std::runtime_error("curl_global_init failed");
}

size_t append_cb(char* ptr, size_t size, size_t n, void* user) {
  auto* s = static_cast<std::string*>(user);
  size_t len = size * n;
  if (s->size() + len > (1u << 20)) return 0;  // cap reply at 1 MB (abort transfer)
  s->append(ptr, len);
  return len;
}

struct HttpResult {
  long status = 0;      // 0 => transport error
  std::string body;
  std::string error;    // transport error text
};

HttpResult http_post(const std::string& url, const std::string& token, const std::string& body,
                     long connect_ms, long total_ms) {
  curl_global_once();
  HttpResult r;
  CURL* h = curl_easy_init();
  if (!h) {
    r.error = "curl_easy_init failed";
    return r;
  }
  struct curl_slist* hdrs = nullptr;
  std::string auth = "Authorization: Bearer " + token;
  hdrs = curl_slist_append(hdrs, auth.c_str());
  hdrs = curl_slist_append(hdrs, "Content-Type: application/json; charset=utf-8");
  curl_easy_setopt(h, CURLOPT_URL, url.c_str());
  curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
  curl_easy_setopt(h, CURLOPT_POSTFIELDS, body.c_str());
  curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
  curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, append_cb);
  curl_easy_setopt(h, CURLOPT_WRITEDATA, &r.body);
  curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, connect_ms);
  curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, total_ms);
  curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);         // threads: no SIGALRM-based DNS timeouts
  curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);   // never disabled
  curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https,http");  // http only reachable via test override
  CURLcode rc = curl_easy_perform(h);
  if (rc != CURLE_OK) {
    r.error = curl_easy_strerror(rc);
    r.status = 0;
  } else {
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &r.status);
  }
  curl_slist_free_all(hdrs);
  curl_easy_cleanup(h);
  return r;
}

std::string run_cmd(const char* cmd) {
  FILE* p = ::popen(cmd, "r");
  if (!p) return {};
  std::string out;
  char buf[512];
  while (size_t n = std::fread(buf, 1, sizeof buf, p)) out.append(buf, n);
  ::pclose(p);
  while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) out.pop_back();
  return out;
}

}  // namespace

// ---------------- TokenManager ----------------

TokenManager::TokenManager(Fetcher fetch, std::chrono::seconds every) : fetch_(std::move(fetch)), every_(every) {}

TokenManager::~TokenManager() { stop(); }

std::string TokenManager::get() {
  {
    std::shared_lock<std::shared_mutex> lk(mu_);  // readers: every Q1 worker, concurrently
    if (!token_.empty()) return token_;
  }
  refresh();
  std::shared_lock<std::shared_mutex> lk(mu_);
  return token_;
}

void TokenManager::refresh() {
  std::string fresh = fetch_();  // network / subprocess work done OUTSIDE the lock
  if (fresh.empty()) throw std::runtime_error("could not obtain an access token");
  std::unique_lock<std::shared_mutex> lk(mu_);  // writer: the refresher
  token_ = std::move(fresh);
  refreshes_.fetch_add(1);
}

void TokenManager::start() {
  if (th_.joinable()) return;
  {
    std::lock_guard<std::mutex> lk(cv_mu_);
    stop_ = false;
  }
  th_ = std::thread([this] {
    std::unique_lock<std::mutex> lk(cv_mu_);
    while (!cv_.wait_for(lk, every_, [this] { return stop_; })) {
      lk.unlock();
      try {
        refresh();
      } catch (const std::exception&) {
        // keep the old token; the next request's 401 surfaces the problem
      }
      lk.lock();
    }
  });
}

void TokenManager::stop() {
  {
    std::lock_guard<std::mutex> lk(cv_mu_);
    stop_ = true;
  }
  cv_.notify_all();
  if (th_.joinable()) th_.join();
}

TokenManager::Fetcher TokenManager::default_fetcher() {
  return [] {
    if (const char* t = std::getenv("VERTEX_ACCESS_TOKEN"); t && *t) return std::string(t);
    // GCE metadata server: only answers on a GCP VM with an attached service account.
    {
      curl_global_once();
      std::string body;
      CURL* h = curl_easy_init();
      struct curl_slist* hdrs = curl_slist_append(nullptr, "Metadata-Flavor: Google");
      curl_easy_setopt(h, CURLOPT_URL,
                       "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token");
      curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
      curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, append_cb);
      curl_easy_setopt(h, CURLOPT_WRITEDATA, &body);
      curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, 300L);
      curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, 1000L);
      curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
      long code = 0;
      if (curl_easy_perform(h) == CURLE_OK) curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
      curl_slist_free_all(hdrs);
      curl_easy_cleanup(h);
      if (code == 200) {
        auto j = json::parse(body, nullptr, false);
        if (!j.is_discarded() && j.contains("access_token")) return j["access_token"].get<std::string>();
      }
    }
    std::string t = run_cmd("gcloud auth application-default print-access-token 2>/dev/null");
    if (t.empty()) t = run_cmd("gcloud auth print-access-token 2>/dev/null");
    if (t.empty()) throw std::runtime_error("no Vertex AI credentials (set VERTEX_ACCESS_TOKEN or run gcloud auth)");
    return t;
  };
}

// ---------------- VertexClient ----------------

void vertex_config_from_env(VertexConfig& cfg) {
  auto env = [](const char* k) -> std::string {
    const char* v = std::getenv(k);
    return v ? v : "";
  };
  if (cfg.project.empty()) cfg.project = env("VERTEX_PROJECT");
  if (cfg.location.empty()) cfg.location = env("VERTEX_LOCATION");
  if (cfg.model.empty()) cfg.model = env("VERTEX_MODEL");
}

VertexClient::VertexClient(VertexConfig cfg, std::shared_ptr<TokenManager> tokens)
    : cfg_(std::move(cfg)), tokens_(std::move(tokens)), bucket_tokens_(cfg_.outbound_burst),
      bucket_last_(steady_clock::now()) {
  if (cfg_.project.empty() || cfg_.location.empty() || cfg_.model.empty())
    throw std::invalid_argument("vertex: project, location and model must be configured");
  std::string base = cfg_.endpoint_override.empty()
                         ? "https://" + cfg_.location + "-aiplatform.googleapis.com"
                         : cfg_.endpoint_override;
  url_ = base + "/v1/projects/" + cfg_.project + "/locations/" + cfg_.location + "/publishers/google/models/" +
         cfg_.model + ":generateContent";
  curl_global_once();
}

VertexClient::~VertexClient() = default;

std::string VertexClient::build_body(const LlmRequest& req, const VertexConfig& cfg) {
  LlmRequest user_part = req;
  user_part.system_instruction.clear();  // instructions travel separately, never mixed with data
  std::string text = build_prompt_text(user_part);
  auto first = text.find_first_not_of('\n');
  if (first != std::string::npos) text.erase(0, first);
  json j = {
      {"systemInstruction", {{"parts", json::array({{{"text", req.system_instruction}}})}}},
      {"contents", json::array({{{"role", "user"}, {"parts", json::array({{{"text", text}}})}}})},
      {"generationConfig", {{"maxOutputTokens", cfg.max_output_tokens}, {"temperature", cfg.temperature}}},
  };
  return j.dump();
}

std::string VertexClient::parse_reply(const std::string& body, uint64_t* in_tok, uint64_t* out_tok) {
  auto j = json::parse(body, nullptr, false);
  if (j.is_discarded()) throw std::runtime_error("vertex: reply is not JSON");
  if (j.contains("usageMetadata")) {
    auto& u = j["usageMetadata"];
    if (in_tok && u.contains("promptTokenCount")) *in_tok = u["promptTokenCount"].get<uint64_t>();
    if (out_tok && u.contains("candidatesTokenCount")) *out_tok = u["candidatesTokenCount"].get<uint64_t>();
  }
  // Every hop is checked: blocked or empty responses are normal, not crashes.
  if (!j.contains("candidates") || !j["candidates"].is_array() || j["candidates"].empty())
    throw std::runtime_error("vertex: empty or blocked response (no candidates)");
  auto& c = j["candidates"][0];
  if (!c.contains("content") || !c["content"].contains("parts") || !c["content"]["parts"].is_array() ||
      c["content"]["parts"].empty() || !c["content"]["parts"][0].contains("text") ||
      !c["content"]["parts"][0]["text"].is_string())
    throw std::runtime_error("vertex: response has no text (finishReason=" +
                             (c.contains("finishReason") ? c["finishReason"].dump() : std::string("?")) + ")");
  return c["content"]["parts"][0]["text"].get<std::string>();
}

bool VertexClient::acquire_outbound() {
  auto deadline = steady_clock::now() + milliseconds(cfg_.limiter_wait_ms);
  for (;;) {
    double wait_s;
    {
      std::lock_guard<std::mutex> lk(limiter_mu_);
      auto now = steady_clock::now();
      double dt = duration<double>(now - bucket_last_).count();
      bucket_tokens_ = std::min(cfg_.outbound_burst, bucket_tokens_ + dt * cfg_.outbound_rps);
      bucket_last_ = now;
      if (bucket_tokens_ >= 1.0) {
        bucket_tokens_ -= 1.0;
        return true;
      }
      wait_s = (1.0 - bucket_tokens_) / cfg_.outbound_rps;
    }
    auto wake = steady_clock::now() + duration_cast<steady_clock::duration>(duration<double>(wait_s));
    if (wake > deadline) return false;
    std::this_thread::sleep_until(wake);  // no lock held while waiting
  }
}

std::string VertexClient::complete(const LlmRequest& req) {
  {
    std::lock_guard<std::mutex> lk(stats_mu_);
    stats_.calls++;
  }
  auto fail = [this](const std::string& why) -> std::runtime_error {
    std::lock_guard<std::mutex> lk(stats_mu_);
    stats_.errors++;
    return std::runtime_error(why);
  };
  if (!acquire_outbound()) throw fail("vertex: outbound rate limit (quota protection)");

  const std::string body = build_body(req, cfg_);
  thread_local std::mt19937 rng{std::random_device{}()};
  auto start = steady_clock::now();
  std::string last_err;
  for (int attempt = 0; attempt <= cfg_.max_retries; ++attempt) {
    if (attempt > 0) {
      int base = std::min(cfg_.backoff_max_ms, cfg_.backoff_base_ms << (attempt - 1));
      std::uniform_int_distribution<int> jitter(0, base);
      std::this_thread::sleep_for(milliseconds(base + jitter(rng)));
      std::lock_guard<std::mutex> lk(stats_mu_);
      stats_.retries++;
    }
    std::string token = tokens_->get();
    HttpResult r = http_post(url_, token, body, cfg_.connect_timeout_ms, cfg_.total_timeout_ms);
    if (r.status == 200) {
      uint64_t in = 0, out = 0;
      std::string text;
      try {
        text = parse_reply(r.body, &in, &out);
      } catch (const std::exception& e) {
        throw fail(e.what());  // blocked / malformed: retrying gives the same answer
      }
      std::lock_guard<std::mutex> lk(stats_mu_);
      stats_.ok++;
      stats_.prompt_tokens += in;
      stats_.output_tokens += out;
      stats_.total_latency_ms += duration_cast<milliseconds>(steady_clock::now() - start).count();
      return text;
    }
    if (r.status == 0) {
      last_err = "transport: " + r.error;  // timeout, refused, reset: transient
      continue;
    }
    if (r.status == 429 || r.status >= 500) {
      last_err = "HTTP " + std::to_string(r.status);
      continue;
    }
    if (r.status == 401) {
      try {
        tokens_->refresh();  // the NEXT request gets a new token; this one fails
      } catch (const std::exception&) {
      }
    }
    throw fail("vertex: HTTP " + std::to_string(r.status) + " (not retried)");
  }
  throw fail("vertex: giving up after " + std::to_string(cfg_.max_retries + 1) + " attempts (" + last_err + ")");
}

VertexStats VertexClient::stats() const {
  std::lock_guard<std::mutex> lk(stats_mu_);
  return stats_;
}

}  // namespace chat
