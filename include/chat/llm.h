// LLM backend interface. Week 2 ships the mock (canned answers after a random
// delay, deterministic per prompt); Week 3 adds the Vertex AI client behind
// the same interface.
#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

namespace chat {

struct LlmRequest {
  std::string system_instruction;
  std::string context;  // delimited, untrusted chat history (summaries)
  std::string prompt;   // untrusted user text
};

class LlmBackend {
 public:
  virtual ~LlmBackend() = default;
  // Blocking; runs on a Q1 worker. Throws on failure.
  virtual std::string complete(const LlmRequest& req) = 0;
  virtual const char* name() const = 0;
};

// timeout > 0 simulates the HTTP client's total timeout: a reply that would
// take longer throws "timeout" after `timeout` (fault injection, Step 8).
std::unique_ptr<LlmBackend> make_mock_llm(std::chrono::milliseconds min_delay, std::chrono::milliseconds max_delay,
                                          std::chrono::milliseconds timeout = std::chrono::milliseconds(0));

// Builds the prompt layout used for every backend: instructions first, then
// chat history inside an explicit <chat_history> block marked as data.
std::string build_prompt_text(const LlmRequest& req);

// Treat model output as untrusted: cap length, replace control characters.
std::string clean_llm_output(const std::string& s, size_t max_len = 1000);

}  // namespace chat
