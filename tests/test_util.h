// Tiny dependency-free test harness (no gtest needed on the lab VM).
#pragma once

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace t {
struct Case {
  const char* name;
  std::function<void()> fn;
};
inline std::vector<Case>& registry() {
  static std::vector<Case> r;
  return r;
}
inline int& failures() {
  static int f = 0;
  return f;
}
struct Reg {
  Reg(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); }
};
inline int run_all() {
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  int failed_cases = 0;
  for (auto& c : registry()) {
    int before = failures();
    try {
      c.fn();
    } catch (const std::exception& e) {
      std::printf("    unexpected exception: %s\n", e.what());
      failures()++;
    }
    bool ok = failures() == before;
    if (!ok) failed_cases++;
    std::printf("[%s] %s\n", ok ? " PASS " : " FAIL ", c.name);
  }
  std::printf("\n%zu cases, %d failed\n", registry().size(), failed_cases);
  return failed_cases ? 1 : 0;
}
}  // namespace t

#define TEST_CAT2(a, b) a##b
#define TEST_CAT(a, b) TEST_CAT2(a, b)
#define TEST(name)                                                        \
  static void TEST_CAT(test_fn_, __LINE__)();                             \
  static t::Reg TEST_CAT(test_reg_, __LINE__)(name, TEST_CAT(test_fn_, __LINE__)); \
  static void TEST_CAT(test_fn_, __LINE__)()

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::printf("    CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      t::failures()++;                                                       \
    }                                                                        \
  } while (0)

#define CHECK_THROWS(expr)                                                         \
  do {                                                                             \
    bool _threw = false;                                                           \
    try {                                                                          \
      (void)(expr);                                                                \
    } catch (...) {                                                                \
      _threw = true;                                                               \
    }                                                                              \
    if (!_threw) {                                                                 \
      std::printf("    CHECK_THROWS failed %s:%d: %s\n", __FILE__, __LINE__, #expr); \
      t::failures()++;                                                             \
    }                                                                              \
  } while (0)
