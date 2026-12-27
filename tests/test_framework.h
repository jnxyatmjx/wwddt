#pragma once

#include <cstdio>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace wxdt::test {

struct TestFailure : public std::runtime_error {
  explicit TestFailure(const std::string& msg) : std::runtime_error(msg) {}
};

struct TestSkip : public std::runtime_error {
  explicit TestSkip(const std::string& msg) : std::runtime_error(msg) {}
};

struct TestCase {
  std::string suite;
  std::string name;
  std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
  static std::vector<TestCase> tests;
  return tests;
}

inline void register_test(std::string suite, std::string name, std::function<void()> fn) {
  registry().push_back(TestCase{std::move(suite), std::move(name), std::move(fn)});
}

inline void fail_at(const char* file, int line, const std::string& detail) {
  std::ostringstream oss;
  oss << file << ":" << line << ": " << detail;
  throw TestFailure(oss.str());
}

}  // namespace wxdt::test

#define WXDT_CHECK(expr)                                                           \
  do {                                                                             \
    if (!(expr)) {                                                                 \
      ::wxdt::test::fail_at(__FILE__, __LINE__, "Check failed: " #expr);           \
    }                                                                              \
  } while (0)

#define WXDT_CHECK_MSG(expr, msg)                                                  \
  do {                                                                             \
    if (!(expr)) {                                                                 \
      ::wxdt::test::fail_at(__FILE__, __LINE__,                                    \
                            std::string("Check failed: " #expr " — ") + (msg));    \
    }                                                                              \
  } while (0)

#define WXDT_CHECK_EQ(a, b)                                                        \
  do {                                                                             \
    const auto& _va = (a);                                                         \
    const auto& _vb = (b);                                                         \
    if (!(_va == _vb)) {                                                           \
      std::ostringstream _oss;                                                     \
      _oss << "Expected (" #a ") == (" #b ")";                                     \
      ::wxdt::test::fail_at(__FILE__, __LINE__, _oss.str());                       \
    }                                                                              \
  } while (0)

#define WXDT_SKIP_TEST(reason)                                                     \
  do {                                                                             \
    throw ::wxdt::test::TestSkip(reason);                                          \
  } while (0)
