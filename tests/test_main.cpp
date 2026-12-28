#include <iostream>
#include <string>

#include "test_framework.h"

namespace wxdt::test {
void register_page_codec_tests();
void register_kdf_tests();
void register_full_db_tests();
void register_wal_tests();
void register_keystore_tests();
void register_discovery_tests();
void register_cli_and_sqlite_tests();
void register_p2_tests();
void register_zstd_tests();
void register_p3_tests();
void register_p4_tests();
void register_p5_tests();
void register_p6_tests();
}  // namespace wxdt::test

int main(int argc, char** argv) {
  using namespace wxdt::test;
  register_page_codec_tests();
  register_kdf_tests();
  register_full_db_tests();
  register_wal_tests();
  register_keystore_tests();
  register_discovery_tests();
  register_cli_and_sqlite_tests();
  register_p2_tests();
  register_zstd_tests();
  register_p3_tests();
  register_p4_tests();
  register_p5_tests();
  register_p6_tests();

  const std::string filter_suite = (argc >= 2 && argv[1] != nullptr) ? argv[1] : "";

  int passed = 0;
  int failed = 0;
  int skipped = 0;
  int matched = 0;

  for (const auto& tc : registry()) {
    if (!filter_suite.empty() && tc.suite != filter_suite) {
      continue;
    }
    ++matched;
    try {
      tc.fn();
      std::cout << "[PASS] " << tc.suite << "." << tc.name << "\n";
      ++passed;
    } catch (const TestSkip& sk) {
      std::cout << "[SKIP] " << tc.suite << "." << tc.name << " (" << sk.what() << ")\n";
      ++skipped;
    } catch (const std::exception& ex) {
      std::cerr << "[FAIL] " << tc.suite << "." << tc.name << "\n  " << ex.what() << "\n";
      ++failed;
    }
  }

  if (matched == 0) {
    std::cerr << "No tests matched suite filter '" << filter_suite << "'\n";
    return 1;
  }

  std::cout << "Summary: passed=" << passed << " skipped=" << skipped
            << " failed=" << failed << "\n";

  if (failed > 0) {
    return 1;
  }
  // When running a single suite via CTest and every test in that suite was skipped,
  // exit with 77 (CTest SKIP_RETURN_CODE).
  if (!filter_suite.empty() && passed == 0 && skipped > 0) {
    return 77;
  }
  return 0;
}
