#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <vector>

#include "core/error.h"
#include "core/kdf.h"
#include "core/wal_replayer.h"

namespace wxdt {

struct SourceFingerprint {
  std::uint64_t db_size = 0;
  std::uint64_t db_mtime_ns = 0;
  std::array<std::uint8_t, CipherParams::kSaltSize> db_salt{};
  std::uint32_t db_salt_len = 0;
  // Main page 1 can change inside a preallocated file before mtime advances.
  std::array<std::uint8_t, CipherParams::kHmacSize> db_page1_hmac{};

  bool wal_exists = false;
  std::uint64_t wal_size = 0;
  std::uint64_t wal_mtime_ns = 0;
  std::array<std::uint8_t, kWalHeaderSize> wal_header{};
  std::uint32_t wal_header_len = 0;

  bool operator==(const SourceFingerprint& o) const noexcept;
  bool operator!=(const SourceFingerprint& o) const noexcept { return !(*this == o); }
};

struct SnapshotOptions {
  // DESIGN.md 1.5: default up to 5 attempts with exponential backoff 50ms -> 800ms.
  std::uint32_t max_attempts = 5;
  std::uint32_t initial_backoff_ms = 50;
  std::uint32_t max_backoff_ms = 800;

  // Test hook invoked after reading DB/WAL bytes and before post-read fingerprint verification.
  std::function<void(std::uint32_t attempt)> on_between_reads;
};

struct RawSnapshot {
  SourceFingerprint fingerprint;
  std::vector<std::uint8_t> db_bytes;
  std::vector<std::uint8_t> wal_bytes;
  std::uint32_t attempts_used = 1;
};

class SnapshotReader {
 public:
  static std::filesystem::path wal_path_for(const std::filesystem::path& db_path);

  // Reads main DB + WAL fingerprint strictly via shared read-only OS file handles (never SQLite).
  static Result<SourceFingerprint> read_fingerprint(const std::filesystem::path& db_path);

  // Captures a mutually consistent (main DB + WAL) byte snapshot verified by pre/post
  // fingerprints with exponential backoff retry.
  static Result<RawSnapshot> capture(
      const std::filesystem::path& db_path,
      const SnapshotOptions& opts = {});
};

}  // namespace wxdt
