#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "core/error.h"
#include "core/kdf.h"
#include "core/snapshot_reader.h"

namespace wxdt {

struct MirrorStats {
  std::uint32_t main_db_pages = 0;
  std::uint32_t wal_total_frames = 0;
  std::uint32_t wal_committed_frames = 0;
  std::uint32_t commit_db_pages = 0;
  std::uint32_t output_pages = 0;
  std::uint32_t hmac_failures = 0;
  std::uint32_t attempts_used = 0;
  bool wal_truncated = false;
  std::string wal_warning;
  SourceFingerprint fingerprint;
};

struct MirrorCheckpoint {
  SourceFingerprint fingerprint;
  std::uint32_t output_pages = 0;
  // 0-indexed by (page_no - 1): 64-byte encrypted page HMAC of each effective mirror page.
  std::vector<std::array<std::uint8_t, CipherParams::kHmacSize>> page_hmacs;
};

struct IncrementalDelta {
  std::uint32_t changed_pages = 0;
  std::uint32_t total_pages = 0;
  MirrorStats stats;
  MirrorCheckpoint checkpoint;
};

struct IntegrityReport {
  bool checked = false;
  bool skipped = false;
  bool ok = true;
  std::string detail;
};

class MirrorWriter {
 public:
  // Full plaintext mirror materialization:
  // - Captures consistent main DB + WAL snapshot (with tear/HMAC retry)
  // - Verifies HMAC and decrypts every effective page (WAL committed frames override main DB)
  // - Truncates/extends to WAL commit page count and updates SQLite header [28..32)
  // - Atomically writes mirror_out_path via temporary file + rename / MoveFileExW
  static Result<MirrorStats> materialize_full(
      const std::filesystem::path& source_db_path,
      const DerivedKey& key,
      const std::filesystem::path& mirror_out_path,
      const SnapshotOptions& snap_opts = {},
      MirrorCheckpoint* out_checkpoint = nullptr,
      MirrorStats* out_failure_stats = nullptr);

  // Minimal page-level incremental mirror patch:
  // Compares trailing 64-byte encrypted page HMACs against prev_checkpoint and
  // decrypts only pages whose HMAC changed (or newly added pages), then atomically updates mirror_path.
  static Result<IncrementalDelta> apply_incremental(
      const std::filesystem::path& source_db_path,
      const DerivedKey& key,
      const MirrorCheckpoint& prev_checkpoint,
      const std::filesystem::path& mirror_path,
      const SnapshotOptions& snap_opts = {});

  // Runs SQLite3 PRAGMA integrity_check on a materialized plaintext mirror when SQLite3
  // was found at build time (exempts FTS databases with private tokenizers when exclude_fts=true).
  static Result<IntegrityReport> verify_mirror(
      const std::filesystem::path& mirror_path,
      bool is_fts_db = false);
};

}  // namespace wxdt
