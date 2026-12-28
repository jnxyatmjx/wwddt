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
  // Authenticated main database length before WAL replay, excluding proven zero padding.
  std::uint32_t effective_pages = 0;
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

using PageHmac = std::array<std::uint8_t, CipherParams::kHmacSize>;

struct MirrorCheckpoint {
  SourceFingerprint fingerprint;
  std::uint32_t output_pages = 0;
  // 0-indexed by (page_no - 1): 64-byte encrypted page HMAC of each effective mirror page.
  std::vector<PageHmac> page_hmacs;
  // Empty until the resulting mirror has been checked.
  std::string integrity_status;
};

struct IncrementalDelta {
  std::uint32_t changed_pages = 0;
  std::uint32_t total_pages = 0;
  MirrorStats stats;
  MirrorCheckpoint checkpoint;
};

inline constexpr char kIndexGapsStatus[] = "complete_with_index_gaps";

struct IntegrityReport {
  bool checked = false;
  bool skipped = false;
  bool ok = true;
  std::string detail;
  bool index_gaps = false;

  const char* status() const noexcept {
    if (!checked) return "skipped";
    if (!ok) return "failed";
    return index_gaps ? kIndexGapsStatus : "ok";
  }
};

class MirrorWriter {
 public:
  // Apply one effective page supplied by the main DB or committed WAL. If
  // previous is set, plain must contain the corresponding base mirror page.
  // Returns true for a new or changed page.
  static Result<bool> materialize_page(
      std::uint32_t page_no, Span<const std::uint8_t> encrypted, const DerivedKey& key,
      Span<std::uint8_t> plain, PageHmac& next, const PageHmac* previous = nullptr);

  // Full plaintext mirror materialization:
  // - Captures consistent main DB + WAL snapshot (with tear/HMAC retry)
  // - Applies PageCodec to each effective page (committed WAL overrides main DB)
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
  // rechecks the lock page, new pages, changed tags and zero tags before atomic replacement.
  static Result<IncrementalDelta> apply_incremental(
      const std::filesystem::path& source_db_path,
      const DerivedKey& key,
      const MirrorCheckpoint& prev_checkpoint,
      const std::filesystem::path& mirror_path,
      const SnapshotOptions& snap_opts = {});

  // A legacy filename hint cannot exempt a database. Only a declared FTS5
  // MMFtsTokenizer table selects per-physical-table verification.
  static Result<IntegrityReport> verify_mirror(
      const std::filesystem::path& mirror_path,
      bool is_fts_db = false);
};

}  // namespace wxdt
