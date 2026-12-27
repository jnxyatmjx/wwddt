#include "core/mirror_writer.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <thread>

#include "core/page_codec.h"
#include "core/platform.h"
#include "core/sqlite_db.h"
#include "core/wal_replayer.h"

namespace wxdt {

namespace {

bool is_supported_sqlite_header_page_size(const std::uint8_t* page1) noexcept {
  // Verify only when Page 1 begins with SQLite magic header (always restored by PageCodec).
  const std::uint16_t hdr_page_size = read_be16(page1 + 16);
  // Allow 0 in synthetic raw byte page buffers that didn't populate offset 16..18,
  // while rejecting valid non-4096 SQLite page sizes (512, 1024, 2048, 8192, 16384, 32768, 1=65536).
  return hdr_page_size == 0 || hdr_page_size == CipherParams::kPageSize;
}

}  // namespace

Result<bool> MirrorWriter::materialize_page(
    std::uint32_t page_no, Span<const std::uint8_t> encrypted, const DerivedKey& key,
    Span<std::uint8_t> plain, PageHmac& next, const PageHmac* previous) {
  if (page_no == 0 || plain.size() != CipherParams::kPageSize) {
    return Error{ErrorLayer::Engine, ErrorCode::InvalidArgument, "Invalid mirror page or buffer"};
  }
  auto tag = PageCodec::extract_page_hmac(encrypted);
  if (!tag) return tag.error();
  const bool changed = !previous || *previous != tag.value();
  // A body edit can leave the lock page's zero trailer intact. Recheck this
  // page even when its trailer matches, including nonzero encrypted versions.
  if (changed || page_no == kLockBytePage || tag.value() == PageHmac{}) {
    auto decoded = PageCodec::decrypt_page(page_no, encrypted, key, plain);
    if (!decoded) return decoded.error();
  }
  next = tag.value();
  return changed;
}

Result<MirrorStats> MirrorWriter::materialize_full(
    const std::filesystem::path& source_db_path,
    const DerivedKey& key,
    const std::filesystem::path& mirror_out_path,
    const SnapshotOptions& snap_opts,
    MirrorCheckpoint* out_checkpoint,
    MirrorStats* out_failure_stats) {
  const std::uint32_t max_attempts = std::max<std::uint32_t>(1, snap_opts.max_attempts);
  std::uint32_t backoff_ms = snap_opts.initial_backoff_ms;
  std::uint32_t cumulative_hmac_failures = 0;
  Error last_hmac_error{ErrorLayer::Engine, ErrorCode::HmacMismatch, "HMAC verification failed"};

  for (std::uint32_t outer_attempt = 1; outer_attempt <= max_attempts; ++outer_attempt) {
    SnapshotOptions inner_opts = snap_opts;
    // Let SnapshotReader handle fingerprint retries up to remaining budget.
    inner_opts.max_attempts = max_attempts - outer_attempt + 1;

    auto snap_res = SnapshotReader::capture(source_db_path, inner_opts);
    if (!snap_res.ok()) {
      return snap_res.error();
    }
    RawSnapshot& snap = snap_res.value();

    MirrorStats stats;
    stats.fingerprint = snap.fingerprint;
    stats.main_db_pages =
        static_cast<std::uint32_t>(snap.db_bytes.size() / CipherParams::kPageSize);
    stats.attempts_used = outer_attempt + snap.attempts_used - 1;

    // Index WAL first so stats reflect WAL frame counts even if an HMAC check fails.
    auto wal_idx_res = WalReplayer::index_frames(snap.wal_bytes);
    if (!wal_idx_res.ok()) {
      if (out_failure_stats != nullptr) {
        *out_failure_stats = stats;
      }
      return wal_idx_res.error();
    }
    const WalIndex& wal_idx = wal_idx_res.value();
    stats.wal_total_frames = wal_idx.total_valid_frames;
    stats.wal_committed_frames = wal_idx.committed_frame_count;
    stats.commit_db_pages = wal_idx.commit_db_pages;
    stats.wal_truncated = wal_idx.truncated_tail;
    stats.wal_warning = wal_idx.warning;

    const std::uint32_t final_pages =
        (wal_idx.commit_db_pages > 0) ? wal_idx.commit_db_pages : stats.main_db_pages;
    stats.output_pages = final_pages;

    std::vector<std::uint8_t> mirror_bytes(
        static_cast<std::size_t>(final_pages) * CipherParams::kPageSize, 0);
    std::vector<PageHmac> page_hmacs(final_pages);

    bool hmac_failed_this_attempt = false;
    for (std::uint32_t page_no = 1; page_no <= final_pages; ++page_no) {
      Span<const std::uint8_t> enc_page;
      auto wal_it = wal_idx.committed_page_offsets.find(page_no);
      if (wal_it != wal_idx.committed_page_offsets.end()) {
        enc_page = Span<const std::uint8_t>(snap.wal_bytes)
                       .subspan(wal_it->second, CipherParams::kPageSize);
      } else if (page_no <= stats.main_db_pages) {
        const std::size_t off =
            static_cast<std::size_t>(page_no - 1) * CipherParams::kPageSize;
        enc_page = Span<const std::uint8_t>(snap.db_bytes)
                       .subspan(off, CipherParams::kPageSize);
      } else {
        // Page beyond main_db_pages not present in WAL remains zero-filled.
        continue;
      }

      Span<std::uint8_t> out_page(
          mirror_bytes.data() +
              static_cast<std::size_t>(page_no - 1) * CipherParams::kPageSize,
          CipherParams::kPageSize);
      auto dec_res = materialize_page(page_no, enc_page, key, out_page, page_hmacs[page_no - 1]);
      if (!dec_res.ok()) {
        if (dec_res.error().code == ErrorCode::HmacMismatch) {
          ++cumulative_hmac_failures;
          stats.hmac_failures = cumulative_hmac_failures;
          last_hmac_error = dec_res.error();
          hmac_failed_this_attempt = true;
          if (out_failure_stats != nullptr) {
            *out_failure_stats = stats;
          }
          break;
        }
        return dec_res.error();
      }
    }

    if (hmac_failed_this_attempt) {
      if (outer_attempt < max_attempts && backoff_ms > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms));
        backoff_ms = std::min(backoff_ms * 2, std::max(backoff_ms, snap_opts.max_backoff_ms));
        continue;
      }
      if (outer_attempt < max_attempts) {
        continue;
      }
      return last_hmac_error;
    }

    if (final_pages >= 1 && !is_supported_sqlite_header_page_size(mirror_bytes.data())) {
      return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                   "Decrypted Page 1 header declares a non-4096 SQLite page size"};
    }

    // DESIGN.md 4.3: update SQLite in-header database size [28..32) to WAL commit page count.
    if (wal_idx.commit_db_pages > 0 && final_pages >= 1) {
      write_be32(mirror_bytes.data() + 28, final_pages);
    }

    auto write_res = write_private_file_atomic(mirror_out_path, mirror_bytes);
    if (!write_res.ok()) {
      return write_res.error();
    }

    stats.hmac_failures = cumulative_hmac_failures;
    if (out_checkpoint != nullptr) {
      out_checkpoint->integrity_status.clear();
      out_checkpoint->fingerprint = snap.fingerprint;
      out_checkpoint->output_pages = final_pages;
      out_checkpoint->page_hmacs = std::move(page_hmacs);
    }
    return stats;
  }

  return last_hmac_error;
}

Result<IncrementalDelta> MirrorWriter::apply_incremental(
    const std::filesystem::path& source_db_path,
    const DerivedKey& key,
    const MirrorCheckpoint& prev_checkpoint,
    const std::filesystem::path& mirror_path,
    const SnapshotOptions& snap_opts) {
  std::error_code ec;
  if (prev_checkpoint.output_pages == 0 ||
      prev_checkpoint.page_hmacs.size() != prev_checkpoint.output_pages ||
      !std::filesystem::exists(mirror_path, ec)) {
    MirrorCheckpoint next_cp;
    auto full_res = materialize_full(source_db_path, key, mirror_path, snap_opts, &next_cp);
    if (!full_res.ok()) {
      return full_res.error();
    }
    IncrementalDelta delta;
    delta.changed_pages = full_res.value().output_pages;
    delta.total_pages = full_res.value().output_pages;
    delta.stats = std::move(full_res.value());
    delta.checkpoint = std::move(next_cp);
    return delta;
  }

  auto snap_res = SnapshotReader::capture(source_db_path, snap_opts);
  if (!snap_res.ok()) {
    return snap_res.error();
  }
  const RawSnapshot& snap = snap_res.value();

  if (snap.fingerprint == prev_checkpoint.fingerprint && prev_checkpoint.output_pages < kLockBytePage) {
    IncrementalDelta delta;
    delta.changed_pages = 0;
    delta.total_pages = prev_checkpoint.output_pages;
    delta.stats.fingerprint = snap.fingerprint;
    delta.stats.main_db_pages =
        static_cast<std::uint32_t>(snap.db_bytes.size() / CipherParams::kPageSize);
    delta.stats.output_pages = prev_checkpoint.output_pages;
    delta.checkpoint = prev_checkpoint;
    return delta;
  }

  auto existing_mirror_res = read_shared_file_all(mirror_path, nullptr);
  if (!existing_mirror_res.ok()) {
    return existing_mirror_res.error();
  }

  auto wal_idx_res = WalReplayer::index_frames(snap.wal_bytes);
  if (!wal_idx_res.ok()) {
    return wal_idx_res.error();
  }
  const WalIndex& wal_idx = wal_idx_res.value();

  const auto main_pages =
      static_cast<std::uint32_t>(snap.db_bytes.size() / CipherParams::kPageSize);
  const std::uint32_t final_pages =
      (wal_idx.commit_db_pages > 0) ? wal_idx.commit_db_pages : main_pages;

  std::vector<std::uint8_t> mirror_bytes = std::move(existing_mirror_res.value());
  mirror_bytes.resize(static_cast<std::size_t>(final_pages) * CipherParams::kPageSize, 0);

  std::vector<PageHmac> next_hmacs(final_pages);
  std::uint32_t changed_pages = 0;

  for (std::uint32_t page_no = 1; page_no <= final_pages; ++page_no) {
    Span<const std::uint8_t> enc_page;
    auto wal_it = wal_idx.committed_page_offsets.find(page_no);
    if (wal_it != wal_idx.committed_page_offsets.end()) {
      enc_page = Span<const std::uint8_t>(snap.wal_bytes)
                     .subspan(wal_it->second, CipherParams::kPageSize);
    } else if (page_no <= main_pages) {
      const std::size_t off =
          static_cast<std::size_t>(page_no - 1) * CipherParams::kPageSize;
      enc_page = Span<const std::uint8_t>(snap.db_bytes)
                     .subspan(off, CipherParams::kPageSize);
    } else {
      continue;
    }

    Span<std::uint8_t> out_page(
        mirror_bytes.data() +
            static_cast<std::size_t>(page_no - 1) * CipherParams::kPageSize,
        CipherParams::kPageSize);
    const auto* previous = page_no <= prev_checkpoint.output_pages
                               ? &prev_checkpoint.page_hmacs[page_no - 1] : nullptr;
    auto applied = materialize_page(page_no, enc_page, key, out_page,
                                    next_hmacs[page_no - 1], previous);
    if (!applied) return applied.error();
    if (applied.value()) ++changed_pages;
  }

  if (wal_idx.commit_db_pages > 0 && final_pages >= 1) {
    write_be32(mirror_bytes.data() + 28, final_pages);
  }

  if (changed_pages > 0 || final_pages != prev_checkpoint.output_pages) {
    auto write_res = write_private_file_atomic(mirror_path, mirror_bytes);
    if (!write_res.ok()) {
      return write_res.error();
    }
  }

  IncrementalDelta delta;
  delta.changed_pages = changed_pages;
  delta.total_pages = final_pages;
  delta.stats.fingerprint = snap.fingerprint;
  delta.stats.main_db_pages = main_pages;
  delta.stats.wal_total_frames = wal_idx.total_valid_frames;
  delta.stats.wal_committed_frames = wal_idx.committed_frame_count;
  delta.stats.commit_db_pages = wal_idx.commit_db_pages;
  delta.stats.output_pages = final_pages;
  delta.stats.wal_truncated = wal_idx.truncated_tail;
  delta.stats.wal_warning = wal_idx.warning;
  delta.checkpoint.fingerprint = snap.fingerprint;
  delta.checkpoint.output_pages = final_pages;
  delta.checkpoint.page_hmacs = std::move(next_hmacs);
  return delta;
}

namespace {

// Inspect only virtual table declarations (rootpage=0). Read the tokenizer
// option as tokens so names, quoted column text and comments cannot opt a
// normal database into a weaker check.
std::string next_sql_token(std::string_view& sql) {
  while (!sql.empty()) {
    if (std::isspace(static_cast<unsigned char>(sql.front()))) {
      sql.remove_prefix(1);
    } else if (sql.substr(0, 2) == "--") {
      sql.remove_prefix(std::min(sql.find('\n'), sql.size()));
    } else if (sql.substr(0, 2) == "/*") {
      const auto end = sql.find("*/", 2);
      sql.remove_prefix(end == sql.npos ? sql.size() : end + 2);
    } else {
      break;
    }
  }
  if (sql.empty()) return {};
  const char first = sql.front();
  std::string token;
  if (first == '\'' || first == '"' || first == '[' || first == '`') {
    const char quote = first == '[' ? ']' : first;
    sql.remove_prefix(1);
    while (!sql.empty()) {
      const char c = sql.front();
      sql.remove_prefix(1);
      if (c == quote) {
        if (sql.empty() || sql.front() != quote) break;
        sql.remove_prefix(1);
      }
      token += c;
    }
  } else {
    std::size_t n = 0;
    while (n < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[n])) ||
                              sql[n] == '_')) ++n;
    if (!n) ++n;
    token = sql.substr(0, n);
    sql.remove_prefix(n);
  }
  for (auto& c : token) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return token;
}

bool uses_mm_tokenizer(std::string_view sql) {
  if (next_sql_token(sql) != "create" || next_sql_token(sql) != "virtual" ||
      next_sql_token(sql) != "table") return false;
  next_sql_token(sql);  // sqlite_master stores the unqualified table name.
  if (next_sql_token(sql) != "using" || next_sql_token(sql) != "fts5" ||
      next_sql_token(sql) != "(") return false;
  while (!sql.empty()) {
    if (next_sql_token(sql) != "tokenize" || next_sql_token(sql) != "=") continue;
    const auto value = next_sql_token(sql);
    std::string_view spec = value;
    return next_sql_token(spec) == "mmftstokenizer";
  }
  return false;
}

bool check_integrity(const SqliteDb& db, const std::string& pragma) {
  auto statement = db.prepare(pragma);
  if (!statement) return false;
  auto& stmt = statement.value();
  auto row = stmt.step();
  if (!row || !row.value() || stmt.column_text(0) != "ok") return false;
  row = stmt.step();
  return row && !row.value();
}

}  // namespace

Result<IntegrityReport> MirrorWriter::verify_mirror(
    const std::filesystem::path& mirror_path, bool /*is_fts_db*/) {
  auto opened = SqliteDb::open_readonly(mirror_path);
  if (!opened) return opened.error();
  const auto& db = opened.value();
  IntegrityReport report;
  report.checked = true;
  report.ok = false;
  report.detail = "Cannot enumerate mirror schema";
  auto schema = db.prepare("SELECT name, rootpage, sql FROM sqlite_master WHERE type='table'");
  if (!schema) return report;
  bool private_fts = false;
  std::vector<std::string> physical;
  for (;;) {
    auto row = schema.value().step();
    if (!row) return report;
    if (!row.value()) break;
    if (schema.value().column_int64(1) > 0) {
      // Includes WITHOUT ROWID tables, SQLite internal tables and all FTS shadows.
      physical.push_back(schema.value().column_text(0));
    } else if (uses_mm_tokenizer(schema.value().column_text(2))) {
      private_fts = true;
    }
  }

  if (private_fts) {
    report.detail = "Physical table integrity_check failed";
    if (physical.empty() || sqlite3_libversion_number() < 3033000) return report;
    for (const auto& name : physical) {
      if (!check_integrity(db, "PRAGMA main.integrity_check(" + sqlite_quote_ident(name) + ")")) {
        return report;
      }
    }
    report.index_gaps = true;
  } else if (!check_integrity(db, "PRAGMA main.integrity_check")) {
    report.detail = "Database integrity_check failed";
    return report;
  }
  report.ok = true;
  report.detail = report.status();
  return report;
}

}  // namespace wxdt
