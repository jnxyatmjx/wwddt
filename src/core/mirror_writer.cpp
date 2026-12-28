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

namespace {

constexpr std::size_t kPageBytes = CipherParams::kPageSize;

std::uint32_t effective_main_pages(Span<const std::uint8_t> source,
                                   const std::uint8_t* authenticated_header,
                                   std::uint32_t physical_pages) {
  const auto declared = read_be32(authenticated_header + 28);
  if (read_be16(authenticated_header + 16) != kPageBytes ||
      read_be32(authenticated_header + 24) != read_be32(authenticated_header + 92) ||
      declared == 0 || declared >= physical_pages) {
    return physical_pages;
  }
  const auto tail = source.subspan(declared * kPageBytes);
  return std::all_of(tail.begin(), tail.end(), [](std::uint8_t b) { return b == 0; })
             ? declared : physical_pages;
}

// Full and incremental mirrors must select exactly the same pages and tags.
Result<void> apply_snapshot(const RawSnapshot& snap, const DerivedKey& key,
                            const std::filesystem::path& path, const MirrorCheckpoint* previous,
                            IncrementalDelta& delta) {
  auto& stats = delta.stats;
  stats.fingerprint = snap.fingerprint;
  stats.attempts_used = snap.attempts_used;
  if (snap.db_bytes.size() / kPageBytes >= UINT32_MAX) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat, "Too many database pages"};
  }
  stats.main_db_pages = static_cast<std::uint32_t>(snap.db_bytes.size() / kPageBytes);
  stats.effective_pages = stats.main_db_pages;
  auto index = WalReplayer::index_frames(snap.wal_bytes, stats.main_db_pages);
  if (!index) return index.error();
  const auto& wal = index.value();
  stats.wal_total_frames = wal.total_valid_frames;
  stats.wal_committed_frames = wal.committed_frame_count;
  stats.commit_db_pages = wal.commit_db_pages;
  stats.wal_truncated = wal.truncated_tail;
  stats.wal_warning = wal.warning;

  // Only the main header describes the main file's padding. A committed
  // replacement still wins if the superseded main header is unreadable.
  const Span<const std::uint8_t> source(snap.db_bytes);
  std::array<std::uint8_t, kPageBytes> header{};
  PageHmac header_tag{};
  auto first = MirrorWriter::materialize_page(1, source.subspan(0, kPageBytes), key,
                                              header, header_tag);
  if (first) {
    stats.effective_pages = effective_main_pages(source, header.data(), stats.main_db_pages);
  } else if (!wal.committed_page_offsets.count(1)) {
    return first.error();
  }

  const auto pages = wal.commit_db_pages ? wal.commit_db_pages : stats.effective_pages;
  std::vector<std::uint8_t> bytes;
  if (pages == UINT32_MAX || pages > bytes.max_size() / kPageBytes) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat, "Mirror too large"};
  }
  stats.output_pages = delta.total_pages = pages;
  if (previous) {
    auto base = read_shared_file_all(path);
    if (!base) return base.error();
    bytes = std::move(base.value());
    if (bytes.size() != std::uint64_t(previous->output_pages) * kPageBytes) previous = nullptr;
  }
  bytes.resize(pages * kPageBytes);
  auto& next = delta.checkpoint;
  next.fingerprint = snap.fingerprint;
  next.output_pages = pages;
  next.page_hmacs.resize(pages);
  for (std::uint32_t page = 1; page <= pages; ++page) {
    const auto offset = (page - 1) * kPageBytes;
    auto plain = Span<std::uint8_t>(bytes).subspan(offset, kPageBytes);
    auto& tag = next.page_hmacs[page - 1];
    const auto* old = previous && page <= previous->output_pages
                          ? &previous->page_hmacs[page - 1] : nullptr;
    const auto frame = wal.committed_page_offsets.find(page);
    if (page == 1 && frame == wal.committed_page_offsets.end()) {
      // Restore the source header even if a previous WAL only patched db_size.
      std::copy(header.begin(), header.end(), plain.begin());
      tag = header_tag;
      if (!old || tag != *old) ++delta.changed_pages;
      continue;
    }
    Span<const std::uint8_t> encrypted;
    if (frame != wal.committed_page_offsets.end()) {
      encrypted = Span<const std::uint8_t>(snap.wal_bytes).subspan(frame->second, kPageBytes);
    } else if (page <= stats.effective_pages) {
      encrypted = source.subspan(offset, kPageBytes);
    } else {
      // Sparse WAL growth past logical EOF must never retain old mirror bytes.
      std::fill(plain.begin(), plain.end(), 0);
      if (!old || *old != PageHmac{}) ++delta.changed_pages;
      continue;
    }
    auto applied = MirrorWriter::materialize_page(page, encrypted, key, plain, tag, old);
    if (!applied) return applied.error();
    if (applied.value()) ++delta.changed_pages;
  }
  if (!is_supported_sqlite_header_page_size(bytes.data())) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                 "Decrypted Page 1 header declares a non-4096 SQLite page size"};
  }
  if (wal.commit_db_pages) write_be32(bytes.data() + 28, pages);
  if (!previous || delta.changed_pages || pages != previous->output_pages) {
    return write_private_file_atomic(path, bytes);
  }
  next.integrity_status = previous->integrity_status;
  return Result<void>::success();
}

}  // namespace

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
    IncrementalDelta delta;
    auto result = apply_snapshot(snap_res.value(), key, mirror_out_path, nullptr, delta);
    auto& stats = delta.stats;
    stats.attempts_used += outer_attempt - 1;
    if (result) {
      stats.hmac_failures = cumulative_hmac_failures;
      if (out_checkpoint) *out_checkpoint = std::move(delta.checkpoint);
      return stats;
    }
    if (result.error().code != ErrorCode::HmacMismatch) {
      if (out_failure_stats) *out_failure_stats = stats;
      return result.error();
    }
    stats.hmac_failures = ++cumulative_hmac_failures;
    if (out_failure_stats) *out_failure_stats = stats;
    last_hmac_error = result.error();
    if (outer_attempt < max_attempts && backoff_ms > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms));
      backoff_ms = std::min(backoff_ms * 2, std::max(backoff_ms, snap_opts.max_backoff_ms));
    }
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
  IncrementalDelta delta;
  auto result = apply_snapshot(snap_res.value(), key, mirror_path, &prev_checkpoint, delta);
  if (!result) return result.error();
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
