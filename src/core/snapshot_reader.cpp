#include "core/snapshot_reader.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

#include "core/platform.h"

namespace wxdt {

bool SourceFingerprint::operator==(const SourceFingerprint& o) const noexcept {
  return db_size == o.db_size &&
         db_mtime_ns == o.db_mtime_ns &&
         db_salt_len == o.db_salt_len &&
         db_salt == o.db_salt &&
         db_page1_hmac == o.db_page1_hmac &&
         wal_exists == o.wal_exists &&
         wal_size == o.wal_size &&
         wal_mtime_ns == o.wal_mtime_ns &&
         wal_header_len == o.wal_header_len &&
         wal_header == o.wal_header;
}

std::filesystem::path SnapshotReader::wal_path_for(const std::filesystem::path& db_path) {
  return utf8_to_path(path_to_utf8(db_path) + "-wal");
}

Result<SourceFingerprint> SnapshotReader::read_fingerprint(
    const std::filesystem::path& db_path) {
  SourceFingerprint fp;
  SharedFileStat db_stat{};
  auto db_prefix = read_shared_file_prefix(db_path, CipherParams::kPageSize, &db_stat);
  if (!db_prefix.ok()) {
    return db_prefix.error();
  }
  fp.db_size = db_stat.size;
  fp.db_mtime_ns = db_stat.mtime_ns;
  fp.db_salt_len = static_cast<std::uint32_t>(
      std::min<std::size_t>(db_prefix.value().size(), CipherParams::kSaltSize));
  if (fp.db_salt_len > 0) {
    std::memcpy(fp.db_salt.data(), db_prefix.value().data(), fp.db_salt_len);
  }
  if (db_prefix.value().size() == CipherParams::kPageSize) {
    std::memcpy(fp.db_page1_hmac.data(),
                db_prefix.value().data() + CipherParams::kPageSize - CipherParams::kHmacSize,
                CipherParams::kHmacSize);
  }

  const std::filesystem::path wal_path = wal_path_for(db_path);
  SharedFileStat wal_stat{};
  auto wal_prefix = read_shared_file_prefix(wal_path, kWalHeaderSize, &wal_stat);
  if (wal_prefix.ok()) {
    fp.wal_exists = true;
    fp.wal_size = wal_stat.size;
    fp.wal_mtime_ns = wal_stat.mtime_ns;
    fp.wal_header_len = static_cast<std::uint32_t>(
        std::min<std::size_t>(wal_prefix.value().size(), kWalHeaderSize));
    if (fp.wal_header_len > 0) {
      std::memcpy(fp.wal_header.data(), wal_prefix.value().data(), fp.wal_header_len);
    }
  } else if (wal_prefix.error().code != ErrorCode::FileNotFound) {
    return wal_prefix.error();
  }

  return fp;
}

Result<RawSnapshot> SnapshotReader::capture(
    const std::filesystem::path& db_path,
    const SnapshotOptions& opts) {
  const std::uint32_t max_attempts = std::max<std::uint32_t>(1, opts.max_attempts);
  std::uint32_t backoff_ms = opts.initial_backoff_ms;
  const std::filesystem::path wal_path = wal_path_for(db_path);

  for (std::uint32_t attempt = 1; attempt <= max_attempts; ++attempt) {
    auto fp_before_res = read_fingerprint(db_path);
    if (!fp_before_res.ok()) {
      return fp_before_res.error();
    }
    const SourceFingerprint& fp_before = fp_before_res.value();

    SharedFileStat db_read_stat{};
    auto db_bytes_res = read_shared_file_all(db_path, &db_read_stat);
    if (!db_bytes_res.ok()) {
      return db_bytes_res.error();
    }

    std::vector<std::uint8_t> wal_bytes;
    auto wal_bytes_res = read_shared_file_all(wal_path, nullptr);
    if (wal_bytes_res.ok()) {
      wal_bytes = std::move(wal_bytes_res.value());
    } else if (wal_bytes_res.error().code != ErrorCode::FileNotFound) {
      return wal_bytes_res.error();
    }

    if (opts.on_between_reads) {
      opts.on_between_reads(attempt);
    }

    auto fp_after_res = read_fingerprint(db_path);
    if (!fp_after_res.ok()) {
      return fp_after_res.error();
    }
    const SourceFingerprint& fp_after = fp_after_res.value();

    const auto& db_bytes = db_bytes_res.value();
    bool consistent = (fp_before == fp_after) &&
                      (db_bytes.size() == fp_before.db_size) &&
                      (fp_before.wal_exists ? (wal_bytes.size() == fp_before.wal_size)
                                            : wal_bytes.empty());
    if (consistent && db_bytes.size() >= fp_before.db_salt_len && fp_before.db_salt_len > 0) {
      consistent = (std::memcmp(db_bytes.data(),
                                fp_before.db_salt.data(),
                                fp_before.db_salt_len) == 0);
    }
    if (consistent && db_bytes.size() >= CipherParams::kPageSize) {
      consistent = std::memcmp(db_bytes.data() + CipherParams::kPageSize - CipherParams::kHmacSize,
                               fp_before.db_page1_hmac.data(), CipherParams::kHmacSize) == 0;
    }
    if (consistent && wal_bytes.size() >= fp_before.wal_header_len &&
        fp_before.wal_header_len > 0) {
      consistent = (std::memcmp(wal_bytes.data(),
                                fp_before.wal_header.data(),
                                fp_before.wal_header_len) == 0);
    }

    if (consistent) {
      if (db_bytes.size() < CipherParams::kPageSize ||
          (db_bytes.size() % CipherParams::kPageSize) != 0) {
        return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                     "Encrypted database file size (" + std::to_string(db_bytes.size()) +
                         ") is not a non-zero multiple of 4096 bytes"};
      }
      RawSnapshot snap;
      snap.fingerprint = fp_before;
      snap.db_bytes = std::move(db_bytes_res.value());
      snap.wal_bytes = std::move(wal_bytes);
      snap.attempts_used = attempt;
      return snap;
    }

    if (attempt < max_attempts && backoff_ms > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms));
      backoff_ms = std::min(backoff_ms * 2, std::max(backoff_ms, opts.max_backoff_ms));
    }
  }

  return Error{ErrorLayer::Engine, ErrorCode::SnapshotUnstable,
               "Source database changed concurrently across all " +
                   std::to_string(max_attempts) + " snapshot attempts"};
}

}  // namespace wxdt
