#include <cstring>
#include <vector>

#include "core/kdf.h"
#include "core/mirror_writer.h"
#include "core/page_codec.h"
#include "core/platform.h"
#include "core/snapshot_reader.h"
#include "test_framework.h"
#include "test_helpers.h"

namespace wxdt::test {

namespace {

void test_preallocation_requires_authenticated_header_and_zero_tail() {
  TempDir tmp;
  const auto source = tmp.path() / "msg.db";
  const auto mirror = tmp.path() / "msg.plain.db";
  const auto salt = make_test_salt(11);
  auto key = derive_key_from_raw(make_test_raw_key(42), salt);
  WXDT_CHECK(key);
  constexpr auto size = CipherParams::kPageSize;
  const auto plain = make_valid_sqlite3_80reserve_2page_db();
  const auto padded = [&](const std::vector<std::uint8_t>& data) {
    auto encrypted = encrypt_plain_db(data, key.value(), salt);
    encrypted.resize(8 * size);
    return encrypted;
  };
  SnapshotOptions opts;
  opts.max_attempts = 1;
  MirrorCheckpoint cp;
  write_raw_file(source, padded(plain));
  auto full = MirrorWriter::materialize_full(source, key.value(), mirror, opts, &cp);
  WXDT_CHECK(full && full.value().main_db_pages == 8 && full.value().effective_pages == 2);
  WXDT_CHECK(cp.output_pages == 2 && cp.page_hmacs.size() == 2);
  WXDT_CHECK(read_shared_file_all(mirror).value() == plain);
  const auto reject = [&](const std::vector<std::uint8_t>& encrypted, std::uint32_t page) {
    write_raw_file(source, encrypted);
    MirrorStats stats;
    auto bad = MirrorWriter::materialize_full(source, key.value(), mirror, opts, nullptr, &stats);
    WXDT_CHECK(!bad && bad.error().code == ErrorCode::HmacMismatch && bad.error().page_no == page);
    WXDT_CHECK(stats.hmac_failures == 1);
    auto delta = MirrorWriter::apply_incremental(source, key.value(), cp, mirror, opts);
    WXDT_CHECK(!delta && delta.error().code == ErrorCode::HmacMismatch &&
               delta.error().page_no == page);
    WXDT_CHECK(read_shared_file_all(mirror).value() == plain);
  };
  auto bad = padded(plain);
  bad.back() = 1;  // Even the last byte rules out ignoring the first blank page.
  reject(bad, 3);
  bad = padded(plain);
  bad[32] ^= 1;
  reject(bad, 1);
  bad = padded(plain);
  std::memset(bad.data() + size, 0, size);
  reject(bad, 2);  // Blank page inside declared range.
  auto inconsistent = plain;
  inconsistent[95] ^= 1;
  reject(padded(inconsistent), 3);
  for (auto count : {0u, 8u, 9u}) {
    auto invalid = plain;
    write_be32(invalid.data() + 28, count);
    reject(padded(invalid), 3);
  }
  for (auto high : {std::uint8_t{0}, std::uint8_t{8}}) {
    auto invalid = plain;
    invalid[16] = high;
    reject(padded(invalid), 3);
  }
}

void test_lock_byte_main_pages() {
  const auto salt = make_test_salt(42);
  auto key = derive_key_from_raw(make_test_raw_key(32), salt);
  WXDT_CHECK(key);
  constexpr std::uint32_t last = 262146;
  using Page = std::vector<std::uint8_t>;
  const Page zero(CipherParams::kPageSize);
  // Generate just the requested pages of a logical 262146-page main DB.
  auto source = [&](std::uint32_t page) {
    Page encrypted = zero;
    if (page != 262145) {
      auto plain = make_synthetic_plain_page(page, 35, 0, last);
      WXDT_CHECK(testing::encrypt_page(page, plain, key.value(), salt, encrypted));
    }
    return encrypted;
  };
  for (auto page : {1u, last - 2, last - 1, last}) {
    auto encrypted = source(page);
    Page out(CipherParams::kPageSize, 0xff);
    PageHmac tag{};
    auto full = MirrorWriter::materialize_page(page, encrypted, key.value(), out, tag);
    WXDT_CHECK(full && full.value());
    if (page == 1) WXDT_CHECK_EQ(read_be32(out.data() + 28), last);
    if (page == 262145) WXDT_CHECK(out == zero);
    PageHmac next{};
    auto same = MirrorWriter::materialize_page(page, encrypted, key.value(), out, next, &tag);
    WXDT_CHECK(same && !same.value() && next == tag);
    if (page == 262145) encrypted[1024] = 1;
    else encrypted = zero;
    auto bad = MirrorWriter::materialize_page(page, encrypted, key.value(), out, next, &tag);
    WXDT_CHECK(!bad && bad.error().code == ErrorCode::HmacMismatch);
    WXDT_CHECK_EQ(bad.error().page_no, page);
  }
}

void test_full_db_materialize_byte_for_byte_and_modeled_differences() {
  TempDir tmp("wxdt_fulldb_");
  const auto salt = make_test_salt(0x21u);
  const auto raw_key = make_test_raw_key(0x42u);
  auto dk_res = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk_res.ok());
  const DerivedKey& dk = dk_res.value();

  // Case A: Canonical 2-page SQLite3 image (starts with "SQLite format 3\0" and has
  // 80-byte zeroed reserve regions [4016..4096) on every page).
  // Materialized output must match the original plaintext 100% byte-for-byte across all 8192 bytes,
  // while the encrypted source DB differs at Page 1 [0..16) (plaintext salt) and [4016..4096) (IV+HMAC).
  const std::vector<std::uint8_t> canonical_plain = make_valid_sqlite3_80reserve_2page_db();
  const std::vector<std::uint8_t> enc_canonical = encrypt_plain_db(canonical_plain, dk, salt, 0x10u);

  // Explicitly verify Page 1 [0..16) in encrypted DB is salt (NOT "SQLite format 3\0").
  WXDT_CHECK(std::memcmp(enc_canonical.data(), salt.data(), 16) == 0);
  WXDT_CHECK(std::memcmp(enc_canonical.data(), kSqliteHeaderMagic, 16) != 0);

  const std::filesystem::path src_a = tmp.path() / "canonical.db";
  const std::filesystem::path mir_a = tmp.path() / "mirror" / "canonical.plain.db";
  write_raw_file(src_a, enc_canonical);

  MirrorCheckpoint cp_a;
  auto stats_a = MirrorWriter::materialize_full(src_a, dk, mir_a, SnapshotOptions{}, &cp_a);
  WXDT_CHECK(stats_a.ok());
  WXDT_CHECK_EQ(stats_a.value().main_db_pages, 2u);
  WXDT_CHECK_EQ(stats_a.value().output_pages, 2u);
  WXDT_CHECK_EQ(stats_a.value().hmac_failures, 0u);

  auto out_a = read_shared_file_all(mir_a);
  WXDT_CHECK(out_a.ok());
  WXDT_CHECK_EQ(out_a.value().size(), canonical_plain.size());
  WXDT_CHECK(out_a.value() == canonical_plain);

  // Case B: 4-page synthetic DB where original plaintext had non-zero bytes (0xDD) in the
  // 80-byte reserve region [4016..4096) and non-magic bytes in Page 1 [0..16).
  // Explicitly model the two expected SQLCipher 4 transformations:
  //   1) Page 1 [0..16): encrypted DB holds `salt`; materialized mirror restores "SQLite format 3\0".
  //   2) Every page [4016..4096): encrypted DB holds `IV || HMAC`; materialized mirror zeroes all 80 bytes.
  //   3) Usable regions (Page 1 [16..4016) and Pages 2..4 [0..4016)) match original plaintext byte-for-byte.
  constexpr std::uint32_t kNumPages = 4;
  std::vector<std::uint8_t> raw_orig;
  raw_orig.reserve(kNumPages * CipherParams::kPageSize);
  for (std::uint32_t p = 1; p <= kNumPages; ++p) {
    auto pg = make_synthetic_plain_page(p, static_cast<std::uint8_t>(0x30u + p), 0xddu, kNumPages);
    if (p == 1) {
      std::memset(pg.data(), 0x77, 16);
    }
    raw_orig.insert(raw_orig.end(), pg.begin(), pg.end());
  }

  const std::vector<std::uint8_t> enc_b = encrypt_plain_db(raw_orig, dk, salt, 0x50u);
  const std::filesystem::path src_b = tmp.path() / "four_page.db";
  const std::filesystem::path mir_b = tmp.path() / "mirror" / "four_page.plain.db";
  write_raw_file(src_b, enc_b);

  MirrorCheckpoint cp_b;
  auto stats_b = MirrorWriter::materialize_full(src_b, dk, mir_b, SnapshotOptions{}, &cp_b);
  WXDT_CHECK(stats_b.ok());
  WXDT_CHECK_EQ(stats_b.value().output_pages, kNumPages);

  auto out_b_res = read_shared_file_all(mir_b);
  WXDT_CHECK(out_b_res.ok());
  const auto& out_b = out_b_res.value();
  WXDT_CHECK_EQ(out_b.size(), raw_orig.size());

  // Construct expected plaintext explicitly modeling header restoration + reserve zeroing:
  std::vector<std::uint8_t> expected_b = raw_orig;
  std::memcpy(expected_b.data(), kSqliteHeaderMagic, 16);
  for (std::uint32_t p = 0; p < kNumPages; ++p) {
    std::memset(expected_b.data() + p * CipherParams::kPageSize + 4016, 0, 80);
  }
  WXDT_CHECK(out_b == expected_b);

  // Incremental page patch test: modify ONLY page 3 in src_b and verify apply_incremental
  // decrypts only 1 changed page while producing the exact updated 4-page mirror.
  std::vector<std::uint8_t> mod_page3 = make_synthetic_plain_page(3, 0xfe, 0, kNumPages);
  std::vector<std::uint8_t> enc_b2 = enc_b;
  const auto new_iv = make_test_iv(0xfe);
  WXDT_CHECK(testing::encrypt_page(
                 3,
                 mod_page3,
                 dk,
                 salt,
                 Span<std::uint8_t>(enc_b2.data() + 2 * CipherParams::kPageSize,
                                    CipherParams::kPageSize),
                 &new_iv)
                 .ok());
  write_raw_file(src_b, enc_b2);

  auto delta_res = MirrorWriter::apply_incremental(src_b, dk, cp_b, mir_b);
  WXDT_CHECK(delta_res.ok());
  WXDT_CHECK_EQ(delta_res.value().changed_pages, 1u);
  WXDT_CHECK_EQ(delta_res.value().total_pages, kNumPages);

  std::memcpy(expected_b.data() + 2 * CipherParams::kPageSize,
              mod_page3.data(),
              CipherParams::kPageSize);
  auto out_b2 = read_shared_file_all(mir_b);
  WXDT_CHECK(out_b2.ok());
  WXDT_CHECK(out_b2.value() == expected_b);
}

void test_snapshot_reader_concurrent_change_retry_and_exhaustion() {
  TempDir tmp("wxdt_snap_");
  const auto salt = make_test_salt(0x31u);
  const auto raw_key = make_test_raw_key(0x32u);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  const auto p1_v1 = make_synthetic_plain_page(1, 0x01u, 0, 1);
  const auto p1_v2 = make_synthetic_plain_page(1, 0x02u, 0, 2);
  const auto p2_v2 = make_synthetic_plain_page(2, 0x03u, 0, 2);

  std::vector<std::uint8_t> db_v1 = encrypt_plain_db(p1_v1, dk.value(), salt, 0x11u);
  std::vector<std::uint8_t> plain_v2 = p1_v2;
  plain_v2.insert(plain_v2.end(), p2_v2.begin(), p2_v2.end());
  std::vector<std::uint8_t> db_v2 = encrypt_plain_db(plain_v2, dk.value(), salt, 0x22u);

  const std::filesystem::path db_path = tmp.path() / "live.db";
  write_raw_file(db_path, db_v1);

  // Simulate concurrent writer mutating DB during attempt 1, then stabilizing on attempt 2.
  SnapshotOptions opts;
  opts.max_attempts = 4;
  opts.initial_backoff_ms = 1;
  opts.max_backoff_ms = 4;
  opts.on_between_reads = [&](std::uint32_t attempt) {
    if (attempt == 1) {
      write_raw_file(db_path, db_v2);
    }
  };

  auto snap_ok = SnapshotReader::capture(db_path, opts);
  WXDT_CHECK(snap_ok.ok());
  WXDT_CHECK_EQ(snap_ok.value().attempts_used, 2u);
  WXDT_CHECK_EQ(snap_ok.value().db_bytes.size(), 2 * CipherParams::kPageSize);

  // Simulate perpetual concurrent writes across all attempts -> SnapshotUnstable.
  SnapshotOptions fail_opts;
  fail_opts.max_attempts = 3;
  fail_opts.initial_backoff_ms = 1;
  fail_opts.max_backoff_ms = 2;
  fail_opts.on_between_reads = [&](std::uint32_t attempt) {
    write_raw_file(db_path, (attempt % 2 == 1) ? db_v1 : db_v2);
  };

  auto snap_fail = SnapshotReader::capture(db_path, fail_opts);
  WXDT_CHECK(!snap_fail.ok());
  WXDT_CHECK_EQ(snap_fail.error().code, ErrorCode::SnapshotUnstable);
}

}  // namespace

void register_full_db_tests() {
  register_test("full_db", "authenticated_preallocation_guards",
                test_preallocation_requires_authenticated_header_and_zero_tail);
  register_test("full_db", "lock_byte_main_pages", test_lock_byte_main_pages);
  register_test("full_db", "materialize_byte_for_byte_and_modeled_differences",
                test_full_db_materialize_byte_for_byte_and_modeled_differences);
  register_test("full_db", "snapshot_reader_retry_and_unstable_exhaustion",
                test_snapshot_reader_concurrent_change_retry_and_exhaustion);
}

}  // namespace wxdt::test
