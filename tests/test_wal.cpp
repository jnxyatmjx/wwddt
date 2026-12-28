#include <cstring>
#include <vector>

#include "core/kdf.h"
#include "core/mirror_writer.h"
#include "core/platform.h"
#include "core/wal_replayer.h"
#include "test_framework.h"
#include "test_helpers.h"

namespace wxdt::test {

namespace {

void test_wal_preallocation_and_checkpoint_growth() {
  TempDir tmp;
  const auto source = tmp.path() / "msg.db";
  const auto wal_path = SnapshotReader::wal_path_for(source);
  const auto mirror = tmp.path() / "msg.plain.db";
  const auto salt = make_test_salt(12);
  auto key = derive_key_from_raw(make_test_raw_key(42), salt);
  WXDT_CHECK(key);
  constexpr auto size = CipherParams::kPageSize;
  auto plain = make_valid_sqlite3_80reserve_2page_db();
  const auto publish = [&] {
    auto encrypted = encrypt_plain_db(plain, key.value(), salt);
    encrypted.resize(8 * size);
    write_raw_file(source, encrypted);
  };
  publish();
  MirrorCheckpoint cp;
  WXDT_CHECK(MirrorWriter::materialize_full(source, key.value(), mirror, {}, &cp));
  auto unchanged = MirrorWriter::apply_incremental(source, key.value(), cp, mirror);
  WXDT_CHECK(unchanged && unchanged.value().changed_pages == 0);
  WXDT_CHECK(unchanged.value().checkpoint.page_hmacs == cp.page_hmacs);
  const auto third = make_synthetic_plain_page(3, 55, 0, 3);
  SyntheticWalBuilder wal(kWalMagicLittleEndian, 12, 34);
  wal.append_plain_frame(3, 3, third, key.value(), salt, 15);
  wal.append_plain_frame(7, 0, third, key.value(), salt, 16);  // Uncommitted.
  write_raw_file(wal_path, wal.bytes());
  auto grown = MirrorWriter::apply_incremental(source, key.value(), cp, mirror);
  WXDT_CHECK(grown && grown.value().changed_pages == 1 && grown.value().total_pages == 3);
  WXDT_CHECK(grown.value().stats.effective_pages == 2 && grown.value().stats.commit_db_pages == 3);
  auto expected = plain;
  write_be32(expected.data() + 28, 3);
  expected.insert(expected.end(), third.begin(), third.end());
  WXDT_CHECK(read_shared_file_all(mirror).value() == expected);
  MirrorCheckpoint replayed;
  const auto full_path = tmp.path() / "full.db";
  auto full = MirrorWriter::materialize_full(source, key.value(), full_path, {}, &replayed);
  WXDT_CHECK(full && full.value().output_pages == 3 && full.value().effective_pages == 2);
  WXDT_CHECK(read_shared_file_all(full_path).value() == expected);
  WXDT_CHECK(replayed.page_hmacs == grown.value().checkpoint.page_hmacs);

  std::filesystem::remove(wal_path);
  auto shrunk = MirrorWriter::apply_incremental(source, key.value(), replayed, mirror);
  WXDT_CHECK(shrunk && shrunk.value().checkpoint.page_hmacs.size() == 2);
  WXDT_CHECK(read_shared_file_all(mirror).value() == plain);
  plain = expected;
  publish();
  auto promoted = MirrorWriter::apply_incremental(source, key.value(), shrunk.value().checkpoint, mirror);
  WXDT_CHECK(promoted && promoted.value().changed_pages == 2 && promoted.value().total_pages == 3);
  WXDT_CHECK(promoted.value().checkpoint.page_hmacs.size() == 3);
  WXDT_CHECK(read_shared_file_all(mirror).value() == expected);
  auto again = MirrorWriter::apply_incremental(source, key.value(), promoted.value().checkpoint, mirror);
  WXDT_CHECK(again && again.value().changed_pages == 0);

  // A committed frame in the reserve must still pass page authentication.
  SyntheticWalBuilder invalid(kWalMagicLittleEndian, 12, 34);
  invalid.append_encrypted_frame(4, 4, std::vector<std::uint8_t>(size));
  write_raw_file(wal_path, invalid.bytes());
  auto bad = MirrorWriter::apply_incremental(source, key.value(), promoted.value().checkpoint, mirror);
  WXDT_CHECK(!bad && bad.error().code == ErrorCode::HmacMismatch && bad.error().page_no == 4);
  for (auto page : {4u, 0xfffffffeu}) {
    SyntheticWalBuilder oversized(kWalMagicLittleEndian, 12, 34);
    oversized.append_plain_frame(page, page == 4 ? 0xfffffffeu : 4u, third, key.value(), salt, 17);
    write_raw_file(wal_path, oversized.bytes());
    auto rejected = MirrorWriter::materialize_full(source, key.value(), mirror);
    WXDT_CHECK(!rejected && rejected.error().code == ErrorCode::WalCorrupt);
  }
  WXDT_CHECK(read_shared_file_all(mirror).value() == expected);
}

void test_sparse_lock_page() {
  static_assert(kLockBytePage == 262145);
  const auto salt = make_test_salt(12);
  auto key = derive_key_from_raw(make_test_raw_key(11), salt);
  WXDT_CHECK(key.ok());
  // Inject a sparse logical database via WAL frames. The commit spans 262146
  // pages but only the first page and the three boundary pages need storage.
  constexpr auto end = kLockBytePage + 1;
  const std::vector<std::uint8_t> zero(CipherParams::kPageSize);
  const auto after = make_synthetic_plain_page(end, 33, 0, end);
  SyntheticWalBuilder wal(kWalMagicLittleEndian, 123, 456);
  for (auto page : {1u, kLockBytePage - 1}) {
    wal.append_plain_frame(page, 0, make_synthetic_plain_page(page, 22, 0, end),
                           key.value(), salt, 7);
  }
  wal.append_encrypted_frame(kLockBytePage, 0, zero);
  wal.append_plain_frame(end, end, after, key.value(), salt, 8);
  auto replay = WalReplayer::replay(wal.bytes(), key.value());
  WXDT_CHECK(replay && replay.value().commit_db_pages() == end);
  WXDT_CHECK(replay.value().pages.at(kLockBytePage) == zero);
  WXDT_CHECK(replay.value().pages.at(end) == after);

  // Rebuild the WAL checksum for every bad frame so failures come from page validation.
  for (auto offset : {0u, 4016u, 4095u}) {
    auto bad = zero;
    bad[offset] = 1;
    wal.append_encrypted_frame(kLockBytePage, end, bad);
    auto rejected = WalReplayer::replay(wal.bytes(), key.value());
    WXDT_CHECK(!rejected && rejected.error().code == ErrorCode::HmacMismatch);
    WXDT_CHECK_EQ(rejected.error().page_no, kLockBytePage);
  }
  wal.append_plain_frame(kLockBytePage, end, after, key.value(), salt, 9);
  auto valid = WalReplayer::replay(wal.bytes(), key.value());
  WXDT_CHECK(valid && valid.value().pages.at(kLockBytePage) == after);
  wal.append_encrypted_frame(end, end, zero);
  auto ordinary = WalReplayer::replay(wal.bytes(), key.value());
  WXDT_CHECK(!ordinary && ordinary.error().code == ErrorCode::HmacMismatch);
  WXDT_CHECK_EQ(ordinary.error().page_no, end);
}

void run_multi_commit_dedup_and_uncommitted_tail_test(std::uint32_t wal_magic) {
  const auto salt = make_test_salt(0x11u);
  const auto raw_key = make_test_raw_key(0x22u);
  auto dk_res = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk_res.ok());
  const DerivedKey& dk = dk_res.value();

  const auto p1_old = make_synthetic_plain_page(1, 0x10u, 0, 2);
  const auto p2_v1 = make_synthetic_plain_page(2, 0x21u, 0, 2);
  const auto p2_v2 = make_synthetic_plain_page(2, 0x22u, 0, 3);
  const auto p3_v1 = make_synthetic_plain_page(3, 0x31u, 0, 3);
  const auto p2_uncommitted = make_synthetic_plain_page(2, 0x99u, 0, 3);

  SyntheticWalBuilder wal(wal_magic, 0x11223344u, 0x55667788u, 7);
  // Tx 1: modifies page 1 and page 2 (v1), commits with db_size = 2.
  wal.append_plain_frame(1, 0, p1_old, dk, salt, 0x01u);
  wal.append_plain_frame(2, 2, p2_v1, dk, salt, 0x02u);

  // Tx 2: modifies page 2 again (v2, latest wins!) and adds page 3, commits with db_size = 3.
  wal.append_plain_frame(2, 0, p2_v2, dk, salt, 0x03u);
  wal.append_plain_frame(3, 3, p3_v1, dk, salt, 0x04u);

  // Trailing uncommitted frame (db_size == 0) with valid checksum -> must NOT be replayed!
  wal.append_plain_frame(2, 0, p2_uncommitted, dk, salt, 0x05u);

  auto res = WalReplayer::replay(wal.bytes(), dk);
  WXDT_CHECK(res.ok());
  const WalReplayResult& r = res.value();

  WXDT_CHECK(r.index.header.present);
  WXDT_CHECK_EQ(r.index.header.magic, wal_magic);
  WXDT_CHECK_EQ(r.index.commit_count, 2u);
  WXDT_CHECK_EQ(r.index.committed_frame_count, 4u);
  WXDT_CHECK_EQ(r.index.total_valid_frames, 5u);
  WXDT_CHECK_EQ(r.index.uncommitted_frames_discarded, 1u);
  WXDT_CHECK(!r.index.truncated_tail);
  WXDT_CHECK_EQ(r.commit_db_pages(), 3u);

  WXDT_CHECK_EQ(r.pages.size(), 3u);
  WXDT_CHECK(r.pages.at(1) == p1_old);
  // Same page multiple frames -> latest committed frame (p2_v2) wins, NOT p2_v1 or p2_uncommitted!
  WXDT_CHECK(r.pages.at(2) == p2_v2);
  WXDT_CHECK(r.pages.at(3) == p3_v1);
}

void test_both_magic_endianness_multi_commit_and_uncommitted_tail() {
  // 0x377f0682: little-endian checksum words
  run_multi_commit_dedup_and_uncommitted_tail_test(kWalMagicLittleEndian);
  // 0x377f0683: big-endian checksum words
  run_multi_commit_dedup_and_uncommitted_tail_test(kWalMagicBigEndian);
}

void test_torn_tail_frame_non_fatal_truncation() {
  const auto salt = make_test_salt(0x33u);
  const auto raw_key = make_test_raw_key(0x44u);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  const auto p2_committed = make_synthetic_plain_page(2, 0x51u, 0, 2);
  const auto p2_torn = make_synthetic_plain_page(2, 0x52u, 0, 2);

  SyntheticWalBuilder wal(kWalMagicLittleEndian, 0xa1b2c3d4u, 0xe5f60718u);
  wal.append_plain_frame(2, 2, p2_committed, dk.value(), salt, 0x11u);
  wal.append_plain_frame(2, 2, p2_torn, dk.value(), salt, 0x12u);

  // Chop off the last 777 bytes to simulate a torn trailing frame mid-write.
  wal.mutable_bytes().resize(wal.bytes().size() - 777);

  auto res = WalReplayer::replay(wal.bytes(), dk.value());
  WXDT_CHECK(res.ok());
  WXDT_CHECK(res.value().index.torn_tail_frame);
  WXDT_CHECK(res.value().index.truncated_tail);
  WXDT_CHECK_EQ(res.value().commit_db_pages(), 2u);
  WXDT_CHECK(res.value().pages.at(2) == p2_committed);
}

void test_broken_checksum_chain_non_fatal_truncation() {
  const auto salt = make_test_salt(0x55u);
  const auto raw_key = make_test_raw_key(0x66u);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  const auto p1_tx1 = make_synthetic_plain_page(1, 0x61u, 0, 2);
  const auto p2_tx2_corrupt = make_synthetic_plain_page(2, 0x62u, 0, 2);
  const auto p2_tx3_after = make_synthetic_plain_page(2, 0x63u, 0, 2);

  SyntheticWalBuilder wal(kWalMagicBigEndian, 0x01020304u, 0x05060708u);
  wal.append_plain_frame(1, 2, p1_tx1, dk.value(), salt, 0x21u);
  const std::size_t tx2_off =
      wal.append_plain_frame(2, 2, p2_tx2_corrupt, dk.value(), salt, 0x22u);
  wal.append_plain_frame(2, 2, p2_tx3_after, dk.value(), salt, 0x23u);

  // Flip 1 byte in Tx 2's encrypted page payload, breaking the cumulative checksum chain.
  wal.mutable_bytes()[tx2_off + kWalFrameHeaderSize + 128] ^= 0x40u;

  auto res = WalReplayer::replay(wal.bytes(), dk.value());
  WXDT_CHECK(res.ok());
  WXDT_CHECK(res.value().index.checksum_broken);
  WXDT_CHECK(res.value().index.truncated_tail);
  WXDT_CHECK_EQ(res.value().index.commit_count, 1u);
  WXDT_CHECK_EQ(res.value().pages.size(), 1u);
  WXDT_CHECK(res.value().pages.at(1) == p1_tx1);
}

void test_old_generation_salt_frames_discarded_and_mirror_truncates_db_pages() {
  TempDir tmp("wxdt_wal_salt_");
  const auto salt = make_test_salt(0x77u);
  const auto raw_key = make_test_raw_key(0x88u);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  // Main DB initially has 3 pages.
  std::vector<std::uint8_t> main_plain;
  for (std::uint32_t p = 1; p <= 3; ++p) {
    auto pg = make_synthetic_plain_page(p, static_cast<std::uint8_t>(0x10u + p), 0, 3);
    main_plain.insert(main_plain.end(), pg.begin(), pg.end());
  }
  const std::vector<std::uint8_t> enc_main = encrypt_plain_db(main_plain, dk.value(), salt, 0x30u);

  // WAL was reset to new generation (salt1=0xaaaabbbb, salt2=0xccccdddd):
  // - Frame 0 commits page 2 and shrinks database page count from 3 -> 2!
  // - Frame 1 is a residual frame from an older WAL generation (different salt1/salt2) that
  //   would have written page 3 with commit size 3 -> must be discarded!
  const auto p2_new = make_synthetic_plain_page(2, 0xeeu, 0, 2);
  const auto p3_stale = make_synthetic_plain_page(3, 0xffu, 0, 3);

  SyntheticWalBuilder wal(kWalMagicLittleEndian, 0xaaaabbbbu, 0xccccddddu, 12);
  wal.append_plain_frame(2, 2, p2_new, dk.value(), salt, 0x41u);
  const std::pair<std::uint32_t, std::uint32_t> stale_salts{0xaaaabbbau, 0x11112222u};
  wal.append_plain_frame(3, 3, p3_stale, dk.value(), salt, 0x42u, &stale_salts);

  auto replay_res = WalReplayer::replay(wal.bytes(), dk.value());
  WXDT_CHECK(replay_res.ok());
  WXDT_CHECK(replay_res.value().index.stopped_on_salt_mismatch);
  WXDT_CHECK(!replay_res.value().index.truncated_tail);
  WXDT_CHECK_EQ(replay_res.value().commit_db_pages(), 2u);
  WXDT_CHECK_EQ(replay_res.value().pages.size(), 1u);

  // Materialize full DB + WAL via MirrorWriter and verify:
  // - Mirror file is truncated to 2 pages (8192 bytes), dropping page 3!
  // - SQLite header [28..32) on Page 1 is updated to 2!
  // - Page 2 equals p2_new!
  const std::filesystem::path db_path = tmp.path() / "msg.db";
  const std::filesystem::path wal_path = tmp.path() / "msg.db-wal";
  const std::filesystem::path mirror_path = tmp.path() / "out" / "msg.plain.db";
  write_raw_file(db_path, enc_main);
  write_raw_file(wal_path, wal.bytes());

  auto stats_res = MirrorWriter::materialize_full(db_path, dk.value(), mirror_path);
  WXDT_CHECK(stats_res.ok());
  WXDT_CHECK_EQ(stats_res.value().main_db_pages, 3u);
  WXDT_CHECK_EQ(stats_res.value().commit_db_pages, 2u);
  WXDT_CHECK_EQ(stats_res.value().output_pages, 2u);

  auto mirror_bytes_res = read_shared_file_all(mirror_path);
  WXDT_CHECK(mirror_bytes_res.ok());
  const auto& mirror_bytes = mirror_bytes_res.value();
  WXDT_CHECK_EQ(mirror_bytes.size(), 2 * CipherParams::kPageSize);
  WXDT_CHECK_EQ(read_be32(mirror_bytes.data() + 28), 2u);
  WXDT_CHECK(std::memcmp(mirror_bytes.data() + CipherParams::kPageSize,
                         p2_new.data(),
                         CipherParams::kPageSize) == 0);
}

}  // namespace

void register_wal_tests() {
  register_test("wal", "preallocation_and_checkpoint_growth", test_wal_preallocation_and_checkpoint_growth);
  register_test("wal", "sparse_lock_byte_boundary", test_sparse_lock_page);
  register_test("wal", "both_magic_endianness_multi_commit_and_uncommitted_tail",
                test_both_magic_endianness_multi_commit_and_uncommitted_tail);
  register_test("wal", "torn_tail_frame_non_fatal_truncation",
                test_torn_tail_frame_non_fatal_truncation);
  register_test("wal", "broken_checksum_chain_non_fatal_truncation",
                test_broken_checksum_chain_non_fatal_truncation);
  register_test("wal", "old_generation_salt_discarded_and_db_truncation",
                test_old_generation_salt_frames_discarded_and_mirror_truncates_db_pages);
}

}  // namespace wxdt::test
