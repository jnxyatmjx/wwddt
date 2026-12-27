#pragma once

#include <openssl/rand.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include "core/kdf.h"
#include "core/page_codec.h"
#include "core/platform.h"
#include "core/span.h"
#include "core/wal_replayer.h"
#include "test_framework.h"

namespace wxdt::test {

// RAII temporary directory automatically deleted when out of scope.
class TempDir {
 public:
  explicit TempDir(const std::string& prefix = "wxdt_test_") {
    std::array<std::uint8_t, 8> rnd{};
    (void)RAND_bytes(rnd.data(), static_cast<int>(rnd.size()));
    std::error_code ec;
    const std::filesystem::path base = std::filesystem::temp_directory_path(ec);
    path_ = base / utf8_to_path(prefix + bytes_to_hex(rnd));
    std::filesystem::create_directories(path_, ec);
  }

  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  TempDir(const TempDir&) = delete;
  TempDir& operator=(const TempDir&) = delete;

  const std::filesystem::path& path() const noexcept { return path_; }

 private:
  std::filesystem::path path_;
};

inline void write_raw_file(
    const std::filesystem::path& path,
    Span<const std::uint8_t> bytes) {
  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
  }
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  WXDT_CHECK(ofs.is_open());
  if (!bytes.empty()) {
    ofs.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
  }
  ofs.flush();
  WXDT_CHECK(ofs.good());
}

inline std::array<std::uint8_t, 16> make_test_salt(std::uint8_t seed) {
  std::array<std::uint8_t, 16> salt{};
  for (std::size_t i = 0; i < salt.size(); ++i) {
    salt[i] = static_cast<std::uint8_t>(seed + i * 17u + 3u);
  }
  return salt;
}

inline std::array<std::uint8_t, 16> make_test_iv(std::uint8_t seed) {
  std::array<std::uint8_t, 16> iv{};
  for (std::size_t i = 0; i < iv.size(); ++i) {
    iv[i] = static_cast<std::uint8_t>((seed ^ 0xa5u) + i * 29u);
  }
  return iv;
}

inline std::array<std::uint8_t, 32> make_test_raw_key(std::uint8_t seed) {
  std::array<std::uint8_t, 32> k{};
  for (std::size_t i = 0; i < k.size(); ++i) {
    k[i] = static_cast<std::uint8_t>(seed + i * 13u + 7u);
  }
  return k;
}

// Builds a synthetic plaintext 4096-byte page with deterministic pattern in the usable area.
// On page 1, writes "SQLite format 3\0", page_size = 4096, and reserve = 80.
inline std::vector<std::uint8_t> make_synthetic_plain_page(
    std::uint32_t page_no,
    std::uint8_t tag,
    std::uint8_t reserve_fill = 0,
    std::uint32_t total_db_pages = 1) {
  std::vector<std::uint8_t> page(CipherParams::kPageSize, 0);
  const std::size_t usable_end = CipherParams::kPageSize - CipherParams::kReserveSize;
  for (std::size_t i = 0; i < usable_end; ++i) {
    page[i] = static_cast<std::uint8_t>((i * 31u + page_no * 11u + tag) & 0xffu);
  }
  if (page_no == 1) {
    std::memcpy(page.data(), kSqliteHeaderMagic, 16);
    // SQLite page size = 4096 (0x1000)
    page[16] = 0x10u;
    page[17] = 0x00u;
    page[18] = 0x02u;
    page[19] = 0x02u;
    // SQLite reserved bytes per page = 80 (0x50)
    page[20] = 0x50u;
    page[21] = 0x40u;
    page[22] = 0x20u;
    page[23] = 0x20u;
    write_be32(page.data() + 28, total_db_pages);
  }
  if (reserve_fill != 0) {
    std::memset(page.data() + usable_end, reserve_fill, CipherParams::kReserveSize);
  }
  return page;
}

// Constructs a genuine, self-contained 2-page (8192-byte) SQLite 3 B-tree image
// with page_size=4096 and reserved_space=80 bytes per page, containing:
//   CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT);
//   (1, 'alpha'), (2, 'beta')
// Verified to pass SQLite3 `PRAGMA integrity_check` == "ok" with zero external data.
inline std::vector<std::uint8_t> make_valid_sqlite3_80reserve_2page_db() {
  struct SparseByte {
    std::uint16_t offset;
    std::uint8_t value;
  };
  static constexpr SparseByte kSparse[] = {
      {0, 0x53u}, {1, 0x51u}, {2, 0x4cu}, {3, 0x69u}, {4, 0x74u}, {5, 0x65u}, {6, 0x20u}, {7, 0x66u},
      {8, 0x6fu}, {9, 0x72u}, {10, 0x6du}, {11, 0x61u}, {12, 0x74u}, {13, 0x20u}, {14, 0x33u}, {16, 0x10u},
      {18, 0x01u}, {19, 0x01u}, {20, 0x50u}, {21, 0x40u}, {22, 0x20u}, {23, 0x20u}, {27, 0x03u}, {31, 0x02u},
      {43, 0x02u}, {47, 0x04u}, {59, 0x01u}, {95, 0x03u}, {97, 0x2eu}, {98, 0x76u}, {99, 0x89u}, {100, 0x0du},
      {104, 0x01u}, {105, 0x0fu}, {106, 0x63u}, {108, 0x0fu}, {109, 0x63u}, {3939, 0x4bu}, {3940, 0x01u}, {3941, 0x06u},
      {3942, 0x17u}, {3943, 0x17u}, {3944, 0x17u}, {3945, 0x01u}, {3946, 0x77u}, {3947, 0x74u}, {3948, 0x61u}, {3949, 0x62u},
      {3950, 0x6cu}, {3951, 0x65u}, {3952, 0x69u}, {3953, 0x74u}, {3954, 0x65u}, {3955, 0x6du}, {3956, 0x73u}, {3957, 0x69u},
      {3958, 0x74u}, {3959, 0x65u}, {3960, 0x6du}, {3961, 0x73u}, {3962, 0x02u}, {3963, 0x43u}, {3964, 0x52u}, {3965, 0x45u},
      {3966, 0x41u}, {3967, 0x54u}, {3968, 0x45u}, {3969, 0x20u}, {3970, 0x54u}, {3971, 0x41u}, {3972, 0x42u}, {3973, 0x4cu},
      {3974, 0x45u}, {3975, 0x20u}, {3976, 0x69u}, {3977, 0x74u}, {3978, 0x65u}, {3979, 0x6du}, {3980, 0x73u}, {3981, 0x28u},
      {3982, 0x69u}, {3983, 0x64u}, {3984, 0x20u}, {3985, 0x49u}, {3986, 0x4eu}, {3987, 0x54u}, {3988, 0x45u}, {3989, 0x47u},
      {3990, 0x45u}, {3991, 0x52u}, {3992, 0x20u}, {3993, 0x50u}, {3994, 0x52u}, {3995, 0x49u}, {3996, 0x4du}, {3997, 0x41u},
      {3998, 0x52u}, {3999, 0x59u}, {4000, 0x20u}, {4001, 0x4bu}, {4002, 0x45u}, {4003, 0x59u}, {4004, 0x2cu}, {4005, 0x20u},
      {4006, 0x6eu}, {4007, 0x61u}, {4008, 0x6du}, {4009, 0x65u}, {4010, 0x20u}, {4011, 0x54u}, {4012, 0x45u}, {4013, 0x58u},
      {4014, 0x54u}, {4015, 0x29u}, {4096, 0x0du}, {4100, 0x02u}, {4101, 0x0fu}, {4102, 0x9du}, {4104, 0x0fu},
      {4105, 0xa6u}, {4106, 0x0fu}, {4107, 0x9du}, {8093, 0x07u}, {8094, 0x02u}, {8095, 0x03u}, {8097, 0x15u}, {8098, 0x62u},
      {8099, 0x65u}, {8100, 0x74u}, {8101, 0x61u}, {8102, 0x08u}, {8103, 0x01u}, {8104, 0x03u}, {8106, 0x17u}, {8107, 0x61u},
      {8108, 0x6cu}, {8109, 0x70u}, {8110, 0x68u}, {8111, 0x61u},
  };
  std::vector<std::uint8_t> db(2 * CipherParams::kPageSize, 0);
  for (const auto& e : kSparse) {
    db[e.offset] = e.value;
  }
  return db;
}

// Encrypts a multi-page plaintext byte buffer into a SQLCipher 4 encrypted database buffer.
inline std::vector<std::uint8_t> encrypt_plain_db(
    Span<const std::uint8_t> plain_db,
    const DerivedKey& key,
    const std::array<std::uint8_t, 16>& salt,
    std::uint8_t iv_seed = 0x11u) {
  WXDT_CHECK(plain_db.size() >= CipherParams::kPageSize);
  WXDT_CHECK((plain_db.size() % CipherParams::kPageSize) == 0);
  const std::size_t num_pages = plain_db.size() / CipherParams::kPageSize;
  std::vector<std::uint8_t> out(plain_db.size(), 0);
  for (std::size_t idx = 0; idx < num_pages; ++idx) {
    const auto page_no = static_cast<std::uint32_t>(idx + 1);
    const auto iv = make_test_iv(static_cast<std::uint8_t>(iv_seed + idx));
    auto res = testing::encrypt_page(
        page_no,
        plain_db.subspan(idx * CipherParams::kPageSize, CipherParams::kPageSize),
        key,
        salt,
        Span<std::uint8_t>(out.data() + idx * CipherParams::kPageSize, CipherParams::kPageSize),
        &iv);
    WXDT_CHECK(res.ok());
  }
  return out;
}

// Helper for manually crafting valid SQLite WAL streams with cumulative checksum chains.
class SyntheticWalBuilder {
 public:
  SyntheticWalBuilder(
      std::uint32_t magic,
      std::uint32_t salt1,
      std::uint32_t salt2,
      std::uint32_t checkpoint_seq = 1,
      std::uint32_t page_size = CipherParams::kPageSize)
      : big_endian_cksum_(magic == kWalMagicBigEndian),
        salt1_(salt1),
        salt2_(salt2) {
    bytes_.resize(kWalHeaderSize, 0);
    write_be32(bytes_.data() + 0, magic);
    write_be32(bytes_.data() + 4, 3007000u);
    write_be32(bytes_.data() + 8, page_size);
    write_be32(bytes_.data() + 12, checkpoint_seq);
    write_be32(bytes_.data() + 16, salt1);
    write_be32(bytes_.data() + 20, salt2);
    auto [c1, c2] = wal_checksum_bytes(
        Span<const std::uint8_t>(bytes_.data(), 24), 0, 0, big_endian_cksum_);
    s1_ = c1;
    s2_ = c2;
    write_be32(bytes_.data() + 24, s1_);
    write_be32(bytes_.data() + 28, s2_);
  }

  // Appends an encrypted page frame and updates cumulative checksums.
  std::size_t append_encrypted_frame(
      std::uint32_t page_no,
      std::uint32_t db_size_after_commit,
      Span<const std::uint8_t> encrypted_page,
      const std::pair<std::uint32_t, std::uint32_t>* custom_salts = nullptr) {
    WXDT_CHECK_EQ(encrypted_page.size(), CipherParams::kPageSize);
    const std::size_t frame_offset = bytes_.size();
    bytes_.resize(frame_offset + kWalFrameHeaderSize + CipherParams::kPageSize, 0);

    std::uint8_t* fhdr = bytes_.data() + frame_offset;
    write_be32(fhdr + 0, page_no);
    write_be32(fhdr + 4, db_size_after_commit);
    write_be32(fhdr + 8, custom_salts != nullptr ? custom_salts->first : salt1_);
    write_be32(fhdr + 12, custom_salts != nullptr ? custom_salts->second : salt2_);

    std::memcpy(fhdr + kWalFrameHeaderSize, encrypted_page.data(), CipherParams::kPageSize);

    auto c1 = wal_checksum_bytes(
        Span<const std::uint8_t>(fhdr, 8), s1_, s2_, big_endian_cksum_);
    auto c2 = wal_checksum_bytes(
        Span<const std::uint8_t>(fhdr + kWalFrameHeaderSize, CipherParams::kPageSize),
        c1.first,
        c1.second,
        big_endian_cksum_);
    s1_ = c2.first;
    s2_ = c2.second;
    write_be32(fhdr + 16, s1_);
    write_be32(fhdr + 20, s2_);
    return frame_offset;
  }

  // Encrypts a plaintext page and appends it as a WAL frame.
  std::size_t append_plain_frame(
      std::uint32_t page_no,
      std::uint32_t db_size_after_commit,
      Span<const std::uint8_t> plain_page,
      const DerivedKey& key,
      const std::array<std::uint8_t, 16>& db_salt,
      std::uint8_t iv_seed,
      const std::pair<std::uint32_t, std::uint32_t>* custom_salts = nullptr) {
    std::vector<std::uint8_t> enc(CipherParams::kPageSize, 0);
    const auto iv = make_test_iv(iv_seed);
    auto r = testing::encrypt_page(page_no, plain_page, key, db_salt, enc, &iv);
    WXDT_CHECK(r.ok());
    return append_encrypted_frame(page_no, db_size_after_commit, enc, custom_salts);
  }

  std::vector<std::uint8_t>& mutable_bytes() noexcept { return bytes_; }
  const std::vector<std::uint8_t>& bytes() const noexcept { return bytes_; }

 private:
  bool big_endian_cksum_ = false;
  std::uint32_t salt1_ = 0;
  std::uint32_t salt2_ = 0;
  std::uint32_t s1_ = 0;
  std::uint32_t s2_ = 0;
  std::vector<std::uint8_t> bytes_;
};

}  // namespace wxdt::test
