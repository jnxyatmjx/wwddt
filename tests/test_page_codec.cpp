#include <algorithm>
#include <cstring>
#include <vector>

#include "core/kdf.h"
#include "core/page_codec.h"
#include "test_framework.h"
#include "test_helpers.h"

namespace wxdt::test {

namespace {

void test_page1_roundtrip_header_restore_and_reserve_zeroing() {
  const auto salt = make_test_salt(0x10u);
  const auto raw_key = make_test_raw_key(0x20u);
  auto dk_res = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk_res.ok());
  const DerivedKey& dk = dk_res.value();

  // Fill plaintext Page 1 with non-SQLite bytes in [0..16) and non-zero 0xEE in reserve [4016..4096)
  // to verify PageCodec restores "SQLite format 3\0" at [0..16) and zeroes [4016..4096).
  std::vector<std::uint8_t> plain = make_synthetic_plain_page(1, 0x33u, 0xeeu, 1);
  std::memset(plain.data(), 0xaa, 16);

  std::vector<std::uint8_t> encrypted(CipherParams::kPageSize, 0);
  const auto iv = make_test_iv(0x44u);
  auto enc_res = testing::encrypt_page(1, plain, dk, salt, encrypted, &iv);
  WXDT_CHECK(enc_res.ok());

  // Encrypted Page 1 [0..16) must hold the plaintext salt, and [4016..4032) must hold the IV.
  WXDT_CHECK(std::memcmp(encrypted.data(), salt.data(), 16) == 0);
  WXDT_CHECK(std::memcmp(encrypted.data() + 4016, iv.data(), 16) == 0);
  // Ciphertext body must differ from plaintext body.
  WXDT_CHECK(std::memcmp(encrypted.data() + 16, plain.data() + 16, 4000) != 0);

  std::vector<std::uint8_t> decrypted(CipherParams::kPageSize, 0xffu);
  auto dec_res = PageCodec::decrypt_page(1, encrypted, dk, decrypted);
  WXDT_CHECK(dec_res.ok());

  // 1) Header restored to "SQLite format 3\0".
  WXDT_CHECK(std::memcmp(decrypted.data(), kSqliteHeaderMagic, 16) == 0);
  // 2) Usable encrypted body [16..4016) matches original plaintext byte-for-byte.
  WXDT_CHECK(std::memcmp(decrypted.data() + 16, plain.data() + 16, 4000) == 0);
  // 3) Reserve region [4016..4096) strictly zeroed.
  for (std::size_t i = 4016; i < 4096; ++i) {
    WXDT_CHECK_EQ(decrypted[i], 0u);
  }
}

void test_normal_page_roundtrip_and_reserve_zeroing() {
  const auto salt = make_test_salt(0x50u);
  auto dk_res = derive_key_from_passphrase("page-codec-normal-pass", salt, 1000);
  WXDT_CHECK(dk_res.ok());
  const DerivedKey& dk = dk_res.value();

  std::vector<std::uint8_t> plain = make_synthetic_plain_page(7, 0x77u, 0xccu);
  // Ensure [0..16) on page > 1 has arbitrary non-header bytes that must round-trip intact.
  for (std::size_t i = 0; i < 16; ++i) {
    plain[i] = static_cast<std::uint8_t>(0x90u + i);
  }

  std::vector<std::uint8_t> encrypted(CipherParams::kPageSize, 0);
  auto enc_res = testing::encrypt_page(7, plain, dk, salt, encrypted);
  WXDT_CHECK(enc_res.ok());

  std::vector<std::uint8_t> decrypted(CipherParams::kPageSize, 0xffu);
  auto dec_res = PageCodec::decrypt_page(7, encrypted, dk, decrypted);
  WXDT_CHECK(dec_res.ok());

  // Entire [0..4016) usable region (including [0..16)) matches plaintext byte-for-byte.
  WXDT_CHECK(std::memcmp(decrypted.data(), plain.data(), 4016) == 0);
  // Reserve [4016..4096) zeroed.
  for (std::size_t i = 4016; i < 4096; ++i) {
    WXDT_CHECK_EQ(decrypted[i], 0u);
  }
}

void test_single_byte_tamper_fails_hmac() {
  const auto salt = make_test_salt(0x61u);
  const auto raw_key = make_test_raw_key(0x62u);
  auto dk_res = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk_res.ok());

  const std::vector<std::uint8_t> plain1 = make_synthetic_plain_page(1, 0x12u, 0);
  std::vector<std::uint8_t> enc1(CipherParams::kPageSize, 0);
  WXDT_CHECK(testing::encrypt_page(1, plain1, dk_res.value(), salt, enc1).ok());

  std::vector<std::uint8_t> out(CipherParams::kPageSize, 0);

  // Tamper 1 byte in ciphertext, IV, and HMAC on Page 1.
  for (std::size_t pos : {std::size_t{16}, std::size_t{2048}, std::size_t{4016}, std::size_t{4095}}) {
    std::vector<std::uint8_t> tampered = enc1;
    tampered[pos] ^= 0x01u;
    auto vr = PageCodec::verify_page_hmac(1, tampered, dk_res.value());
    WXDT_CHECK(!vr.ok());
    WXDT_CHECK_EQ(vr.error().code, ErrorCode::HmacMismatch);
    WXDT_CHECK_EQ(vr.error().page_no, 1u);

    auto dr = PageCodec::decrypt_page(1, tampered, dk_res.value(), out);
    WXDT_CHECK(!dr.ok());
    WXDT_CHECK_EQ(dr.error().code, ErrorCode::HmacMismatch);
  }

  // Tamper 1 byte at offset 0 on Page 2 (which IS covered by HMAC, unlike Page 1 salt).
  const std::vector<std::uint8_t> plain2 = make_synthetic_plain_page(2, 0x34u, 0);
  std::vector<std::uint8_t> enc2(CipherParams::kPageSize, 0);
  WXDT_CHECK(testing::encrypt_page(2, plain2, dk_res.value(), salt, enc2).ok());
  enc2[0] ^= 0x80u;
  auto dr2 = PageCodec::decrypt_page(2, enc2, dk_res.value(), out);
  WXDT_CHECK(!dr2.ok());
  WXDT_CHECK_EQ(dr2.error().code, ErrorCode::HmacMismatch);
  WXDT_CHECK_EQ(dr2.error().page_no, 2u);
}

void test_wrong_page_number_fails_hmac() {
  const auto salt = make_test_salt(0x71u);
  const auto raw_key = make_test_raw_key(0x72u);
  auto dk_res = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk_res.ok());

  const std::vector<std::uint8_t> plain2 = make_synthetic_plain_page(2, 0x55u, 0);
  std::vector<std::uint8_t> enc2(CipherParams::kPageSize, 0);
  WXDT_CHECK(testing::encrypt_page(2, plain2, dk_res.value(), salt, enc2).ok());

  std::vector<std::uint8_t> out(CipherParams::kPageSize, 0);
  // Verifying page 2's ciphertext as page 3, page 1, or page 0x02000000 (big-endian swap) must fail!
  for (std::uint32_t wrong_pg : {1u, 3u, 0x02000000u}) {
    auto vr = PageCodec::verify_page_hmac(wrong_pg, enc2, dk_res.value());
    WXDT_CHECK(!vr.ok());
    WXDT_CHECK_EQ(vr.error().code, ErrorCode::HmacMismatch);

    auto dr = PageCodec::decrypt_page(wrong_pg, enc2, dk_res.value(), out);
    WXDT_CHECK(!dr.ok());
    WXDT_CHECK_EQ(dr.error().code, ErrorCode::HmacMismatch);
  }

  // Page 0 must be rejected as InvalidArgument.
  auto dr0 = PageCodec::decrypt_page(0, enc2, dk_res.value(), out);
  WXDT_CHECK(!dr0.ok());
  WXDT_CHECK_EQ(dr0.error().code, ErrorCode::InvalidArgument);
}

}  // namespace

void register_page_codec_tests() {
  register_test("page_codec", "page1_roundtrip_header_and_reserve",
                test_page1_roundtrip_header_restore_and_reserve_zeroing);
  register_test("page_codec", "normal_page_roundtrip_and_reserve",
                test_normal_page_roundtrip_and_reserve_zeroing);
  register_test("page_codec", "single_byte_tamper_fails_hmac",
                test_single_byte_tamper_fails_hmac);
  register_test("page_codec", "wrong_page_number_fails_hmac",
                test_wrong_page_number_fails_hmac);
}

}  // namespace wxdt::test
