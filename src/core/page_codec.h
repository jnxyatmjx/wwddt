#pragma once

#include <array>
#include <cstdint>

#include "core/error.h"
#include "core/kdf.h"
#include "core/span.h"

namespace wxdt {

inline constexpr char kSqliteHeaderMagic[16] = {
    'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f',
    'o', 'r', 'm', 'a', 't', ' ', '3', '\0'};

// SQLite never allocates the page containing PENDING_BYTE to a B-tree.
inline constexpr std::uint32_t kLockBytePage = 0x40000000u / CipherParams::kPageSize + 1;

class PageCodec {
 public:
  // Extracts the 16-byte plaintext SQLCipher salt from Page 1 [0..16).
  static Result<std::array<std::uint8_t, CipherParams::kSaltSize>> extract_salt(
      Span<const std::uint8_t> first_page);

  // Extracts the stored 64-byte trailing HMAC from an encrypted 4096-byte page [4032..4096).
  static Result<std::array<std::uint8_t, CipherParams::kHmacSize>> extract_page_hmac(
      Span<const std::uint8_t> encrypted_page);

  // Computes SQLCipher 4 page HMAC-SHA512(mac_key, ciphertext || iv || le32(page_no)).
  // Page 1 hashes from offset 16 (after salt); pages > 1 hash from offset 0.
  static Result<std::array<std::uint8_t, CipherParams::kHmacSize>> compute_page_hmac(
      std::uint32_t page_no,
      Span<const std::uint8_t> encrypted_page,
      const DerivedKey& key);

  // Verifies page HMAC-SHA512 in constant time. Returns ErrorCode::HmacMismatch on failure.
  static Result<void> verify_page_hmac(
      std::uint32_t page_no,
      Span<const std::uint8_t> encrypted_page,
      const DerivedKey& key);

  // Passes through only an entirely zero-filled SQLite lock page. Otherwise
  // verifies HMAC, decrypts AES-256-CBC ciphertext, restores "SQLite format 3\0" on Page 1,
  // and zeroes the trailing 80-byte reserve region [4016..4096).
  static Result<void> decrypt_page(
      std::uint32_t page_no,
      Span<const std::uint8_t> encrypted_page,
      const DerivedKey& key,
      Span<std::uint8_t> out_plain_page);
};

namespace testing {

// NON-PRODUCTION PATH: Used exclusively for generating synthetic SQLCipher 4 test fixtures.
// Encrypts a 4096-byte plaintext page into SQLCipher 4 page layout (Page 1 gets 16-byte salt
// at [0..16); all pages get 16-byte IV at [4016..4032) and 64-byte HMAC-SHA512 at [4032..4096)).
Result<void> encrypt_page(
    std::uint32_t page_no,
    Span<const std::uint8_t> plain_page,
    const DerivedKey& key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt,
    Span<std::uint8_t> out_encrypted_page,
    const std::array<std::uint8_t, CipherParams::kIvSize>* fixed_iv = nullptr);

}  // namespace testing

}  // namespace wxdt
