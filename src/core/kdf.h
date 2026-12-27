#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "core/error.h"
#include "core/platform.h"
#include "core/span.h"

namespace wxdt {

struct CipherParams {
  static constexpr std::size_t kPageSize = 4096;
  static constexpr std::size_t kSaltSize = 16;
  static constexpr std::size_t kIvSize = 16;
  static constexpr std::size_t kHmacSize = 64;
  static constexpr std::size_t kReserveSize = kIvSize + kHmacSize;  // 80 bytes
  static constexpr std::size_t kKeySize = 32;
  static constexpr int kPassphraseKdfIter = 256000;
  static constexpr int kMacKdfIter = 2;
  static constexpr std::uint8_t kMacSaltMask = 0x3au;
};

enum class KeyForm {
  Passphrase,
  Raw,
};

inline const char* key_form_name(KeyForm form) noexcept {
  switch (form) {
    case KeyForm::Passphrase:
      return "passphrase";
    case KeyForm::Raw:
      return "raw";
  }
  return "unknown";
}

inline bool parse_key_form(std::string_view s, KeyForm& out) noexcept {
  if (s == "passphrase") {
    out = KeyForm::Passphrase;
    return true;
  }
  if (s == "raw") {
    out = KeyForm::Raw;
    return true;
  }
  return false;
}

// Holds derived enc_key and mac_key for a specific 16-byte database salt.
// Automatically wipes key material on destruction.
struct DerivedKey {
  std::array<std::uint8_t, CipherParams::kKeySize> enc_key{};
  std::array<std::uint8_t, CipherParams::kKeySize> mac_key{};

  DerivedKey() = default;
  ~DerivedKey() { clear(); }

  DerivedKey(const DerivedKey&) = default;
  DerivedKey& operator=(const DerivedKey& other) {
    if (this != &other) {
      clear();
      enc_key = other.enc_key;
      mac_key = other.mac_key;
    }
    return *this;
  }

  DerivedKey(DerivedKey&& other) noexcept
      : enc_key(other.enc_key), mac_key(other.mac_key) {
    other.clear();
  }

  DerivedKey& operator=(DerivedKey&& other) noexcept {
    if (this != &other) {
      clear();
      enc_key = other.enc_key;
      mac_key = other.mac_key;
      other.clear();
    }
    return *this;
  }

  void clear() noexcept {
    secure_zero(enc_key.data(), enc_key.size());
    secure_zero(mac_key.data(), mac_key.size());
  }
};

struct DetectedKey {
  KeyForm form = KeyForm::Raw;
  DerivedKey key;
};

// Derives mac_key = PBKDF2-HMAC-SHA512(enc_key, salt XOR 0x3a, 2, 32).
Result<std::array<std::uint8_t, CipherParams::kKeySize>> derive_mac_key(
    const std::array<std::uint8_t, CipherParams::kKeySize>& enc_key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt);

// Derives enc_key (256,000-round PBKDF2-HMAC-SHA512) and mac_key from a passphrase.
Result<DerivedKey> derive_key_from_passphrase(
    Span<const std::uint8_t> passphrase,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt,
    int kdf_iter = CipherParams::kPassphraseKdfIter);

inline Result<DerivedKey> derive_key_from_passphrase(
    std::string_view passphrase,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt,
    int kdf_iter = CipherParams::kPassphraseKdfIter) {
  return derive_key_from_passphrase(
      Span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(passphrase.data()), passphrase.size()),
      salt, kdf_iter);
}

// Builds DerivedKey from an already-derived 32-byte raw enc_key and 16-byte salt.
Result<DerivedKey> derive_key_from_raw(
    const std::array<std::uint8_t, CipherParams::kKeySize>& raw_enc_key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt);

// Attempts to parse a raw 32-byte enc_key from user input text/bytes:
// - 32 raw binary bytes (if allow_binary_32 is true)
// - 64 hex chars (optional "0x" or SQLCipher "x'...'" wrapper)
// - 96 hex chars (64-hex enc_key + 32-hex salt, optional "x'...'" wrapper); if
//   expected_salt is non-null, verifies embedded salt matches expected_salt.
bool try_parse_raw_enc_key(
    Span<const std::uint8_t> input,
    std::array<std::uint8_t, CipherParams::kKeySize>& out_enc_key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>* expected_salt = nullptr,
    bool allow_binary_32 = false);

// Automatically discriminates between raw and passphrase key forms by verifying
// Page 1's HMAC-SHA512 under both interpretations.
Result<DetectedKey> detect_key_form_against_first_page(
    Span<const std::uint8_t> key_material,
    Span<const std::uint8_t> first_page,
    bool allow_binary_32 = false);

inline Result<DetectedKey> detect_key_form_against_first_page(
    std::string_view key_material,
    Span<const std::uint8_t> first_page) {
  return detect_key_form_against_first_page(
      Span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(key_material.data()), key_material.size()),
      first_page,
      false);
}

}  // namespace wxdt
