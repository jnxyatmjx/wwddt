#include "core/kdf.h"

#include <openssl/evp.h>

#include <cstring>
#include <vector>

#include "core/page_codec.h"

namespace wxdt {

Result<std::array<std::uint8_t, CipherParams::kKeySize>> derive_mac_key(
    const std::array<std::uint8_t, CipherParams::kKeySize>& enc_key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt) {
  std::array<std::uint8_t, CipherParams::kSaltSize> mac_salt{};
  for (std::size_t i = 0; i < CipherParams::kSaltSize; ++i) {
    mac_salt[i] = static_cast<std::uint8_t>(salt[i] ^ CipherParams::kMacSaltMask);
  }

  std::array<std::uint8_t, CipherParams::kKeySize> mac_key{};
  const int rc = PKCS5_PBKDF2_HMAC(
      reinterpret_cast<const char*>(enc_key.data()),
      static_cast<int>(enc_key.size()),
      mac_salt.data(),
      static_cast<int>(mac_salt.size()),
      CipherParams::kMacKdfIter,
      EVP_sha512(),
      static_cast<int>(mac_key.size()),
      mac_key.data());
  secure_zero(mac_salt.data(), mac_salt.size());

  if (rc != 1) {
    secure_zero(mac_key.data(), mac_key.size());
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError,
                 "PKCS5_PBKDF2_HMAC failed during mac_key derivation"};
  }
  return mac_key;
}

Result<DerivedKey> derive_key_from_passphrase(
    Span<const std::uint8_t> passphrase,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt,
    int kdf_iter) {
  if (kdf_iter <= 0) {
    return Error{ErrorLayer::Engine, ErrorCode::InvalidArgument,
                 "PBKDF2 iteration count must be positive"};
  }
  DerivedKey out;
  const char empty_ch = '\0';
  const char* pass_ptr = passphrase.empty()
                             ? &empty_ch
                             : reinterpret_cast<const char*>(passphrase.data());
  const int rc = PKCS5_PBKDF2_HMAC(
      pass_ptr,
      static_cast<int>(passphrase.size()),
      salt.data(),
      static_cast<int>(salt.size()),
      kdf_iter,
      EVP_sha512(),
      static_cast<int>(out.enc_key.size()),
      out.enc_key.data());
  if (rc != 1) {
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError,
                 "PKCS5_PBKDF2_HMAC failed during enc_key derivation"};
  }

  auto mac_res = derive_mac_key(out.enc_key, salt);
  if (!mac_res.ok()) {
    return mac_res.error();
  }
  out.mac_key = mac_res.value();
  secure_zero(mac_res.value().data(), mac_res.value().size());
  return out;
}

Result<DerivedKey> derive_key_from_raw(
    const std::array<std::uint8_t, CipherParams::kKeySize>& raw_enc_key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt) {
  DerivedKey out;
  out.enc_key = raw_enc_key;
  auto mac_res = derive_mac_key(out.enc_key, salt);
  if (!mac_res.ok()) {
    return mac_res.error();
  }
  out.mac_key = mac_res.value();
  secure_zero(mac_res.value().data(), mac_res.value().size());
  return out;
}

namespace {

std::string_view trim_ascii_ws(std::string_view sv) noexcept {
  while (!sv.empty()) {
    const char c = sv.front();
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      sv.remove_prefix(1);
    } else {
      break;
    }
  }
  while (!sv.empty()) {
    const char c = sv.back();
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      sv.remove_suffix(1);
    } else {
      break;
    }
  }
  return sv;
}

}  // namespace

bool try_parse_raw_enc_key(
    Span<const std::uint8_t> input,
    std::array<std::uint8_t, CipherParams::kKeySize>& out_enc_key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>* expected_salt,
    bool allow_binary_32) {
  if (allow_binary_32 && input.size() == CipherParams::kKeySize) {
    std::memcpy(out_enc_key.data(), input.data(), CipherParams::kKeySize);
    return true;
  }

  std::string_view sv(reinterpret_cast<const char*>(input.data()), input.size());
  sv = trim_ascii_ws(sv);

  // Strip optional SQLCipher raw literal wrapper x'...' or X"..." or 0x prefix.
  if (sv.size() >= 3 && (sv[0] == 'x' || sv[0] == 'X') &&
      ((sv.front() && sv[1] == '\'' && sv.back() == '\'') ||
       (sv[1] == '"' && sv.back() == '"'))) {
    sv = sv.substr(2, sv.size() - 3);
  } else if (sv.size() >= 2 && sv[0] == '0' && (sv[1] == 'x' || sv[1] == 'X')) {
    sv.remove_prefix(2);
  }

  std::vector<std::uint8_t> decoded;
  if (sv.size() == 64 && hex_to_bytes(sv, decoded) &&
      decoded.size() == CipherParams::kKeySize) {
    std::memcpy(out_enc_key.data(), decoded.data(), CipherParams::kKeySize);
    secure_zero(decoded.data(), decoded.size());
    return true;
  }

  // 96-hex format: 32-byte enc_key followed by 16-byte salt (SQLCipher raw key+salt).
  if (sv.size() == 96 && hex_to_bytes(sv, decoded) &&
      decoded.size() == CipherParams::kKeySize + CipherParams::kSaltSize) {
    if (expected_salt != nullptr &&
        std::memcmp(decoded.data() + CipherParams::kKeySize,
                    expected_salt->data(),
                    CipherParams::kSaltSize) != 0) {
      secure_zero(decoded.data(), decoded.size());
      return false;
    }
    std::memcpy(out_enc_key.data(), decoded.data(), CipherParams::kKeySize);
    secure_zero(decoded.data(), decoded.size());
    return true;
  }

  if (!decoded.empty()) {
    secure_zero(decoded.data(), decoded.size());
  }
  return false;
}

Result<DetectedKey> detect_key_form_against_first_page(
    Span<const std::uint8_t> key_material,
    Span<const std::uint8_t> first_page,
    bool allow_binary_32) {
  if (key_material.empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput,
                 "Key material must not be empty"};
  }
  auto salt_res = PageCodec::extract_salt(first_page);
  if (!salt_res.ok()) {
    return salt_res.error();
  }
  const auto& salt = salt_res.value();

  bool raw_matched = false;
  DerivedKey raw_derived;
  std::array<std::uint8_t, CipherParams::kKeySize> parsed_raw{};
  if (try_parse_raw_enc_key(key_material, parsed_raw, &salt, allow_binary_32)) {
    auto d = derive_key_from_raw(parsed_raw, salt);
    secure_zero(parsed_raw.data(), parsed_raw.size());
    if (d.ok()) {
      auto v = PageCodec::verify_page_hmac(1, first_page, d.value());
      if (v.ok()) {
        raw_matched = true;
        raw_derived = std::move(d.value());
      }
    }
  } else {
    secure_zero(parsed_raw.data(), parsed_raw.size());
  }

  bool pass_matched = false;
  DerivedKey pass_derived;
  {
    auto d = derive_key_from_passphrase(key_material, salt);
    if (d.ok()) {
      auto v = PageCodec::verify_page_hmac(1, first_page, d.value());
      if (v.ok()) {
        pass_matched = true;
        pass_derived = std::move(d.value());
      }
    }
  }

  if (raw_matched && pass_matched) {
    return Error{ErrorLayer::KeyStore, ErrorCode::AmbiguousForm,
                 "Both raw and passphrase interpretations passed Page 1 HMAC"};
  }
  if (raw_matched) {
    DetectedKey out;
    out.form = KeyForm::Raw;
    out.key = std::move(raw_derived);
    return out;
  }
  if (pass_matched) {
    DetectedKey out;
    out.form = KeyForm::Passphrase;
    out.key = std::move(pass_derived);
    return out;
  }

  return Error{ErrorLayer::KeyStore, ErrorCode::NoMatch,
               "Key material did not match Page 1 HMAC as either raw key or passphrase"};
}

}  // namespace wxdt
