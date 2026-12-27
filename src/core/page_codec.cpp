#include "core/page_codec.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstring>
#include <memory>

namespace wxdt {

namespace {

constexpr std::size_t kCipherEndOffset =
    CipherParams::kPageSize - CipherParams::kReserveSize;  // 4016
constexpr std::size_t kIvEndOffset =
    kCipherEndOffset + CipherParams::kIvSize;  // 4032

struct CipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX* ctx) const noexcept {
    if (ctx != nullptr) {
      EVP_CIPHER_CTX_free(ctx);
    }
  }
};

}  // namespace

Result<std::array<std::uint8_t, CipherParams::kSaltSize>> PageCodec::extract_salt(
    Span<const std::uint8_t> first_page) {
  if (first_page.size() < CipherParams::kSaltSize) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                 "Database too small to contain 16-byte SQLCipher salt"};
  }
  std::array<std::uint8_t, CipherParams::kSaltSize> salt{};
  std::memcpy(salt.data(), first_page.data(), CipherParams::kSaltSize);
  return salt;
}

Result<std::array<std::uint8_t, CipherParams::kHmacSize>> PageCodec::extract_page_hmac(
    Span<const std::uint8_t> encrypted_page) {
  if (encrypted_page.size() != CipherParams::kPageSize) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                 "Invalid encrypted page size"};
  }
  std::array<std::uint8_t, CipherParams::kHmacSize> hmac{};
  std::memcpy(hmac.data(), encrypted_page.data() + kIvEndOffset, CipherParams::kHmacSize);
  return hmac;
}

Result<std::array<std::uint8_t, CipherParams::kHmacSize>> PageCodec::compute_page_hmac(
    std::uint32_t page_no,
    Span<const std::uint8_t> encrypted_page,
    const DerivedKey& key) {
  if (page_no == 0) {
    return Error{ErrorLayer::Engine, ErrorCode::InvalidArgument,
                 "SQLite page numbers are 1-based (page_no == 0 is invalid)"};
  }
  if (encrypted_page.size() != CipherParams::kPageSize) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                 "Invalid page size (expected 4096 bytes)"};
  }

  const std::size_t start_offset = (page_no == 1) ? CipherParams::kSaltSize : 0;
  const std::size_t body_len = kIvEndOffset - start_offset;

  std::array<std::uint8_t, kIvEndOffset + 4> msg_buf{};
  std::memcpy(msg_buf.data(), encrypted_page.data() + start_offset, body_len);
  write_le32(msg_buf.data() + body_len, page_no);

  std::array<std::uint8_t, CipherParams::kHmacSize> out_hmac{};
  unsigned int md_len = 0;
  const unsigned char* res = HMAC(
      EVP_sha512(),
      key.mac_key.data(),
      static_cast<int>(key.mac_key.size()),
      msg_buf.data(),
      body_len + 4,
      out_hmac.data(),
      &md_len);

  if (res == nullptr || md_len != CipherParams::kHmacSize) {
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError,
                 "HMAC-SHA512 computation failed"};
  }
  return out_hmac;
}

Result<void> PageCodec::verify_page_hmac(
    std::uint32_t page_no,
    Span<const std::uint8_t> encrypted_page,
    const DerivedKey& key) {
  auto computed = compute_page_hmac(page_no, encrypted_page, key);
  if (!computed.ok()) {
    return computed.error();
  }
  const std::uint8_t* stored = encrypted_page.data() + kIvEndOffset;
  if (CRYPTO_memcmp(computed.value().data(), stored, CipherParams::kHmacSize) != 0) {
    return Error{ErrorLayer::Engine, ErrorCode::HmacMismatch,
                 "HMAC-SHA512 verification failed on page " + std::to_string(page_no),
                 page_no};
  }
  return Result<void>::success();
}

Result<void> PageCodec::decrypt_page(
    std::uint32_t page_no,
    Span<const std::uint8_t> encrypted_page,
    const DerivedKey& key,
    Span<std::uint8_t> out_plain_page) {
  if (out_plain_page.size() != CipherParams::kPageSize) {
    return Error{ErrorLayer::Engine, ErrorCode::InvalidArgument,
                 "Output page buffer must be 4096 bytes"};
  }
  // SQLite leaves this one page outside SQLCipher. Check the entire page,
  // including IV and MAC space, before treating it as an unencrypted hole.
  if (page_no == kLockBytePage && encrypted_page.size() == CipherParams::kPageSize &&
      std::all_of(encrypted_page.begin(), encrypted_page.end(),
                  [](std::uint8_t b) { return b == 0; })) {
    std::fill(out_plain_page.begin(), out_plain_page.end(), 0);
    return Result<void>::success();
  }
  auto hmac_ok = verify_page_hmac(page_no, encrypted_page, key);
  if (!hmac_ok.ok()) {
    return hmac_ok.error();
  }

  const std::size_t cipher_offset = (page_no == 1) ? CipherParams::kSaltSize : 0;
  const std::size_t cipher_len = kCipherEndOffset - cipher_offset;
  const std::uint8_t* iv = encrypted_page.data() + kCipherEndOffset;

  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) {
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError,
                 "EVP_CIPHER_CTX_new failed"};
  }

  // Decrypt into temporary buffer so in-place callers cannot alias prematurely.
  std::array<std::uint8_t, kCipherEndOffset> plain_body{};
  int out_len1 = 0;
  int out_len2 = 0;
  if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, key.enc_key.data(), iv) != 1 ||
      EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1 ||
      EVP_DecryptUpdate(ctx.get(),
                        plain_body.data(),
                        &out_len1,
                        encrypted_page.data() + cipher_offset,
                        static_cast<int>(cipher_len)) != 1 ||
      EVP_DecryptFinal_ex(ctx.get(), plain_body.data() + out_len1, &out_len2) != 1 ||
      static_cast<std::size_t>(out_len1 + out_len2) != cipher_len) {
    secure_zero(plain_body.data(), plain_body.size());
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError,
                 "AES-256-CBC decryption failed on page " + std::to_string(page_no),
                 page_no};
  }

  if (page_no == 1) {
    std::memcpy(out_plain_page.data(), kSqliteHeaderMagic, CipherParams::kSaltSize);
  }
  std::memcpy(out_plain_page.data() + cipher_offset, plain_body.data(), cipher_len);
  std::memset(out_plain_page.data() + kCipherEndOffset, 0, CipherParams::kReserveSize);
  secure_zero(plain_body.data(), plain_body.size());
  return Result<void>::success();
}

namespace testing {

Result<void> encrypt_page(
    std::uint32_t page_no,
    Span<const std::uint8_t> plain_page,
    const DerivedKey& key,
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt,
    Span<std::uint8_t> out_encrypted_page,
    const std::array<std::uint8_t, CipherParams::kIvSize>* fixed_iv) {
  if (page_no == 0) {
    return Error{ErrorLayer::Engine, ErrorCode::InvalidArgument,
                 "SQLite page numbers are 1-based"};
  }
  if (plain_page.size() != CipherParams::kPageSize ||
      out_encrypted_page.size() != CipherParams::kPageSize) {
    return Error{ErrorLayer::Engine, ErrorCode::InvalidArgument,
                 "Plain and encrypted page buffers must be 4096 bytes"};
  }

  std::array<std::uint8_t, CipherParams::kIvSize> iv{};
  if (fixed_iv != nullptr) {
    iv = *fixed_iv;
  } else if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError, "RAND_bytes failed for IV"};
  }

  const std::size_t cipher_offset = (page_no == 1) ? CipherParams::kSaltSize : 0;
  const std::size_t cipher_len = kCipherEndOffset - cipher_offset;

  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) {
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError, "EVP_CIPHER_CTX_new failed"};
  }

  std::array<std::uint8_t, kCipherEndOffset> cipher_body{};
  int out_len1 = 0;
  int out_len2 = 0;
  if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, key.enc_key.data(), iv.data()) != 1 ||
      EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1 ||
      EVP_EncryptUpdate(ctx.get(),
                        cipher_body.data(),
                        &out_len1,
                        plain_page.data() + cipher_offset,
                        static_cast<int>(cipher_len)) != 1 ||
      EVP_EncryptFinal_ex(ctx.get(), cipher_body.data() + out_len1, &out_len2) != 1 ||
      static_cast<std::size_t>(out_len1 + out_len2) != cipher_len) {
    return Error{ErrorLayer::Engine, ErrorCode::CryptoError,
                 "AES-256-CBC encryption failed"};
  }

  if (page_no == 1) {
    std::memcpy(out_encrypted_page.data(), salt.data(), CipherParams::kSaltSize);
  }
  std::memcpy(out_encrypted_page.data() + cipher_offset, cipher_body.data(), cipher_len);
  std::memcpy(out_encrypted_page.data() + kCipherEndOffset, iv.data(), CipherParams::kIvSize);

  auto hmac_res = PageCodec::compute_page_hmac(page_no, out_encrypted_page, key);
  if (!hmac_res.ok()) {
    return hmac_res.error();
  }
  std::memcpy(out_encrypted_page.data() + kIvEndOffset,
              hmac_res.value().data(),
              CipherParams::kHmacSize);
  return Result<void>::success();
}

}  // namespace testing

}  // namespace wxdt
