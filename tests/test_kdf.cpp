#include <cstring>
#include <string>
#include <vector>

#include "core/kdf.h"
#include "core/page_codec.h"
#include "test_framework.h"
#include "test_helpers.h"

namespace wxdt::test {

namespace {

void test_passphrase_and_raw_discrimination() {
  const auto salt = make_test_salt(0x19u);

  // 1) Database encrypted with a 256,000-round passphrase.
  const std::string passphrase = "correct-horse-battery-staple-wxdt";
  auto pass_dk = derive_key_from_passphrase(passphrase, salt);
  WXDT_CHECK(pass_dk.ok());

  const std::vector<std::uint8_t> plain1 = make_synthetic_plain_page(1, 0x22u, 0);
  std::vector<std::uint8_t> enc_pass_p1(CipherParams::kPageSize, 0);
  WXDT_CHECK(testing::encrypt_page(1, plain1, pass_dk.value(), salt, enc_pass_p1).ok());

  // Supplying the passphrase -> detected as KeyForm::Passphrase.
  auto det_pass = detect_key_form_against_first_page(passphrase, enc_pass_p1);
  WXDT_CHECK(det_pass.ok());
  WXDT_CHECK_EQ(det_pass.value().form, KeyForm::Passphrase);
  WXDT_CHECK(det_pass.value().key.enc_key == pass_dk.value().enc_key);
  WXDT_CHECK(det_pass.value().key.mac_key == pass_dk.value().mac_key);

  // Supplying the already-derived 64-hex enc_key for that same DB -> detected as KeyForm::Raw!
  const std::string raw_hex = bytes_to_hex(pass_dk.value().enc_key);
  auto det_raw = detect_key_form_against_first_page(raw_hex, enc_pass_p1);
  WXDT_CHECK(det_raw.ok());
  WXDT_CHECK_EQ(det_raw.value().form, KeyForm::Raw);
  WXDT_CHECK(det_raw.value().key.enc_key == pass_dk.value().enc_key);

  // Supplying 96-hex SQLCipher x'<64-hex-key><32-hex-salt>' format -> detected as KeyForm::Raw!
  const std::string sqlcipher_96 = "x'" + raw_hex + bytes_to_hex(salt) + "'";
  auto det_96 = detect_key_form_against_first_page(sqlcipher_96, enc_pass_p1);
  WXDT_CHECK(det_96.ok());
  WXDT_CHECK_EQ(det_96.value().form, KeyForm::Raw);
}

void test_hex_looking_passphrase_discriminated_as_passphrase() {
  // Edge case: user's passphrase happens to be a 64-character hex string,
  // used as a passphrase (256,000 PBKDF2 rounds), NOT as a raw enc_key!
  const auto salt = make_test_salt(0x37u);
  const std::string hex_passphrase =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  auto pass_dk = derive_key_from_passphrase(hex_passphrase, salt);
  WXDT_CHECK(pass_dk.ok());

  const std::vector<std::uint8_t> plain1 = make_synthetic_plain_page(1, 0x45u, 0);
  std::vector<std::uint8_t> enc_p1(CipherParams::kPageSize, 0);
  WXDT_CHECK(testing::encrypt_page(1, plain1, pass_dk.value(), salt, enc_p1).ok());

  auto det = detect_key_form_against_first_page(hex_passphrase, enc_p1);
  WXDT_CHECK(det.ok());
  WXDT_CHECK_EQ(det.value().form, KeyForm::Passphrase);
  WXDT_CHECK(det.value().key.enc_key == pass_dk.value().enc_key);
}

void test_wrong_keys_rejected() {
  const auto salt = make_test_salt(0x88u);
  const auto raw_key = make_test_raw_key(0x99u);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  const std::vector<std::uint8_t> plain1 = make_synthetic_plain_page(1, 0x66u, 0);
  std::vector<std::uint8_t> enc_p1(CipherParams::kPageSize, 0);
  WXDT_CHECK(testing::encrypt_page(1, plain1, dk.value(), salt, enc_p1).ok());

  // Wrong passphrase -> NoMatch
  auto bad_pass = detect_key_form_against_first_page("wrong-passphrase", enc_p1);
  WXDT_CHECK(!bad_pass.ok());
  WXDT_CHECK_EQ(bad_pass.error().code, ErrorCode::NoMatch);

  // Wrong 64-hex raw key -> NoMatch
  const auto wrong_raw = make_test_raw_key(0x9au);
  auto bad_raw = detect_key_form_against_first_page(bytes_to_hex(wrong_raw), enc_p1);
  WXDT_CHECK(!bad_raw.ok());
  WXDT_CHECK_EQ(bad_raw.error().code, ErrorCode::NoMatch);

  // Correct 64-hex raw key paired with wrong 32-hex salt in 96-hex string -> NoMatch
  const auto wrong_salt = make_test_salt(0x89u);
  const std::string mismatched_96 = bytes_to_hex(raw_key) + bytes_to_hex(wrong_salt);
  auto bad_96 = detect_key_form_against_first_page(mismatched_96, enc_p1);
  WXDT_CHECK(!bad_96.ok());
  WXDT_CHECK_EQ(bad_96.error().code, ErrorCode::NoMatch);

  // Empty key input -> InvalidKeyInput
  auto empty_res = detect_key_form_against_first_page(std::string_view{}, enc_p1);
  WXDT_CHECK(!empty_res.ok());
  WXDT_CHECK_EQ(empty_res.error().code, ErrorCode::InvalidKeyInput);
}

}  // namespace

void register_kdf_tests() {
  register_test("kdf", "passphrase_and_raw_discrimination",
                test_passphrase_and_raw_discrimination);
  register_test("kdf", "hex_looking_passphrase_discriminated_as_passphrase",
                test_hex_looking_passphrase_discriminated_as_passphrase);
  register_test("kdf", "wrong_keys_rejected",
                test_wrong_keys_rejected);
}

}  // namespace wxdt::test
