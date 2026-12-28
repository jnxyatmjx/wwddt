#include "core/keystore.h"

#include <algorithm>
#include <cstring>
#include <set>

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace wxdt {
namespace {

// Outside the account-name namespace so an account named "default" stays isolated.
constexpr std::string_view kSharedAccount = ":default";

Error invalid(const char* message) {
  return {ErrorLayer::Usage, ErrorCode::InvalidArgument, message};
}

bool valid_account(std::string_view id) {
  return !id.empty() && id != "." && id != ".." && id.size() <= 1024 &&
         id.find_first_of("/\\:") == std::string_view::npos &&
         std::none_of(id.begin(), id.end(), [](unsigned char c) { return c < 32 || c == 127; });
}

bool decode_hex(std::string_view text, std::uint8_t* out, std::size_t count) {
  if (text.size() != count * 2) return false;
  for (std::size_t i = 0; i < count; ++i) {
    int hi = hex_nibble(text[i * 2]), lo = hex_nibble(text[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<std::uint8_t>(hi * 16 + lo);
  }
  return true;
}

bool parse_aes(std::string_view text, ImageKey& key) {
  if (text.size() != key.aes.size()) return decode_hex(text, key.aes.data(), key.aes.size());
  if (std::any_of(text.begin(), text.end(), [](unsigned char c) { return c > 127; })) return false;
  std::memcpy(key.aes.data(), text.data(), key.aes.size());
  return true;
}

bool parse_byte(const JsonValue& value, std::uint8_t& out) {
  if (!value.is_int() || value.as_int() < 0 || value.as_int() > 255) return false;
  out = static_cast<std::uint8_t>(value.as_int());
  return true;
}

Result<void> verify_checksum(const JsonValue& obj, const ImageKey& key) {
  const auto* sample = obj.get("sample_sha256");
  const auto* time = obj.get("updated_at");
  const auto* checksum = obj.get("checksum");
  if (sample && (!sample->is_string() || sample->as_string().empty() ||
                 !std::all_of(sample->as_string().begin(), sample->as_string().end(),
                              [](char c) { return hex_nibble(c) >= 0; })))
    return invalid("sample_sha256 must be a hex string");
  if (time && !time->is_uint() && (!time->is_int() || time->as_int() < 0))
    return invalid("updated_at must be unsigned integer seconds");
  if (!checksum) return {};
  if (!sample || !time) return invalid("checksum requires sample_sha256 and updated_at");
  if (!checksum->is_string()) return invalid("checksum must be a lowercase SHA256 hex string");

  const auto& ascii = sample->as_string();
  const auto seconds = time->is_uint() ? time->as_uint() : static_cast<std::uint64_t>(time->as_int());
  SecureBuffer input(16 + (key.has_xor ? 1 : 0) + ascii.size() + 8);
  auto* dest = std::copy(key.aes.begin(), key.aes.end(), input.data());
  if (key.has_xor) *dest++ = key.xor_byte;
  dest = std::copy(ascii.begin(), ascii.end(), dest);
  for (unsigned i = 0; i < 8; ++i) dest[i] = static_cast<std::uint8_t>(seconds >> (8 * i));
  SecureBuffer digest(32);
  if (EVP_Digest(input.data(), input.size(), digest.data(), nullptr, EVP_sha256(), nullptr) != 1)
    return Error{ErrorLayer::KeyStore, ErrorCode::CryptoError, "Cannot verify image key checksum"};
  auto expected = bytes_to_hex(digest.span());
  const auto& supplied = checksum->as_string();
  const bool match = supplied.size() == expected.size() &&
                     CRYPTO_memcmp(expected.data(), supplied.data(), expected.size()) == 0;
  secure_zero_string(expected);
  if (!match)
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput, "Image key checksum mismatch"};
  return {};
}

Result<void> parse_input(std::string_view input, ImageKey& key, std::string& account) {
  if (input.size() > kMaxImageKeyInput) return invalid("Image key input exceeds 64 KiB");
  if (input.substr(0, 3) == "\xef\xbb\xbf") input.remove_prefix(3);
  const auto start = input.find_first_not_of(" \r\n\t");
  if (start == std::string_view::npos || input[start] != '{') {
    if (!input.empty() && input.back() == '\n') input.remove_suffix(1);
    if (!input.empty() && input.back() == '\r') input.remove_suffix(1);
    if (input.find_first_of("\r\n") != std::string_view::npos || !parse_aes(input, key))
      return invalid("aes must be one line of 16 ASCII characters or 32 hex digits");
    return {};
  }

  auto parsed = parse_json(input, 64, /*strict_integers=*/true);
  if (!parsed) return invalid("Invalid image key JSON (check aes, xor, account and updated_at)");
  const auto& obj = parsed.value();
  if (const auto* id = obj.get("account")) {
    if (!id->is_string() || !valid_account(id->as_string()))
      return invalid("account must be an account directory name");
    if (!account.empty() && account != id->as_string()) return invalid("account conflicts with --account");
    account = id->as_string();
  }
  const auto* aes = obj.get("aes");
  if (aes && aes->is_array() && aes->as_array().size() == key.aes.size()) {
    for (std::size_t i = 0; i < key.aes.size(); ++i) {
      if (!parse_byte(aes->as_array()[i], key.aes[i]))
        return invalid("aes array must contain 16 integers in 0..255");
    }
  } else if (!aes || !aes->is_string() || !parse_aes(aes->as_string(), key)) {
    return invalid("aes must contain 16 bytes, 16 ASCII characters or 32 hex digits");
  }
  if (const auto* x = obj.get("xor"); x && !x->is_null()) {
    key.has_xor = true;
    if (x->is_string()) {
      std::string_view text = x->as_string();
      if (text.substr(0, 2) == "0x" || text.substr(0, 2) == "0X") text.remove_prefix(2);
      if (!decode_hex(text, &key.xor_byte, 1)) return invalid("xor must have two hex digits");
    } else if (!parse_byte(*x, key.xor_byte)) {
      return invalid("xor must be null, two hex digits or an integer in 0..255");
    }
  }
  return verify_checksum(obj, key);
}

bool unpack(std::string_view material, ImageKey& key) {
  key.has_xor = material.size() == 34;
  return (material.size() == 32 || key.has_xor) &&
         decode_hex(material.substr(0, 32), key.aes.data(), key.aes.size()) &&
         (!key.has_xor || decode_hex(material.substr(32), &key.xor_byte, 1));
}

}  // namespace

std::filesystem::path KeyStore::image_storage_path() const {
#ifdef _WIN32
  return config_dir_ / "image_keys.bin";
#else
  return config_dir_ / "image_keys.json";
#endif
}

Result<JsonValue> KeyStore::load_image_keys() const {
  auto keys = load_key_array(image_storage_path());
  if (!keys) return keys.error();
  std::set<std::string> seen;
  for (const auto& row : keys.value().as_array()) {
    const auto* id = row.get("account");
    const auto* ts = row.get("imported_at");
    const auto* material = row.get("material");
    ImageKey key;
    if (!id || !id->is_string() ||
        (id->as_string() != kSharedAccount && !valid_account(id->as_string())) ||
        !seen.insert(id->as_string()).second || !ts || !ts->is_string() ||
        !material || !material->is_string() || !unpack(material->as_string(), key))
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Invalid image key entry"};
  }
  return keys;
}

Result<ImageKeySummary> KeyStore::import_image_key(std::string_view input, std::string_view account) {
  ImageKey key;
  std::string id(account);
  if (auto r = parse_input(input, key, id); !r) return r.error();
  if (id.empty()) id = kSharedAccount;
  else if (!valid_account(id)) return invalid("Invalid --account directory name");
  auto keys = load_image_keys();
  if (!keys) return keys.error();

  ImageKeySummary summary{id, key.has_xor, current_utc_iso8601()};
  SecureBuffer material(key.has_xor ? 17 : 16);
  std::copy(key.aes.begin(), key.aes.end(), material.data());
  if (key.has_xor) material.data()[16] = key.xor_byte;
  auto& rows = keys.value().as_array_mut();
  auto it = std::find_if(rows.begin(), rows.end(),
                         [&](const JsonValue& row) { return row.get("account")->as_string() == id; });
  auto& row = it == rows.end() ? rows.emplace_back() : *it;
  row = JsonValue::make_object();
  row.set("account", JsonValue::make_string(id));
  row.set("imported_at", JsonValue::make_string(summary.imported_at));
  row.set("material", JsonValue::make_string(bytes_to_hex(material.span())));
  auto saved = save_key_array(image_storage_path(), std::move(keys.value()));
  if (!saved) return saved.error();
  return summary;
}

Result<std::vector<ImageKeySummary>> KeyStore::list_image_keys() const {
  auto keys = load_image_keys();
  if (!keys) return keys.error();
  std::vector<ImageKeySummary> summaries;
  for (const auto& row : keys.value().as_array()) {
    summaries.push_back({row.get("account")->as_string(), row.get("material")->as_string().size() == 34,
                         row.get("imported_at")->as_string()});
  }
  return summaries;
}

Result<void> KeyStore::remove_image_key(std::string_view account) {
  if (account != kSharedAccount && !valid_account(account))
    return invalid("Invalid --account directory name");
  auto keys = load_image_keys();
  if (!keys) return keys.error();
  auto& rows = keys.value().as_array_mut();
  auto it = std::find_if(rows.begin(), rows.end(), [&](const JsonValue& row) {
    return row.get("account")->as_string() == account;
  });
  if (it == rows.end())
    return Error{ErrorLayer::KeyStore, ErrorCode::KeyNotFound, "Image key not found"};
  rows.erase(it);
  return save_key_array(image_storage_path(), std::move(keys.value()));
}

Result<std::optional<ImageKey>> KeyStore::resolve_image_key(std::string_view account) const {
  auto keys = load_image_keys();
  if (!keys) return keys.error();
  std::optional<ImageKey> result;
  for (const auto& row : keys.value().as_array()) {
    const auto& id = row.get("account")->as_string();
    if (id == account || id == kSharedAccount) {
      unpack(row.get("material")->as_string(), result.emplace());
      if (id == account) break;
    }
  }
  if (!result) {
    auto env = get_env_utf8("WXDT_IMAGE_AES_KEY");
    if (env.empty()) env = get_env_utf8("WXKIT_IMAGE_AES_KEY");
    if (!env.empty() && !parse_aes(env, result.emplace())) result.reset();
    secure_zero_string(env);
  }
  return result;
}

}  // namespace wxdt
