#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "core/discovery.h"
#include "core/error.h"
#include "core/kdf.h"
#include "core/image_key.h"
#include "core/json_min.h"
#include "core/key_provider.h"
#include "core/platform.h"

namespace wxdt {

// Non-secret metadata returned by KeyStore::list(). Never exposes key bytes or salts.
struct KeySummary {
  std::string key_id;
  std::string kind;
  KeyForm form = KeyForm::Raw;
  std::size_t matched_salts = 0;
  std::string created_at;
  std::string source;
};

struct ImportedKeySummary {
  std::string key_id;
  KeyForm form = KeyForm::Raw;
  std::vector<std::string> matched_dbs;
};

struct WxkitResult {
  std::string relative_path;
  std::string mode;
  std::string status;
  std::string reason;
};

struct ImportReport {
  std::vector<WxkitResult> results;
  std::vector<ImportedKeySummary> imported_keys;
  std::vector<std::string> matched_dbs;
  std::vector<std::string> unmatched_dbs;
};

enum class DbVerifyStatus {
  Matched,
  MissingKey,
  HmacFailed,
  Unreadable,
};

const char* db_verify_status_name(DbVerifyStatus status) noexcept;

struct DbVerifyItem {
  std::string relative_path;
  SourceDbKind kind = SourceDbKind::Other;
  DbVerifyStatus status = DbVerifyStatus::MissingKey;
  std::string key_id;
  std::string key_form;
  std::string detail;
};

struct VerifyReport {
  std::uint32_t total_dbs = 0;
  std::uint32_t matched_dbs = 0;
  std::uint32_t missing_key_dbs = 0;
  std::uint32_t hmac_failed_dbs = 0;
  std::uint32_t unreadable_dbs = 0;
  std::vector<DbVerifyItem> items;

  bool all_matched() const noexcept {
    return total_dbs > 0 && matched_dbs == total_dbs;
  }
};

class KeyStore {
 public:
  explicit KeyStore(std::filesystem::path config_dir = default_config_dir());

  const std::filesystem::path& config_dir() const noexcept { return config_dir_; }
  std::filesystem::path storage_path() const;
  std::filesystem::path image_storage_path() const;

  // Verifies permissions of config_dir and storage file if they already exist.
  Result<void> check_permissions() const;

  // Imports key materials from a KeyProvider (e.g. ImportProvider from file/stdin),
  // automatically discriminates passphrase vs raw against target_dbs' Page 1 HMAC,
  // and persists derived enc_key bindings indexed by 16-byte salt.
  Result<ImportReport> import_from_provider(
      KeyProvider& provider,
      const std::vector<SourceDb>& target_dbs);

  Result<ImportReport> import_materials(
      const std::vector<KeyMaterial>& materials,
      const std::vector<SourceDb>& target_dbs);

  // Only a null source list disables verification. An empty list means no DB matched.
  Result<ImportReport> import_wxkit(
      const WxkitExport& batch, const std::vector<SourceDb>* sources);

  // Resolves DerivedKey (enc_key + 2-round derived mac_key) for a 16-byte DB salt.
  Result<DerivedKey> resolve(
      const std::array<std::uint8_t, CipherParams::kSaltSize>& salt,
      std::string* out_key_id = nullptr,
      KeyForm* out_form = nullptr) const;

  // Lists stored key summaries without exposing any secret material.
  Result<std::vector<KeySummary>> list() const;

  // Verifies every database in target_dbs against stored keys using Page 1 HMAC.
  Result<VerifyReport> verify(const std::vector<SourceDb>& target_dbs) const;

  // Removes a key entry by key_id.
  Result<void> remove(std::string_view key_id);

  Result<ImageKeySummary> import_image_key(std::string_view input, std::string_view account);
  Result<std::vector<ImageKeySummary>> list_image_keys() const;
  Result<void> remove_image_key(std::string_view account);
  Result<std::optional<ImageKey>> resolve_image_key(std::string_view account) const;

 private:
  Result<JsonValue> load_key_array(const std::filesystem::path& path) const;
  Result<void> save_key_array(const std::filesystem::path& path, JsonValue keys) const;
  Result<JsonValue> load_image_keys() const;

  struct SaltBinding {
    std::string salt_hex;
    std::array<std::uint8_t, CipherParams::kKeySize> derived_enc_key{};

    SaltBinding() = default;
    ~SaltBinding() {
      secure_zero(derived_enc_key.data(), derived_enc_key.size());
    }
    SaltBinding(const SaltBinding&) = default;
    SaltBinding& operator=(const SaltBinding& o) {
      if (this != &o) {
        secure_zero(derived_enc_key.data(), derived_enc_key.size());
        salt_hex = o.salt_hex;
        derived_enc_key = o.derived_enc_key;
      }
      return *this;
    }
    SaltBinding(SaltBinding&& o) noexcept
        : salt_hex(std::move(o.salt_hex)), derived_enc_key(o.derived_enc_key) {
      secure_zero(o.derived_enc_key.data(), o.derived_enc_key.size());
    }
    SaltBinding& operator=(SaltBinding&& o) noexcept {
      if (this != &o) {
        secure_zero(derived_enc_key.data(), derived_enc_key.size());
        salt_hex = std::move(o.salt_hex);
        derived_enc_key = o.derived_enc_key;
        secure_zero(o.derived_enc_key.data(), o.derived_enc_key.size());
      }
      return *this;
    }
  };

  struct StoredEntry {
    std::string key_id;
    std::string kind = "db";
    KeyForm form = KeyForm::Raw;
    std::string created_at;
    std::string source = "imported";
    std::vector<SaltBinding> bindings;
  };

  static Result<std::string> upsert_bindings(
      std::vector<StoredEntry>& entries, const std::string& kind,
      KeyForm form, std::vector<SaltBinding>& bindings);

  Result<std::vector<StoredEntry>> load_entries() const;
  Result<void> save_entries(const std::vector<StoredEntry>& entries) const;

  std::filesystem::path config_dir_;
};

}  // namespace wxdt
