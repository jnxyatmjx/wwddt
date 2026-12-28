#include "core/keystore.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>

#include "core/json_min.h"
#include "core/page_codec.h"

namespace wxdt {

const char* db_verify_status_name(DbVerifyStatus status) noexcept {
  switch (status) {
    case DbVerifyStatus::Matched:
      return "matched";
    case DbVerifyStatus::MissingKey:
      return "missing_key";
    case DbVerifyStatus::HmacFailed:
      return "hmac_failed";
    case DbVerifyStatus::Unreadable:
      return "unreadable";
  }
  return "unknown";
}

namespace {

#ifdef _WIN32
constexpr char kDpapiMagic[8] = {'W', 'X', 'D', 'T', 'D', 'P', '0', '1'};
#endif

// The same platform I/O error has different CLI semantics for keys and source DBs.
Error keystore_error(Error err) {
  err.layer = ErrorLayer::KeyStore;
  return err;
}

// Only an absent directory or file means an uninitialized store. Check the
// paths directly so a failed stat or a dangling link cannot look like an empty store.
Result<bool> checked_storage_exists(const std::filesystem::path& path) {
  auto dir = verify_private_permissions(path.parent_path(), true);
  if (!dir) {
    if (dir.error().code == ErrorCode::FileNotFound) return false;
    return keystore_error(dir.error());
  }
  auto file = verify_private_permissions(path, false);
  if (!file) {
    if (file.error().code == ErrorCode::FileNotFound) return false;
    return keystore_error(file.error());
  }
  return true;
}

Result<std::string> generate_random_key_id() {
  std::array<std::uint8_t, 6> rnd{};
  if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
    return Error{ErrorLayer::KeyStore, ErrorCode::CryptoError,
                 "RAND_bytes failed generating key_id"};
  }
  return "k_" + bytes_to_hex(rnd);
}

std::string lower_hex(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (std::size_t i = 0; i < sv.size(); ++i) {
    const char c = sv[i];
    out[i] = (c >= 'A' && c <= 'F') ? static_cast<char>(c - 'A' + 'a') : c;
  }
  return out;
}

}  // namespace

KeyStore::KeyStore(std::filesystem::path config_dir)
    : config_dir_(std::move(config_dir)) {}

std::filesystem::path KeyStore::storage_path() const {
#ifdef _WIN32
  return config_dir_ / "keys.bin";
#else
  return config_dir_ / "keys.json";
#endif
}

Result<void> KeyStore::check_permissions() const {
  auto checked = checked_storage_exists(storage_path());
  if (!checked) return checked.error();
  return Result<void>::success();
}

Result<JsonValue> KeyStore::load_key_array(const std::filesystem::path& path) const {
  auto checked = checked_storage_exists(path);
  if (!checked) return checked.error();
  if (!checked.value()) {
    return JsonValue::make_array();
  }

  auto raw_res = read_shared_file_all(path, nullptr);
  if (!raw_res.ok()) {
    return Error{ErrorLayer::KeyStore, raw_res.error().code, "Failed to read keystore file"};
  }
  auto& raw_bytes = raw_res.value();

  SecureBuffer json_buf;
#ifdef _WIN32
  if (raw_bytes.size() <= sizeof(kDpapiMagic) ||
      std::memcmp(raw_bytes.data(), kDpapiMagic, sizeof(kDpapiMagic)) != 0) {
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                 "Invalid Windows DPAPI keystore header"};
  }
  auto unprot_res = dpapi_unprotect(
      Span<const std::uint8_t>(raw_bytes).subspan(sizeof(kDpapiMagic)));
  if (!unprot_res.ok()) {
    return unprot_res.error();
  }
  json_buf = std::move(unprot_res.value());
#else
  json_buf = SecureBuffer(raw_bytes.data(), raw_bytes.size());
  if (!raw_bytes.empty()) {
    secure_zero(raw_bytes.data(), raw_bytes.size());
  }
#endif

  auto parsed_res = parse_json(json_buf.as_string_view(), 0, /*strict_integers=*/true);
  json_buf.clear();
  if (!parsed_res.ok()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                 "Corrupted keystore JSON: " + parsed_res.error().message};
  }

  const JsonValue& root = parsed_res.value();
  if (!root.is_object()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                 "Keystore root must be a JSON object"};
  }
  const JsonValue* version_v = root.get("version");
  if (version_v == nullptr || !version_v->is_int() || version_v->as_int() != 1) {
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                 "Unsupported keystore schema version"};
  }
  const JsonValue* keys_v = root.get("keys");
  if (keys_v == nullptr || !keys_v->is_array()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                 "Keystore missing 'keys' array"};
  }

  return *keys_v;
}

Result<void> KeyStore::save_key_array(const std::filesystem::path& path, JsonValue keys_arr) const {
  auto dir_res = ensure_private_dir(config_dir_, false);
  if (!dir_res.ok()) {
    return keystore_error(dir_res.error());
  }
  auto perm_res = checked_storage_exists(path);
  if (!perm_res.ok()) {
    return perm_res.error();
  }

  JsonValue root = JsonValue::make_object();
  root.set("version", JsonValue::make_int(1));

  root.set("keys", std::move(keys_arr));

  std::string serialized = serialize_json(root, true, /*preallocate=*/true);

#ifdef _WIN32
  auto prot_res = dpapi_protect(Span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(serialized.data()), serialized.size()));
  secure_zero_string(serialized);
  if (!prot_res.ok()) {
    return prot_res.error();
  }
  std::vector<std::uint8_t> file_bytes;
  file_bytes.reserve(sizeof(kDpapiMagic) + prot_res.value().size());
  file_bytes.insert(file_bytes.end(), kDpapiMagic, kDpapiMagic + sizeof(kDpapiMagic));
  file_bytes.insert(file_bytes.end(), prot_res.value().begin(), prot_res.value().end());
  auto write_res = write_private_file_atomic(path, file_bytes);
#else
  auto write_res = write_private_file_atomic(
      path,
      Span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(serialized.data()), serialized.size()));
  secure_zero_string(serialized);
#endif
  if (!write_res) return keystore_error(write_res.error());
  return Result<void>::success();
}

Result<std::vector<KeyStore::StoredEntry>> KeyStore::load_entries() const {
  auto keys = load_key_array(storage_path());
  if (!keys) return keys.error();
  std::vector<StoredEntry> entries;
  for (const auto& item : keys.value().as_array()) {
    if (!item.is_object()) {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                   "Invalid key entry in keystore"};
    }
    const JsonValue* id_v = item.get("key_id");
    const JsonValue* form_v = item.get("form");
    const JsonValue* bindings_v = item.get("bindings");
    if (id_v == nullptr || !id_v->is_string() || id_v->as_string().empty() ||
        form_v == nullptr || !form_v->is_string() ||
        bindings_v == nullptr || !bindings_v->is_array()) {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                   "Key entry missing required fields"};
    }

    StoredEntry entry;
    entry.key_id = id_v->as_string();
    if (!parse_key_form(form_v->as_string(), entry.form)) {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                   "Invalid key form in keystore"};
    }
    if (const JsonValue* kind_v = item.get("kind"); kind_v != nullptr && kind_v->is_string()) {
      entry.kind = kind_v->as_string();
    }
    if (const JsonValue* ts_v = item.get("created_at"); ts_v != nullptr && ts_v->is_string()) {
      entry.created_at = ts_v->as_string();
    }
    if (const JsonValue* src_v = item.get("source"); src_v != nullptr && src_v->is_string()) {
      entry.source = src_v->as_string();
    }

    for (const auto& b_node : bindings_v->as_array()) {
      if (!b_node.is_object()) {
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                     "Invalid salt binding in keystore"};
      }
      const JsonValue* salt_v = b_node.get("salt_hex");
      const JsonValue* key_v = b_node.get("derived_enc_key");
      if (salt_v == nullptr || !salt_v->is_string() || salt_v->as_string().size() != 32 ||
          key_v == nullptr || !key_v->is_string() || key_v->as_string().size() != 64) {
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                     "Malformed salt_hex or derived_enc_key in keystore"};
      }
      std::vector<std::uint8_t> salt_bytes;
      std::vector<std::uint8_t> key_bytes;
      if (!hex_to_bytes(salt_v->as_string(), salt_bytes) ||
          !hex_to_bytes(key_v->as_string(), key_bytes) ||
          key_bytes.size() != CipherParams::kKeySize) {
        if (!key_bytes.empty()) secure_zero(key_bytes.data(), key_bytes.size());
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                     "Invalid hex encoding in keystore binding"};
      }

      SaltBinding binding;
      binding.salt_hex = lower_hex(salt_v->as_string());
      std::memcpy(binding.derived_enc_key.data(), key_bytes.data(), CipherParams::kKeySize);
      secure_zero(key_bytes.data(), key_bytes.size());
      entry.bindings.push_back(std::move(binding));
    }
    entries.push_back(std::move(entry));
  }

  return entries;
}

Result<void> KeyStore::save_entries(const std::vector<StoredEntry>& entries) const {
  JsonValue keys_arr = JsonValue::make_array();
  for (const auto& entry : entries) {
    JsonValue obj = JsonValue::make_object();
    obj.set("key_id", JsonValue::make_string(entry.key_id));
    obj.set("kind", JsonValue::make_string(entry.kind));
    obj.set("form", JsonValue::make_string(key_form_name(entry.form)));
    obj.set("created_at", JsonValue::make_string(entry.created_at));
    obj.set("source", JsonValue::make_string(entry.source));

    JsonValue salt_list = JsonValue::make_array();
    JsonValue bindings_arr = JsonValue::make_array();
    for (const auto& b : entry.bindings) {
      salt_list.push(JsonValue::make_string(b.salt_hex));
      JsonValue b_obj = JsonValue::make_object();
      b_obj.set("salt_hex", JsonValue::make_string(b.salt_hex));
      std::string enc_hex = bytes_to_hex(b.derived_enc_key);
      b_obj.set("derived_enc_key", JsonValue::make_string(std::move(enc_hex)));
      bindings_arr.push(std::move(b_obj));
    }
    obj.set("salt_hex", std::move(salt_list));
    obj.set("bindings", std::move(bindings_arr));
    keys_arr.push(std::move(obj));
  }
  return save_key_array(storage_path(), std::move(keys_arr));
}

Result<std::string> KeyStore::upsert_bindings(
    std::vector<StoredEntry>& entries, const std::string& kind,
    KeyForm form, std::vector<SaltBinding>& new_bindings) {
  // Check if an existing entry of the same form already holds any identical (salt, enc_key).
  StoredEntry* target_entry = nullptr;
  for (auto& existing : entries) {
    if (existing.form != form || existing.kind != kind) continue;
    for (const auto& eb : existing.bindings) {
      for (const auto& nb : new_bindings) {
        if (eb.salt_hex == nb.salt_hex &&
            CRYPTO_memcmp(eb.derived_enc_key.data(),
                          nb.derived_enc_key.data(),
                          CipherParams::kKeySize) == 0) {
          target_entry = &existing;
          break;
        }
      }
      if (target_entry != nullptr) break;
    }
    if (target_entry != nullptr) break;
  }

  if (target_entry == nullptr) {
    auto id_res = generate_random_key_id();
    if (!id_res.ok()) {
      return id_res.error();
    }
    StoredEntry fresh;
    fresh.key_id = std::move(id_res.value());
    fresh.kind = kind.empty() ? "db" : kind;
    fresh.form = form;
    fresh.created_at = current_utc_iso8601();
    fresh.source = "imported";
    fresh.bindings = std::move(new_bindings);
    entries.push_back(std::move(fresh));
    target_entry = &entries.back();
  } else {
    for (auto& nb : new_bindings) {
      auto it = std::find_if(
          target_entry->bindings.begin(), target_entry->bindings.end(),
          [&](const SaltBinding& b) { return b.salt_hex == nb.salt_hex; });
      if (it == target_entry->bindings.end()) {
        target_entry->bindings.push_back(std::move(nb));
      } else {
        it->derived_enc_key = nb.derived_enc_key;
      }
    }
  }

  return target_entry->key_id;
}

namespace {

std::string report_path(std::string_view path) {
  // Object names are untrusted too. Never echo a hex key or salt embedded in a path.
  std::size_t digits = 0;
  for (char c : path) {
    digits = hex_nibble(c) < 0 ? 0 : digits + 1;
    if (digits >= 32) return "<redacted>";
  }
  return std::string(path);
}

bool same_wxkit_key(const WxkitKey& a, const WxkitKey& b) {
  return a.form == b.form &&
         CRYPTO_memcmp(a.secret.data(), b.secret.data(), CipherParams::kKeySize) == 0;
}

Result<DerivedKey> derive_wxkit_key(const WxkitKey& item) {
  if (*item.form == KeyForm::Passphrase) {
    return derive_key_from_passphrase(item.secret.span(), item.salt);
  }
  std::array<std::uint8_t, CipherParams::kKeySize> raw{};
  std::memcpy(raw.data(), item.secret.data(), raw.size());
  auto result = derive_key_from_raw(raw, item.salt);
  secure_zero(raw.data(), raw.size());
  return result;
}

}  // namespace

Result<ImportReport> KeyStore::import_wxkit(
    const WxkitExport& batch, const std::vector<SourceDb>* sources) {
  auto loaded = load_entries();
  if (!loaded) return loaded.error();
  auto& entries = loaded.value();

  struct Group {
    const WxkitKey* key;
    std::vector<SaltBinding> bindings;
    std::vector<std::string> paths;
  };
  std::vector<Group> groups;
  struct Accepted {
    const WxkitKey* key;
    DerivedKey derived;
  };
  std::map<std::string, Accepted> accepted;
  ImportReport report;
  for (const auto& item : batch.keys) {
    auto& result = report.results.emplace_back();
    result.relative_path = report_path(item.relative_path);
    result.mode = item.form ? key_form_name(*item.form) : "unknown";
    result.status = "failed";
    if (!item.error.empty() || !item.form || item.secret.size() != CipherParams::kKeySize) {
      result.reason = item.error.empty() ? "Invalid key entry" : item.error;
      continue;
    }

    std::vector<std::uint8_t> page;
    if (sources) {
      const auto db = std::find_if(sources->begin(), sources->end(),
          [&](const SourceDb& s) { return s.relative_path == item.relative_path; });
      if (db == sources->end()) {
        result.reason = "Database not found under --root";
        continue;
      }
      auto read = read_shared_file_prefix(db->path, CipherParams::kPageSize);
      if (!read || read.value().size() != CipherParams::kPageSize) {
        result.reason = "Cannot read full Page 1";
        continue;
      }
      page = std::move(read.value());
      auto salt = PageCodec::extract_salt(page);
      if (!salt || salt.value() != item.salt) {
        result.reason = "Page 1 salt mismatch";
        continue;
      }
    }

    const auto salt_hex = bytes_to_hex(item.salt);
    const auto previous = accepted.find(salt_hex);
    const bool duplicate = previous != accepted.end() && same_wxkit_key(*previous->second.key, item);
    // Reuse the expensive derivation, but check each database independently.
    auto derived = duplicate ? Result<DerivedKey>(previous->second.derived) : derive_wxkit_key(item);
    if (!derived) {
      result.reason = "Key derivation failed";
      continue;
    }
    if (sources && !PageCodec::verify_page_hmac(1, page, derived.value())) {
      result.reason = "Page 1 HMAC failed";
      continue;
    }
    if (previous != accepted.end() && !duplicate) {
      result.reason = "Conflicting keys for one salt";
      continue;
    }

    bool stored = false;
    if (!duplicate) {
      // Never displace a stored key on the strength of an import file.
      bool conflict = false;
      for (const auto& entry : entries) {
        for (const auto& b : entry.bindings) {
          if (b.salt_hex != salt_hex) continue;
          if (entry.form != *item.form ||
              CRYPTO_memcmp(b.derived_enc_key.data(), derived.value().enc_key.data(),
                            CipherParams::kKeySize) != 0) {
            conflict = true;
          }
          stored = true;
        }
      }
      if (conflict) {
        result.reason = "Conflicting key already stored for this salt";
        continue;
      }
      // Keep matching old bindings in the group so a later salt joins the same key ID.
      auto group = std::find_if(groups.begin(), groups.end(), [&](const Group& g) {
        return same_wxkit_key(*g.key, item);
      });
      if (group == groups.end()) {
        groups.push_back(Group{&item, {}, {}});
        group = groups.end() - 1;
      }
      auto& binding = group->bindings.emplace_back();
      binding.salt_hex = salt_hex;
      binding.derived_enc_key = derived.value().enc_key;
      accepted.emplace(salt_hex, Accepted{&item, std::move(derived.value())});
      if (!stored) group->paths.push_back(result.relative_path);
    }
    if (duplicate || stored) {
      result.status = "skipped";
      result.reason = sources ? "Duplicate binding, Page 1 HMAC verified"
                              : "Duplicate binding, unverified";
    } else {
      result.status = sources ? "verified" : "unverified";
      result.reason = sources ? "Page 1 HMAC verified" : "No --root supplied";
    }
  }

  for (auto& group : groups) {
    if (group.paths.empty()) continue;
    auto id = upsert_bindings(entries, "db", *group.key->form, group.bindings);
    if (!id) return id.error();
    report.imported_keys.push_back(
        {std::move(id.value()), *group.key->form, std::move(group.paths)});
  }
  if (!report.imported_keys.empty()) {
    auto saved = save_entries(entries);
    if (!saved) return saved.error();
  }
  return report;
}

Result<ImportReport> KeyStore::import_from_provider(
    KeyProvider& provider,
    const std::vector<SourceDb>& target_dbs) {
  auto mats_res = provider.acquire();
  if (!mats_res.ok()) {
    return mats_res.error();
  }
  if (const auto* batch = std::get_if<WxkitExport>(&mats_res.value())) {
    return import_wxkit(*batch, &target_dbs);
  }
  return import_materials(std::get<std::vector<KeyMaterial>>(mats_res.value()), target_dbs);
}

Result<ImportReport> KeyStore::import_materials(
    const std::vector<KeyMaterial>& materials,
    const std::vector<SourceDb>& target_dbs) {
  if (materials.empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput,
                 "No key material provided for import"};
  }
  if (target_dbs.empty()) {
    return Error{ErrorLayer::Discovery, ErrorCode::NoAccount,
                 "No target databases available to verify imported key"};
  }

  auto entries_res = load_entries();
  if (!entries_res.ok()) {
    return entries_res.error();
  }
  std::vector<StoredEntry> entries = std::move(entries_res.value());

  struct DbPage1 {
    const SourceDb* db = nullptr;
    std::vector<std::uint8_t> page1;
    std::array<std::uint8_t, CipherParams::kSaltSize> salt{};
    std::string salt_hex;
  };
  std::vector<DbPage1> readable_dbs;
  std::set<std::string> unmatched_set;
  std::set<std::string> matched_set;

  for (const auto& db : target_dbs) {
    unmatched_set.insert(db.relative_path);
    auto p1_res = read_shared_file_prefix(db.path, CipherParams::kPageSize, nullptr);
    if (!p1_res.ok() || p1_res.value().size() != CipherParams::kPageSize) {
      continue;
    }
    auto salt_res = PageCodec::extract_salt(p1_res.value());
    if (!salt_res.ok()) {
      continue;
    }
    DbPage1 item;
    item.db = &db;
    item.page1 = std::move(p1_res.value());
    item.salt = salt_res.value();
    item.salt_hex = bytes_to_hex(item.salt);
    readable_dbs.push_back(std::move(item));
  }

  if (readable_dbs.empty()) {
    return Error{ErrorLayer::Engine, ErrorCode::IoError,
                 "None of the target databases could be read (4096-byte Page 1 required)"};
  }

  ImportReport report;

  for (const auto& mat : materials) {
    if (mat.secret.empty()) {
      continue;
    }
    const std::string hint_salt = lower_hex(mat.hint_salt_hex);

    // Cache 256,000-round passphrase derivation by salt_hex within this KeyMaterial.
    std::map<std::string, DerivedKey> pass_cache;

    std::vector<SaltBinding> raw_bindings;
    std::vector<std::string> raw_matched_dbs;
    std::vector<SaltBinding> pass_bindings;
    std::vector<std::string> pass_matched_dbs;

    for (const auto& item : readable_dbs) {
      if (!hint_salt.empty() && hint_salt != item.salt_hex) {
        continue;
      }

      bool raw_ok = false;
      DerivedKey raw_dk;
      std::array<std::uint8_t, CipherParams::kKeySize> parsed_raw{};
      if (try_parse_raw_enc_key(mat.secret.span(), parsed_raw, &item.salt, false)) {
        auto d = derive_key_from_raw(parsed_raw, item.salt);
        secure_zero(parsed_raw.data(), parsed_raw.size());
        if (d.ok() && PageCodec::verify_page_hmac(1, item.page1, d.value()).ok()) {
          raw_ok = true;
          raw_dk = std::move(d.value());
        }
      } else {
        secure_zero(parsed_raw.data(), parsed_raw.size());
      }

      bool pass_ok = false;
      DerivedKey* pass_dk_ptr = nullptr;
      auto cache_it = pass_cache.find(item.salt_hex);
      if (cache_it == pass_cache.end()) {
        auto d = derive_key_from_passphrase(mat.secret.span(), item.salt);
        if (d.ok()) {
          cache_it = pass_cache.emplace(item.salt_hex, std::move(d.value())).first;
        }
      }
      if (cache_it != pass_cache.end()) {
        if (PageCodec::verify_page_hmac(1, item.page1, cache_it->second).ok()) {
          pass_ok = true;
          pass_dk_ptr = &cache_it->second;
        }
      }

      if (raw_ok && pass_ok) {
        return Error{ErrorLayer::KeyStore, ErrorCode::AmbiguousForm,
                     "Imported key material matched Page 1 HMAC as both raw and passphrase"};
      }

      if (raw_ok) {
        raw_matched_dbs.push_back(item.db->relative_path);
        const bool exists_salt = std::any_of(
            raw_bindings.begin(), raw_bindings.end(),
            [&](const SaltBinding& b) { return b.salt_hex == item.salt_hex; });
        if (!exists_salt) {
          SaltBinding b;
          b.salt_hex = item.salt_hex;
          b.derived_enc_key = raw_dk.enc_key;
          raw_bindings.push_back(std::move(b));
        }
      } else if (pass_ok && pass_dk_ptr != nullptr) {
        pass_matched_dbs.push_back(item.db->relative_path);
        const bool exists_salt = std::any_of(
            pass_bindings.begin(), pass_bindings.end(),
            [&](const SaltBinding& b) { return b.salt_hex == item.salt_hex; });
        if (!exists_salt) {
          SaltBinding b;
          b.salt_hex = item.salt_hex;
          b.derived_enc_key = pass_dk_ptr->enc_key;
          pass_bindings.push_back(std::move(b));
        }
      }
    }

    const auto upsert_form_group = [&](KeyForm form,
                                       std::vector<SaltBinding>& new_bindings,
                                       const std::vector<std::string>& dbs) -> Result<void> {
      if (new_bindings.empty()) {
        return Result<void>::success();
      }
      auto id = upsert_bindings(entries, mat.kind, form, new_bindings);
      if (!id) return id.error();

      for (const auto& rel : dbs) {
        matched_set.insert(rel);
        unmatched_set.erase(rel);
      }
      ImportedKeySummary summary;
      summary.key_id = std::move(id.value());
      summary.form = form;
      summary.matched_dbs = dbs;
      report.imported_keys.push_back(std::move(summary));
      return Result<void>::success();
    };

    auto r1 = upsert_form_group(KeyForm::Raw, raw_bindings, raw_matched_dbs);
    if (!r1.ok()) return r1.error();
    auto r2 = upsert_form_group(KeyForm::Passphrase, pass_bindings, pass_matched_dbs);
    if (!r2.ok()) return r2.error();
  }

  if (report.imported_keys.empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::NoMatch,
                 "Key material did not match any target database Page 1 HMAC"};
  }

  auto save_res = save_entries(entries);
  if (!save_res.ok()) {
    return save_res.error();
  }

  report.matched_dbs.assign(matched_set.begin(), matched_set.end());
  report.unmatched_dbs.assign(unmatched_set.begin(), unmatched_set.end());
  return report;
}

Result<DerivedKey> KeyStore::resolve(
    const std::array<std::uint8_t, CipherParams::kSaltSize>& salt,
    std::string* out_key_id,
    KeyForm* out_form) const {
  auto entries_res = load_entries();
  if (!entries_res.ok()) {
    return entries_res.error();
  }
  const std::string target_salt_hex = bytes_to_hex(salt);

  for (const auto& entry : entries_res.value()) {
    for (const auto& b : entry.bindings) {
      if (b.salt_hex == target_salt_hex) {
        auto dk_res = derive_key_from_raw(b.derived_enc_key, salt);
        if (!dk_res.ok()) {
          return dk_res.error();
        }
        if (out_key_id != nullptr) {
          *out_key_id = entry.key_id;
        }
        if (out_form != nullptr) {
          *out_form = entry.form;
        }
        return dk_res;
      }
    }
  }

  return Error{ErrorLayer::KeyStore, ErrorCode::KeyNotFound,
               "No stored key matches database salt"};
}

Result<std::vector<KeySummary>> KeyStore::list() const {
  auto entries_res = load_entries();
  if (!entries_res.ok()) {
    return entries_res.error();
  }
  std::vector<KeySummary> summaries;
  summaries.reserve(entries_res.value().size());
  for (const auto& e : entries_res.value()) {
    KeySummary s;
    s.key_id = e.key_id;
    s.kind = e.kind;
    s.form = e.form;
    s.matched_salts = e.bindings.size();
    s.created_at = e.created_at;
    s.source = e.source;
    summaries.push_back(std::move(s));
  }
  return summaries;
}

Result<VerifyReport> KeyStore::verify(const std::vector<SourceDb>& target_dbs) const {
  auto entries_res = load_entries();
  if (!entries_res.ok()) {
    return entries_res.error();
  }
  const auto& entries = entries_res.value();

  VerifyReport report;
  report.total_dbs = static_cast<std::uint32_t>(target_dbs.size());

  for (const auto& db : target_dbs) {
    DbVerifyItem item;
    item.relative_path = db.relative_path;
    item.kind = db.kind;

    auto p1_res = read_shared_file_prefix(db.path, CipherParams::kPageSize, nullptr);
    if (!p1_res.ok() || p1_res.value().size() != CipherParams::kPageSize) {
      item.status = DbVerifyStatus::Unreadable;
      item.detail = p1_res.ok() ? "Database smaller than 4096 bytes" : p1_res.error().message;
      ++report.unreadable_dbs;
      report.items.push_back(std::move(item));
      continue;
    }

    auto salt_res = PageCodec::extract_salt(p1_res.value());
    if (!salt_res.ok()) {
      item.status = DbVerifyStatus::Unreadable;
      item.detail = salt_res.error().message;
      ++report.unreadable_dbs;
      report.items.push_back(std::move(item));
      continue;
    }
    const auto& salt = salt_res.value();
    const std::string salt_hex = bytes_to_hex(salt);

    bool found_salt = false;
    bool hmac_ok = false;
    for (const auto& entry : entries) {
      for (const auto& b : entry.bindings) {
        if (b.salt_hex == salt_hex) {
          found_salt = true;
          auto dk = derive_key_from_raw(b.derived_enc_key, salt);
          if (dk.ok() && PageCodec::verify_page_hmac(1, p1_res.value(), dk.value()).ok()) {
            hmac_ok = true;
            item.key_id = entry.key_id;
            item.key_form = key_form_name(entry.form);
            break;
          }
        }
      }
      if (hmac_ok) break;
    }

    if (hmac_ok) {
      item.status = DbVerifyStatus::Matched;
      item.detail = "Page 1 HMAC verified";
      ++report.matched_dbs;
    } else if (found_salt) {
      item.status = DbVerifyStatus::HmacFailed;
      item.detail = "Stored key for salt failed Page 1 HMAC";
      ++report.hmac_failed_dbs;
    } else {
      item.status = DbVerifyStatus::MissingKey;
      item.detail = "No key registered for database salt";
      ++report.missing_key_dbs;
    }
    report.items.push_back(std::move(item));
  }

  return report;
}

Result<void> KeyStore::remove(std::string_view key_id) {
  if (key_id.empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidArgument,
                 "key_id must not be empty"};
  }
  auto entries_res = load_entries();
  if (!entries_res.ok()) {
    return entries_res.error();
  }
  auto& entries = entries_res.value();

  const auto it = std::remove_if(entries.begin(), entries.end(),
                                 [&](const StoredEntry& e) { return e.key_id == key_id; });
  if (it == entries.end()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::KeyNotFound,
                 "Key ID not found in keystore: " + std::string(key_id)};
  }
  entries.erase(it, entries.end());
  return save_entries(entries);
}

}  // namespace wxdt
