#include <sstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

#include "core/discovery.h"
#include "core/json_min.h"
#include "core/kdf.h"
#include "core/key_provider.h"
#include "core/keystore.h"
#include "core/page_codec.h"
#include "test_framework.h"
#include "test_helpers.h"

namespace wxdt::test {

namespace {

SourceDb write_encrypted_test_db(
    const std::filesystem::path& path,
    std::string rel_path,
    SourceDbKind kind,
    const DerivedKey& dk,
    const std::array<std::uint8_t, 16>& salt) {
  const auto p1 = make_synthetic_plain_page(1, 0x25u, 0, 1);
  const auto enc = encrypt_plain_db(p1, dk, salt, 0x17u);
  write_raw_file(path, enc);
  SourceDb s;
  s.kind = kind;
  s.path = path;
  s.relative_path = std::move(rel_path);
  s.has_wal = false;
  return s;
}

void test_import_discrimination_list_no_leak_verify_and_remove() {
  TempDir tmp("wxdt_ks_");
  const std::filesystem::path ks_dir = tmp.path() / "config_wxdt";
  const std::filesystem::path dbs_dir = tmp.path() / "dbs";

  // DB 1 & DB 2 have DIFFERENT salts, both encrypted with the same passphrase.
  const std::string pass_secret = "super-secret-passphrase-never-leak-778899";
  const auto salt1 = make_test_salt(0x10u);
  const auto salt2 = make_test_salt(0x40u);
  auto dk1 = derive_key_from_passphrase(pass_secret, salt1);
  auto dk2 = derive_key_from_passphrase(pass_secret, salt2);
  WXDT_CHECK(dk1.ok() && dk2.ok());

  // DB 3 is encrypted with an independent raw 32-byte enc_key.
  const auto salt3 = make_test_salt(0x70u);
  const auto raw3 = make_test_raw_key(0x90u);
  const std::string raw3_hex = bytes_to_hex(raw3);
  auto dk3 = derive_key_from_raw(raw3, salt3);
  WXDT_CHECK(dk3.ok());

  std::vector<SourceDb> dbs;
  dbs.push_back(write_encrypted_test_db(
      dbs_dir / "contact.db", "contact/contact.db", SourceDbKind::Contact, dk1.value(), salt1));
  dbs.push_back(write_encrypted_test_db(
      dbs_dir / "session.db", "session/session.db", SourceDbKind::Session, dk2.value(), salt2));
  dbs.push_back(write_encrypted_test_db(
      dbs_dir / "message_0.db", "message/message_0.db", SourceDbKind::Message, dk3.value(), salt3));

  KeyStore ks(ks_dir);

  // 1) Import passphrase from stream (stdin equivalent).
  std::istringstream pass_stream(pass_secret + "\n");
  ImportProvider stream_provider = ImportProvider::from_stream(pass_stream);
  auto imp1 = ks.import_from_provider(stream_provider, dbs);
  WXDT_CHECK(imp1.ok());
  WXDT_CHECK_EQ(imp1.value().imported_keys.size(), 1u);
  WXDT_CHECK_EQ(imp1.value().imported_keys[0].form, KeyForm::Passphrase);
  WXDT_CHECK_EQ(imp1.value().matched_dbs.size(), 2u);
  WXDT_CHECK_EQ(imp1.value().unmatched_dbs.size(), 1u);

  // 2) Import raw key from JSON file ("salt -> key" export format).
  const std::filesystem::path key_json_path = tmp.path() / "export.json";
  const std::string export_json =
      "{\"" + bytes_to_hex(salt3) + "\": \"" + raw3_hex + "\"}\n";
  write_raw_file(key_json_path,
                 Span<const std::uint8_t>(
                     reinterpret_cast<const std::uint8_t*>(export_json.data()),
                     export_json.size()));
  ImportProvider file_provider = ImportProvider::from_file(key_json_path);
  auto imp2 = ks.import_from_provider(file_provider, dbs);
  WXDT_CHECK(imp2.ok());
  WXDT_CHECK_EQ(imp2.value().imported_keys.size(), 1u);
  WXDT_CHECK_EQ(imp2.value().imported_keys[0].form, KeyForm::Raw);
  WXDT_CHECK_EQ(imp2.value().matched_dbs.size(), 1u);

  // 3) Verify all 3 DBs now match and resolve properly.
  auto vr = ks.verify(dbs);
  WXDT_CHECK(vr.ok());
  WXDT_CHECK(vr.value().all_matched());
  WXDT_CHECK_EQ(vr.value().matched_dbs, 3u);

  for (const auto& [s, expected_dk] :
       std::vector<std::pair<std::array<std::uint8_t, 16>, DerivedKey>>{
           {salt1, dk1.value()}, {salt2, dk2.value()}, {salt3, dk3.value()}}) {
    auto resolved = ks.resolve(s);
    WXDT_CHECK(resolved.ok());
    WXDT_CHECK(resolved.value().enc_key == expected_dk.enc_key);
    WXDT_CHECK(resolved.value().mac_key == expected_dk.mac_key);
  }

  // 4) list() must NOT leak passphrase, derived enc_key hex, mac_key hex, or salt hex!
  auto list_res = ks.list();
  WXDT_CHECK(list_res.ok());
  WXDT_CHECK_EQ(list_res.value().size(), 2u);

  JsonValue arr = JsonValue::make_array();
  for (const auto& item : list_res.value()) {
    JsonValue o = JsonValue::make_object();
    o.set("key_id", JsonValue::make_string(item.key_id));
    o.set("form", JsonValue::make_string(key_form_name(item.form)));
    o.set("salts", JsonValue::make_int(static_cast<std::int64_t>(item.matched_salts)));
    arr.push(std::move(o));
  }
  const std::string list_dump = serialize_json(arr, true);
  WXDT_CHECK(list_dump.find(pass_secret) == std::string::npos);
  WXDT_CHECK(list_dump.find(raw3_hex) == std::string::npos);
  WXDT_CHECK(list_dump.find(bytes_to_hex(dk1.value().enc_key)) == std::string::npos);
  WXDT_CHECK(list_dump.find(bytes_to_hex(dk1.value().mac_key)) == std::string::npos);
  WXDT_CHECK(list_dump.find(bytes_to_hex(salt1)) == std::string::npos);

  // Also confirm raw keys.json on disk never saved the raw passphrase.
  auto raw_store = read_shared_file_all(ks.storage_path());
  WXDT_CHECK(raw_store.ok());
  const std::string raw_store_str(
      reinterpret_cast<const char*>(raw_store.value().data()), raw_store.value().size());
  WXDT_CHECK(raw_store_str.find(pass_secret) == std::string::npos);

  // 5) remove() removes the raw key entry; DB 3 becomes MissingKey, unknown key_id -> KeyNotFound.
  const std::string raw_key_id = imp2.value().imported_keys[0].key_id;
  WXDT_CHECK(ks.remove(raw_key_id).ok());
  auto rm_again = ks.remove(raw_key_id);
  WXDT_CHECK(!rm_again.ok());
  WXDT_CHECK_EQ(rm_again.error().code, ErrorCode::KeyNotFound);

  auto res_removed = ks.resolve(salt3);
  WXDT_CHECK(!res_removed.ok());
  WXDT_CHECK_EQ(res_removed.error().code, ErrorCode::KeyNotFound);

  auto vr_after = ks.verify(dbs);
  WXDT_CHECK(vr_after.ok());
  WXDT_CHECK_EQ(vr_after.value().matched_dbs, 2u);
  WXDT_CHECK_EQ(vr_after.value().missing_key_dbs, 1u);
}

void test_overly_permissive_permissions_rejected_on_linux() {
#ifdef _WIN32
  WXDT_SKIP_TEST("POSIX 0600/0700 chmod test applies to Linux only");
#else
  TempDir tmp("wxdt_ks_perm_");
  const std::filesystem::path ks_dir = tmp.path() / "wxdt_cfg";
  const auto salt = make_test_salt(0x55u);
  const auto raw_key = make_test_raw_key(0x66u);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  std::vector<SourceDb> dbs;
  dbs.push_back(write_encrypted_test_db(
      tmp.path() / "c.db", "contact/contact.db", SourceDbKind::Contact, dk.value(), salt));

  KeyStore ks(ks_dir);
  std::istringstream in(bytes_to_hex(raw_key));
  ImportProvider prov = ImportProvider::from_stream(in);
  WXDT_CHECK(ks.import_from_provider(prov, dbs).ok());

  // Verify initial modes are 0700 on directory and 0600 on keys.json.
  struct stat st {};
  WXDT_CHECK_EQ(::lstat(ks_dir.c_str(), &st), 0);
  WXDT_CHECK_EQ(st.st_mode & 0777, 0700u);
  WXDT_CHECK_EQ(::lstat(ks.storage_path().c_str(), &st), 0);
  WXDT_CHECK_EQ(st.st_mode & 0777, 0600u);

  // Loosen file permissions to 0644 -> must be rejected with InsecurePermissions!
  WXDT_CHECK_EQ(::chmod(ks.storage_path().c_str(), 0644), 0);
  auto list_bad_file = ks.list();
  WXDT_CHECK(!list_bad_file.ok());
  WXDT_CHECK_EQ(list_bad_file.error().code, ErrorCode::InsecurePermissions);
  auto res_bad_file = ks.resolve(salt);
  WXDT_CHECK(!res_bad_file.ok());
  WXDT_CHECK_EQ(res_bad_file.error().code, ErrorCode::InsecurePermissions);

  // Restore file to 0600, loosen directory to 0755 -> must also be rejected!
  WXDT_CHECK_EQ(::chmod(ks.storage_path().c_str(), 0600), 0);
  WXDT_CHECK_EQ(::chmod(ks_dir.c_str(), 0755), 0);
  auto list_bad_dir = ks.list();
  WXDT_CHECK(!list_bad_dir.ok());
  WXDT_CHECK_EQ(list_bad_dir.error().code, ErrorCode::InsecurePermissions);

  // Restore directory to 0700 -> works again.
  WXDT_CHECK_EQ(::chmod(ks_dir.c_str(), 0700), 0);
  WXDT_CHECK(ks.list().ok());
#endif
}

}  // namespace

void register_keystore_tests() {
  register_test("keystore", "import_discrimination_list_no_leak_verify_remove",
                test_import_discrimination_list_no_leak_verify_and_remove);
  register_test("keystore", "overly_permissive_permissions_rejected_linux",
                test_overly_permissive_permissions_rejected_on_linux);
}

}  // namespace wxdt::test
