#include <sstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

#include "cli_helpers.h"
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

JsonValue wxkit_item(std::string key, std::string salt, std::string mode = "raw") {
  auto row = JsonValue::make_object();
  row.set("key_hex", JsonValue::make_string(std::move(key)));
  row.set("salt_hex", JsonValue::make_string(std::move(salt)));
  row.set("mode", JsonValue::make_string(std::move(mode)));
  row.set("verified_at", JsonValue::make_int(1234567890));
  return row;
}

std::string wxkit_export(JsonValue keys) {
  auto root = JsonValue::make_object();
  root.set("version", JsonValue::make_int(1));
  root.set("wxid", JsonValue::make_string("wxid_test"));
  root.set("updated_at", JsonValue::make_int(1234567890));
  root.set("keys", std::move(keys));
  return "\xef\xbb\xbf \n" + serialize_json(root);
}

void write_input(const std::filesystem::path& path, const std::string& input) {
  write_raw_file(path, {reinterpret_cast<const std::uint8_t*>(input.data()), input.size()});
}

JsonValue check_report(const CmdResult& cmd, int code, int imported, int failed, int skipped) {
  WXDT_CHECK_EQ(cmd.exit_code, code);
  auto parsed = parse_json(cmd.output);
  WXDT_CHECK(parsed);
  const auto& root = parsed.value();
  WXDT_CHECK(root.get("imported") && root.get("imported")->as_int() == imported);
  WXDT_CHECK(root.get("failed") && root.get("failed")->as_int() == failed);
  WXDT_CHECK(root.get("skipped") && root.get("skipped")->as_int() == skipped);
  const auto* rows = root.get("results");
  WXDT_CHECK(rows && rows->is_array());
  WXDT_CHECK_EQ(rows->as_array().size(), static_cast<std::size_t>(imported + failed + skipped));
  for (const auto& row : rows->as_array()) {
    for (const auto* field : {"rel_path", "mode", "status", "reason"}) {
      WXDT_CHECK(row.get(field) && !row.get(field)->as_string().empty());
    }
  }
  return *rows;
}

void test_wxkit_page_verification() {
  TempDir tmp("wxdt_wxkit_");
  const auto root = tmp.path() / "xwechat_files";
  const auto storage = root / "wxid_test" / "db_storage";
  const auto file = tmp.path() / "keys.json";
  KeyStore store(tmp.path() / "store");
  const auto pass = make_test_raw_key(0xf9u);  // Includes a NUL byte.
  const auto raw = make_test_raw_key(0x13u);
  const auto s1 = make_test_salt(0x11u), s2 = make_test_salt(0x22u);
  const auto s3 = make_test_salt(0x33u), s4 = make_test_salt(0x44u);
  auto dk1 = derive_key_from_passphrase(pass, s1);
  auto dk2 = derive_key_from_passphrase(pass, s2);
  auto dk3 = derive_key_from_raw(raw, s3);
  auto dk4 = derive_key_from_raw(raw, s4);
  WXDT_CHECK(dk1 && dk2 && dk3 && dk4);
  const auto make_db = [&](const std::string& rel, const DerivedKey& key, const auto& salt) {
    return write_encrypted_test_db(storage / rel, rel, SourceDbKind::Other, key, salt);
  };
  const auto db1 = make_db("message/message_0.db", dk1.value(), s1);
  const auto db2 = make_db("message/message_1.db", dk2.value(), s2);
  const auto db3 = make_db("contact/contact.db", dk3.value(), s3);
  const auto copy = make_db("session/copy.db", dk3.value(), s3);
  const auto bad = make_db("session/bad.db", dk4.value(), s4);
  const auto corrupt = make_db("session/corrupt.db", dk3.value(), s3);
  auto bytes = read_shared_file_all(corrupt.path);
  WXDT_CHECK(bytes);
  bytes.value().back() ^= 1;
  write_raw_file(corrupt.path, bytes.value());

  const auto pass_hex = bytes_to_hex(pass), raw_hex = bytes_to_hex(raw);
  const auto run = [&](const JsonValue& keys, const std::filesystem::path& base) {
    write_input(file, wxkit_export(keys));
    auto cmd = run_wxdt_cli({"key", "import", "--from-file", path_to_utf8(file),
                             "--root", path_to_utf8(base), "--keystore",
                             path_to_utf8(store.config_dir()), "--json"}, tmp.path() / "log");
    for (const auto& secret : {pass_hex, raw_hex, bytes_to_hex(dk1.value().enc_key),
                               bytes_to_hex(s1), bytes_to_hex(s2), bytes_to_hex(s3),
                               bytes_to_hex(s4), std::string("wxid_test")}) {
      WXDT_CHECK(cmd.output.find(secret) == std::string::npos);
    }
    return cmd;
  };

  auto invalid = JsonValue::make_object();
  invalid.set(bad.relative_path, wxkit_item(pass_hex, bytes_to_hex(s4)));
  invalid.set(db3.relative_path, wxkit_item(raw_hex, bytes_to_hex(s1)));
  invalid.set("message/absent.db", wxkit_item(raw_hex, bytes_to_hex(s3)));
  invalid.set(db1.relative_path, wxkit_item(pass_hex, bytes_to_hex(s1), "raw"));
  const auto failures = check_report(run(invalid, root), 3, 0, 4, 0);
  WXDT_CHECK(failures.as_array()[0].get("reason")->as_string().find("HMAC") != std::string::npos);
  WXDT_CHECK(!std::filesystem::exists(store.storage_path()));

  auto valid = JsonValue::make_object();
  valid.set(bad.relative_path, wxkit_item(raw_hex, bytes_to_hex(s4)));
  check_report(run(valid, root), 0, 1, 0, 0);
  auto stored = store.list();
  WXDT_CHECK(stored && stored.value().size() == 1);
  WXDT_CHECK(store.remove(stored.value().front().key_id));

  auto keys = JsonValue::make_object();
  keys.set(db1.relative_path, wxkit_item(pass_hex, bytes_to_hex(s1), "passphrase"));
  keys.set(bad.relative_path, wxkit_item(pass_hex, bytes_to_hex(s4)));
  keys.set(db3.relative_path, wxkit_item(raw_hex, bytes_to_hex(s3)));
  keys.set(copy.relative_path, wxkit_item(raw_hex, bytes_to_hex(s3)));
  keys.set(corrupt.relative_path, wxkit_item(raw_hex, bytes_to_hex(s3)));
  keys.set(db2.relative_path, wxkit_item(pass_hex, bytes_to_hex(s2), "passphrase"));
  auto mixed = check_report(run(keys, root), 5, 3, 2, 1);
  const auto& rows = mixed.as_array();
  WXDT_CHECK_EQ(rows[0].get("status")->as_string(), "verified");
  WXDT_CHECK_EQ(rows[0].get("mode")->as_string(), "passphrase");
  WXDT_CHECK_EQ(rows[2].get("rel_path")->as_string(), db3.relative_path);
  WXDT_CHECK_EQ(rows[3].get("status")->as_string(), "skipped");
  WXDT_CHECK_EQ(rows[4].get("status")->as_string(), "failed");
  auto summary = store.list();
  WXDT_CHECK(summary && summary.value().size() == 2);
  WXDT_CHECK_EQ(summary.value()[0].form, KeyForm::Passphrase);
  WXDT_CHECK_EQ(summary.value()[0].matched_salts, 2u);
  WXDT_CHECK_EQ(summary.value()[1].form, KeyForm::Raw);
  WXDT_CHECK_EQ(summary.value()[1].matched_salts, 1u);
  WXDT_CHECK(!store.resolve(s4));
  auto verified = store.verify({db1, db2, db3, copy});
  WXDT_CHECK(verified && verified.value().all_matched());

  auto repeat = JsonValue::make_object();
  repeat.set(db1.relative_path, wxkit_item(pass_hex, bytes_to_hex(s1), "passphrase"));
  repeat.set(db3.relative_path, wxkit_item(raw_hex, bytes_to_hex(s3)));
  check_report(run(repeat, storage.parent_path()), 0, 0, 0, 2);
  check_report(run(repeat, tmp.path() / "missing"), 3, 0, 2, 0);

  // Legacy text input still uses discovery, autodetection and its original JSON shape.
  write_input(file, raw_hex + "\r\n");
  auto legacy = run_wxdt_cli({"key", "import", "--stdin", "--root", path_to_utf8(root),
                              "--keystore", path_to_utf8(tmp.path() / "legacy"), "--json"},
                             tmp.path() / "log", file);
  WXDT_CHECK(legacy.exit_code == 0 && legacy.output.find(raw_hex) == std::string::npos);
  auto parsed = parse_json(legacy.output);
  WXDT_CHECK(parsed && parsed.value().get("imported") && parsed.value().get("imported")->is_array());
  WXDT_CHECK(parsed.value().get("matched_dbs") && parsed.value().get("matched_dbs")->as_int() == 3);
}

void test_wxkit_offline_and_limits() {
  TempDir tmp("wxdt_offline_");
  const auto file = tmp.path() / "input.txt";
  const auto log = tmp.path() / "log";
  KeyStore store(tmp.path() / "config");
  const auto raw = make_test_raw_key(0x20u);
  const auto key = bytes_to_hex(raw);
  const auto salt = make_test_salt(0x55u);
  const auto hex = bytes_to_hex(salt);
  const auto run = [&](const std::string& input, bool stdin_mode, bool json = true) {
    write_input(file, input);
    std::vector<std::string> args{"key", "import", "--keystore", path_to_utf8(store.config_dir())};
    if (json) args.push_back("--json");
    if (stdin_mode) args.push_back("--stdin");
    else args.insert(args.end(), {"--from-file", path_to_utf8(file)});
    auto cmd = run_wxdt_cli(args, log, stdin_mode ? file : std::filesystem::path{});
    WXDT_CHECK(cmd.output.find(key) == std::string::npos);
    WXDT_CHECK(cmd.output.find(hex) == std::string::npos);
    return cmd;
  };
  auto keys = JsonValue::make_object();
  keys.set("contact/contact.db", wxkit_item(key, hex));
  keys.set("message/short.db", wxkit_item(key.substr(1), hex));
  keys.set("message/invalid.db", wxkit_item("!" + key.substr(1), hex));
  keys.set("message/salt.db", wxkit_item(key, hex + "0"));
  keys.set("message/digits.db", wxkit_item(key, "g" + hex.substr(1)));
  keys.set("message/mode.db", wxkit_item(key, hex, "Raw"));
  keys.set("../escape.db", wxkit_item(key, hex));
  keys.set(key + ".db", wxkit_item(key, hex, hex));
  keys.set("message/null.db", JsonValue::make_null());
  const auto batch = wxkit_export(keys);
  auto rows = check_report(run(batch, true), 5, 1, 8, 0);
  WXDT_CHECK_EQ(rows.as_array()[0].get("status")->as_string(), "unverified");
  auto resolved = store.resolve(salt);
  WXDT_CHECK(resolved && resolved.value().enc_key == raw);
  auto text = run(batch, false, false);
  WXDT_CHECK_EQ(text.exit_code, 5);
  WXDT_CHECK(text.output.find("unverified") != std::string::npos);

  auto conflict = JsonValue::make_object();
  conflict.set("contact/contact.db", wxkit_item(std::string(64, 'C'), hex));
  check_report(run(wxkit_export(conflict), false), 3, 0, 1, 0);
  resolved = store.resolve(salt);
  WXDT_CHECK(resolved && resolved.value().enc_key == raw);

  auto good = JsonValue::make_object();
  const auto salt2 = make_test_salt(0x33u);
  good.set("session/session.db", wxkit_item(key, bytes_to_hex(salt2), "passphrase"));
  auto exact = wxkit_export(good);
  exact.resize(4 * 1024 * 1024, ' ');
  check_report(run(exact, false), 0, 1, 0, 0);
  auto pass = store.resolve(salt2);
  auto expected = derive_key_from_passphrase(raw, salt2);
  WXDT_CHECK(pass && expected && pass.value().enc_key == expected.value().enc_key);
  // Seeing an existing salt last still groups the new binding under its key ID.
  auto extend = JsonValue::make_object();
  extend.set("message/m.db", wxkit_item(key, bytes_to_hex(make_test_salt(0x11u)), "passphrase"));
  extend.set("session/session.db", wxkit_item(key, bytes_to_hex(salt2), "passphrase"));
  check_report(run(wxkit_export(extend), true), 0, 1, 0, 1);
  auto list = store.list();
  WXDT_CHECK(list && list.value().size() == 2 && list.value()[1].matched_salts == 2);

  exact.push_back(' ');
  WXDT_CHECK(run(exact, false).exit_code == 3);
  WXDT_CHECK(run(exact, true).exit_code == 3);
  WXDT_CHECK(run("{\"keys\":{\"" + key + "\":", false).exit_code == 3);
  WXDT_CHECK(run("{\"keys\":{}}", true).exit_code == 3);

  std::string many = "{\"keys\":{";
  for (int i = 0; i < 1024; ++i) {
    if (i) many += ',';
    many += "\"" + std::to_string(i) + ".db\":null";
  }
  check_report(run(many + "}}", false), 3, 0, 1024, 0);
  auto over = run(many + ",\"extra.db\":null}}", false);
  WXDT_CHECK(over.exit_code == 3 && over.output.find("1024") != std::string::npos);
}

void test_keystore_path_errors() {
  TempDir tmp("wxdt_ks_path_");
  KeyStore ks(tmp.path() / "keys");
  auto absent = ks.list();
  WXDT_CHECK(absent && absent.value().empty());
  WXDT_CHECK(!std::filesystem::exists(ks.config_dir()));

  // A file in place of the config directory and a directory in place of the
  // storage file must both fail before trying JSON or DPAPI.
  WXDT_CHECK(write_private_file_atomic(ks.config_dir(), {}));
  auto bad_dir = ks.check_permissions();
  WXDT_CHECK(!bad_dir && bad_dir.error().code == ErrorCode::InsecurePermissions);
  WXDT_CHECK(std::filesystem::remove(ks.config_dir()));
  WXDT_CHECK(ensure_private_dir(ks.config_dir()));
  WXDT_CHECK(ensure_private_dir(ks.storage_path()));
  auto bad_file = ks.list();
  WXDT_CHECK(!bad_file && bad_file.error().code == ErrorCode::InsecurePermissions);
  WXDT_CHECK_EQ(bad_file.error().exit_code(), ExitCode::KeyError);
  WXDT_CHECK(std::filesystem::remove(ks.storage_path()));

#ifndef _WIN32
  std::filesystem::create_symlink("absent", ks.storage_path());
  auto dangling = ks.list();
  WXDT_CHECK(!dangling && dangling.error().code == ErrorCode::InsecurePermissions);
  WXDT_CHECK(std::filesystem::remove(ks.storage_path()));

  // A failed stat on an intermediate component is not a missing keystore.
  std::filesystem::create_directory_symlink("loop", tmp.path() / "loop");
  auto loop = KeyStore(tmp.path() / "loop" / "keys").list();
  WXDT_CHECK(!loop && loop.error().code == ErrorCode::IoError);
  WXDT_CHECK_EQ(loop.error().exit_code(), ExitCode::KeyError);
#endif

  const std::vector<std::uint8_t> corrupt{'W', 'X', 'D', 'T', 'D', 'P', '0', '1', 0};
  WXDT_CHECK(write_private_file_atomic(ks.storage_path(), corrupt));
  auto broken = ks.list();
  WXDT_CHECK(!broken && broken.error().exit_code() == ExitCode::KeyError);
#ifdef _WIN32
  WXDT_CHECK_EQ(broken.error().code, ErrorCode::DpapiError);
#else
  WXDT_CHECK_EQ(broken.error().code, ErrorCode::StoreCorrupted);
#endif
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
  register_test("keystore", "path_errors", test_keystore_path_errors);
  register_test("keystore", "wxkit_page_verification", test_wxkit_page_verification);
  register_test("keystore", "wxkit_offline_and_limits", test_wxkit_offline_and_limits);
  register_test("keystore", "import_discrimination_list_no_leak_verify_remove",
                test_import_discrimination_list_no_leak_verify_and_remove);
  register_test("keystore", "overly_permissive_permissions_rejected_linux",
                test_overly_permissive_permissions_rejected_on_linux);
}

}  // namespace wxdt::test
