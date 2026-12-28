#include "cli_helpers.h"
#include "core/json_min.h"
#include "core/keystore.h"
#include "core/search_index.h"

namespace wxdt::test {
namespace {

const JsonValue& field(const JsonValue& obj, const char* name) {
  WXDT_CHECK_MSG(obj.get(name), name);
  return *obj.get(name);
}

JsonValue doctor_json(const std::filesystem::path& root, const std::filesystem::path& keys,
                      const std::filesystem::path& log, int expected) {
  auto cmd = run_wxdt_cli({"doctor", "--json", "--root", path_to_utf8(root),
                           "--keystore", path_to_utf8(keys)}, log);
  WXDT_CHECK_MSG(cmd.exit_code == expected, "exit=" + std::to_string(cmd.exit_code) + cmd.output);
  auto doc = parse_json(cmd.output);
  WXDT_CHECK_MSG(doc.ok(), cmd.output);
  WXDT_CHECK_EQ(field(doc.value(), "exit_code").as_int(), expected);
  return std::move(doc.value());
}

void test_cli_end_to_end_and_exit_codes() {
  TempDir tmp("wxdt_cli_");
  const std::filesystem::path log_file = tmp.path() / "cli.out";
  const std::filesystem::path ks_dir = tmp.path() / "keystore";
  const std::filesystem::path xroot = tmp.path() / "xwechat_files";
  const std::string secret_acct_name = "wxid_secret_account_999";
  const std::filesystem::path acct_dir = xroot / secret_acct_name;
  const std::filesystem::path out_dir = tmp.path() / "mirrors";

  std::error_code ec;
  std::filesystem::create_directories(acct_dir / "db_storage" / "message", ec);
  std::filesystem::create_directories(acct_dir / "db_storage" / "contact", ec);
  std::filesystem::create_directories(acct_dir / "db_storage" / "session", ec);

  const auto salt = make_test_salt(0x41u);
  const auto raw_key = make_test_raw_key(0x52u);
  const std::string raw_key_hex = bytes_to_hex(raw_key);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  const std::vector<std::uint8_t> valid_db = make_valid_sqlite3_80reserve_2page_db();
  const std::vector<std::uint8_t> enc_db = encrypt_plain_db(valid_db, dk.value(), salt, 0x20u);
  write_raw_file(acct_dir / "db_storage" / "contact" / "contact.db", enc_db);

  // Also add a 1-commit WAL updating Page 2 on message_0.db.
  write_raw_file(acct_dir / "db_storage" / "message" / "message_0.db", enc_db);
  SyntheticWalBuilder wal(kWalMagicLittleEndian, 0x12345678u, 0x9abcdef0u);
  wal.append_plain_frame(
      2,
      2,
      Span<const std::uint8_t>(valid_db.data() + CipherParams::kPageSize, CipherParams::kPageSize),
      dk.value(),
      salt,
      0x33u);
  write_raw_file(acct_dir / "db_storage" / "message" / "message_0.db-wal", wal.bytes());

  // 1) Passing secret key on command line (--key or positional) must exit with code 2 (Usage)!
  auto bad1 = run_wxdt_cli(
      {"key", "import", "--key", raw_key_hex, "--root", path_to_utf8(xroot),
       "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_EQ(bad1.exit_code, 2);

  auto bad2 = run_wxdt_cli(
      {"key", "import", raw_key_hex, "--root", path_to_utf8(xroot),
       "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_EQ(bad2.exit_code, 2);

  // 2) Doctor before importing key -> exit code 3 (KeyError: missing_key), and redacts account name!
  auto doc_before = run_wxdt_cli(
      {"doctor", "--root", path_to_utf8(xroot), "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_MSG(doc_before.exit_code == 3,
                 "exit=" + std::to_string(doc_before.exit_code) + " " + doc_before.output);
  WXDT_CHECK(doc_before.output.find("status=missing_key") != std::string::npos);
  WXDT_CHECK(doc_before.output.find(secret_acct_name) == std::string::npos);
  WXDT_CHECK(!std::filesystem::exists(ks_dir));
  {
    DisableFts disabled;
    auto doc = doctor_json(xroot, ks_dir, log_file, 3);
    WXDT_CHECK(field(field(doc, "environment"), "search_degraded").as_bool());
    const auto& ks = field(doc, "keystore");
    WXDT_CHECK(!field(ks, "initialized").as_bool() && field(ks, "permissions_ok").as_bool());
    WXDT_CHECK_EQ(field(ks, "stored_keys").as_int(), 0);
    const auto& accounts = field(doc, "accounts").as_array();
    WXDT_CHECK_EQ(accounts.size(), 1u);
    WXDT_CHECK_EQ(field(accounts.front(), "missing_key_dbs").as_int(), 2);
    WXDT_CHECK(!std::filesystem::exists(ks_dir));
  }

  // 3) Import key from file -> exit code 0, output must not leak raw_key_hex.
  const std::filesystem::path key_file = tmp.path() / "key.txt";
  write_raw_file(key_file,
                 Span<const std::uint8_t>(
                     reinterpret_cast<const std::uint8_t*>(raw_key_hex.data()),
                     raw_key_hex.size()));
  auto imp = run_wxdt_cli(
      {"key", "import", "--from-file", path_to_utf8(key_file),
       "--root", path_to_utf8(xroot), "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_EQ(imp.exit_code, 0);
  WXDT_CHECK(imp.output.find(raw_key_hex) == std::string::npos);

  // 4) All keys match. Only doctor reports degraded search if trigram is unavailable.
  auto klist = run_wxdt_cli({"key", "list", "--keystore", path_to_utf8(ks_dir)}, log_file);
  WXDT_CHECK_EQ(klist.exit_code, 0);
  WXDT_CHECK(klist.output.find(raw_key_hex) == std::string::npos);

  auto kver = run_wxdt_cli(
      {"key", "verify", "--root", path_to_utf8(xroot), "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_EQ(kver.exit_code, 0);

  auto doc_ok = run_wxdt_cli(
      {"doctor", "--root", path_to_utf8(xroot), "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_EQ(doc_ok.exit_code, SearchIndex::available() ? 0 : 5);
  WXDT_CHECK(doc_ok.output.find("status=matched") != std::string::npos);
  WXDT_CHECK(doc_ok.output.find(secret_acct_name) == std::string::npos);
  WXDT_CHECK(doc_ok.output.find(raw_key_hex) == std::string::npos);
  {
    DisableFts disabled;
    auto doc = doctor_json(xroot, ks_dir, log_file, 5);
    WXDT_CHECK(field(field(doc, "environment"), "search_degraded").as_bool());
  }

  // 5) sync --mirror-only -> exit code 0, prints metrics, and writes exact plaintext mirrors.
  auto sync_res = run_wxdt_cli(
      {"sync", "--mirror-only", "--root", path_to_utf8(xroot),
       "--out", path_to_utf8(out_dir), "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_EQ(sync_res.exit_code, 0);
  WXDT_CHECK(sync_res.output.find("pages=2") != std::string::npos);
  WXDT_CHECK(sync_res.output.find("wal_frames=1") != std::string::npos);
  WXDT_CHECK(sync_res.output.find("commit_pages=2") != std::string::npos);
  WXDT_CHECK(sync_res.output.find("hmac_failures=0") != std::string::npos);

  auto mirrored_contact =
      read_shared_file_all(out_dir / secret_acct_name / "contact" / "contact.plain.db");
  WXDT_CHECK(mirrored_contact.ok());
  WXDT_CHECK(mirrored_contact.value() == valid_db);

  auto mirrored_msg =
      read_shared_file_all(out_dir / secret_acct_name / "message" / "message_0.plain.db");
  WXDT_CHECK(mirrored_msg.ok());
  WXDT_CHECK(mirrored_msg.value() == valid_db);

  // 6) Non-existent --root -> exit code 4 (SourceUnreadable).
  auto missing_root = run_wxdt_cli(
      {"doctor", "--root", path_to_utf8(tmp.path() / "nonexistent"),
       "--keystore", path_to_utf8(ks_dir)},
      log_file);
  WXDT_CHECK_EQ(missing_root.exit_code, 4);

  // A stored key with a failed HMAC also takes precedence over degraded search.
  DisableFts disabled;
  auto damaged = enc_db;
  damaged[100] ^= 1u;
  write_raw_file(acct_dir / "db_storage" / "contact" / "contact.db", damaged);
  auto doc = doctor_json(xroot, ks_dir, log_file, 3);
  const auto& accounts = field(doc, "accounts").as_array();
  WXDT_CHECK_EQ(accounts.size(), 1u);
  WXDT_CHECK_EQ(field(accounts.front(), "hmac_failed_dbs").as_int(), 1);
}

void test_doctor_multiple_accounts() {
  TempDir tmp("wxdt_doctor_");
  const auto root = tmp.path() / "sources";
  const auto keys = tmp.path() / "keys";
  const auto log = tmp.path() / "log";
  WXDT_CHECK(ensure_private_dir(keys));
  for (const auto* name : {"a_empty", "b_short", "c_missing"}) {
    for (const auto* dir : {"message", "contact", "session"}) {
      std::filesystem::create_directories(root / name / "db_storage" / dir);
    }
  }
  // Discovery sorts accounts by name. Earlier empty or unreadable accounts
  // must not mask errors in later accounts, even with working FTS.
  doctor_json(root, keys, log, 5);
  write_raw_file(root / "b_short" / "db_storage" / "contact" / "contact.db", {});
  doctor_json(root, keys, log, 4);
  {
    DisableFts disabled;
    doctor_json(root, keys, log, 4);
    doctor_json(tmp.path() / "absent", keys, log, 4);
  }
  write_raw_file(root / "c_missing" / "db_storage" / "contact" / "contact.db",
                 make_synthetic_plain_page(1, 0x25u));
  auto doc = doctor_json(root, keys, log, 3);
  const auto& accounts = field(doc, "accounts").as_array();
  WXDT_CHECK_EQ(accounts.size(), 3u);
  WXDT_CHECK_EQ(field(accounts[1], "unreadable_dbs").as_int(), 1);
  WXDT_CHECK_EQ(field(accounts[2], "missing_key_dbs").as_int(), 1);
  WXDT_CHECK(!std::filesystem::exists(KeyStore(keys).storage_path()));
}

void test_sqlite_mirror_integrity_check() {
#if !WXDT_HAVE_SQLITE3
  WXDT_SKIP_TEST("SQLite3 dev headers not present at CMake configure time");
#else
  TempDir tmp("wxdt_sqlite_");
  const auto salt = make_test_salt(0x61u);
  const auto raw_key = make_test_raw_key(0x72u);
  auto dk = derive_key_from_raw(raw_key, salt);
  WXDT_CHECK(dk.ok());

  const std::vector<std::uint8_t> valid_db = make_valid_sqlite3_80reserve_2page_db();
  const std::vector<std::uint8_t> enc_db = encrypt_plain_db(valid_db, dk.value(), salt, 0x10u);

  const std::filesystem::path src_path = tmp.path() / "valid.db";
  const std::filesystem::path mir_path = tmp.path() / "valid.plain.db";
  write_raw_file(src_path, enc_db);

  WXDT_CHECK(MirrorWriter::materialize_full(src_path, dk.value(), mir_path).ok());

  auto rep = MirrorWriter::verify_mirror(mir_path, false);
  WXDT_CHECK(rep.ok());
  WXDT_CHECK(rep.value().checked);
  WXDT_CHECK(!rep.value().skipped);
  WXDT_CHECK_MSG(rep.value().ok, rep.value().detail);
  WXDT_CHECK_EQ(rep.value().detail, std::string("ok"));

  // A filename hint alone must never exempt a database.
  auto fts_rep = MirrorWriter::verify_mirror(mir_path, true);
  WXDT_CHECK(fts_rep.ok());
  WXDT_CHECK(fts_rep.value().checked && !fts_rep.value().skipped && !fts_rep.value().index_gaps);
  WXDT_CHECK(fts_rep.value().ok);

  // Corrupted B-tree page on mirror -> integrity_check must report ok == false.
  std::vector<std::uint8_t> bad_mirror = valid_db;
  bad_mirror[100] = 0xffu;  // invalid B-tree page type flag
  const std::filesystem::path bad_path = tmp.path() / "corrupt.plain.db";
  write_raw_file(bad_path, bad_mirror);
  auto bad_rep = MirrorWriter::verify_mirror(bad_path, false);
  WXDT_CHECK(bad_rep.ok());
  WXDT_CHECK(bad_rep.value().checked);
  WXDT_CHECK(!bad_rep.value().ok);
  auto named_fts = MirrorWriter::verify_mirror(bad_path, true);
  WXDT_CHECK(named_fts && !named_fts.value().ok);
#endif
}

}  // namespace

void register_cli_and_sqlite_tests() {
  register_test("cli", "end_to_end_commands_redaction_and_exit_codes",
                test_cli_end_to_end_and_exit_codes);
  register_test("cli", "doctor_multiple_accounts", test_doctor_multiple_accounts);
  register_test("sqlite_integrity", "mirror_pragma_integrity_check",
                test_sqlite_mirror_integrity_check);
}

}  // namespace wxdt::test
