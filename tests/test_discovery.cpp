#include <filesystem>
#include <string>
#include <vector>

#include "core/discovery.h"
#include "test_framework.h"
#include "test_helpers.h"

namespace wxdt::test {

namespace {

void touch_dummy_file(const std::filesystem::path& p) {
  const std::uint8_t b = 0x42u;
  write_raw_file(p, Span<const std::uint8_t>(&b, 1));
}

void test_recognize_valid_accounts_and_reject_invalid_structures() {
  TempDir tmp("wxdt_disc_");
  const std::filesystem::path xroot = tmp.path() / "xwechat_files";

  // 1) Valid account 1 (classic wxid_... naming) with DBs and a WAL sidecar.
  const std::filesystem::path acct1 = xroot / "wxid_alice_1234";
  std::error_code ec;
  std::filesystem::create_directories(acct1 / "db_storage" / "message", ec);
  std::filesystem::create_directories(acct1 / "db_storage" / "contact", ec);
  std::filesystem::create_directories(acct1 / "db_storage" / "session", ec);
  std::filesystem::create_directories(acct1 / "db_storage" / "hardlink", ec);
  touch_dummy_file(acct1 / "db_storage" / "message" / "message_0.db");
  touch_dummy_file(acct1 / "db_storage" / "message" / "message_0.db-wal");
  touch_dummy_file(acct1 / "db_storage" / "message" / "message_0.db-shm");
  touch_dummy_file(acct1 / "db_storage" / "message" / "message_fts.db");
  touch_dummy_file(acct1 / "db_storage" / "contact" / "contact.db");
  touch_dummy_file(acct1 / "db_storage" / "session" / "session.db");
  touch_dummy_file(acct1 / "db_storage" / "hardlink" / "hardlink.db");

  // 2) Valid account 2 (custom non-wxid directory name: criterion is structure, not name!).
  const std::filesystem::path acct2 = xroot / "custom_user_dir";
  std::filesystem::create_directories(acct2 / "db_storage" / "message", ec);
  std::filesystem::create_directories(acct2 / "db_storage" / "contact", ec);
  std::filesystem::create_directories(acct2 / "db_storage" / "session", ec);
  touch_dummy_file(acct2 / "db_storage" / "contact" / "contact.db");

  // 3) Invalid directory A: named wxid_fake_missing_session, has message & contact, missing session.
  const std::filesystem::path bad_a = xroot / "wxid_fake_missing_session";
  std::filesystem::create_directories(bad_a / "db_storage" / "message", ec);
  std::filesystem::create_directories(bad_a / "db_storage" / "contact", ec);

  // 4) Invalid directory B: db_storage is a regular file, not a directory.
  const std::filesystem::path bad_b = xroot / "wxid_fake_file_dbstorage";
  touch_dummy_file(bad_b / "db_storage");

  // 5) Invalid directory C: unrelated folder (e.g. All Users / config).
  const std::filesystem::path bad_c = xroot / "All Users";
  std::filesystem::create_directories(bad_c / "config", ec);

  WXDT_CHECK(Discovery::is_account_dir(acct1));
  WXDT_CHECK(Discovery::is_account_dir(acct2));
  WXDT_CHECK(!Discovery::is_account_dir(bad_a));
  WXDT_CHECK(!Discovery::is_account_dir(bad_b));
  WXDT_CHECK(!Discovery::is_account_dir(bad_c));

  DiscoveryOptions opts;
  opts.explicit_root = xroot;
  auto res = Discovery::discover(opts);
  WXDT_CHECK(res.ok());
  WXDT_CHECK_EQ(res.value().size(), 2u);

  // Sorted by account_id: custom_user_dir, then wxid_alice_1234.
  WXDT_CHECK_EQ(res.value()[0].account_id, std::string("custom_user_dir"));
  WXDT_CHECK_EQ(res.value()[1].account_id, std::string("wxid_alice_1234"));

  const Account& alice = res.value()[1];
  // .db-wal and .db-shm must not be listed as separate SourceDb items.
  WXDT_CHECK_EQ(alice.db_files.size(), 5u);

  // Sorted by relative_path:
  // 0: contact/contact.db (Contact, no wal)
  // 1: hardlink/hardlink.db (Media, no wal)
  // 2: message/message_0.db (Message, has_wal=true)
  // 3: message/message_fts.db (MessageFts, no wal)
  // 4: session/session.db (Session, no wal)
  WXDT_CHECK_EQ(alice.db_files[0].relative_path, std::string("contact/contact.db"));
  WXDT_CHECK_EQ(alice.db_files[0].kind, SourceDbKind::Contact);
  WXDT_CHECK(!alice.db_files[0].has_wal);

  WXDT_CHECK_EQ(alice.db_files[1].relative_path, std::string("hardlink/hardlink.db"));
  WXDT_CHECK_EQ(alice.db_files[1].kind, SourceDbKind::Media);

  WXDT_CHECK_EQ(alice.db_files[2].relative_path, std::string("message/message_0.db"));
  WXDT_CHECK_EQ(alice.db_files[2].kind, SourceDbKind::Message);
  WXDT_CHECK(alice.db_files[2].has_wal);

  WXDT_CHECK_EQ(alice.db_files[3].relative_path, std::string("message/message_fts.db"));
  WXDT_CHECK_EQ(alice.db_files[3].kind, SourceDbKind::MessageFts);

  WXDT_CHECK_EQ(alice.db_files[4].relative_path, std::string("session/session.db"));
  WXDT_CHECK_EQ(alice.db_files[4].kind, SourceDbKind::Session);

  // Pointing --root directly at a single account directory also succeeds.
  DiscoveryOptions direct_opts;
  direct_opts.explicit_root = acct1;
  auto direct_res = Discovery::discover(direct_opts);
  WXDT_CHECK(direct_res.ok());
  WXDT_CHECK_EQ(direct_res.value().size(), 1u);
  WXDT_CHECK_EQ(direct_res.value()[0].account_id, std::string("wxid_alice_1234"));

  // Redaction must remove raw account_id from paths.
  const std::string redacted = Discovery::redact_path(alice.root_path, alice.account_id);
  WXDT_CHECK(redacted.find("wxid_alice_1234") == std::string::npos);
  WXDT_CHECK(redacted.find("<acct:") != std::string::npos);
}

void test_discovery_errors_on_missing_or_accountless_roots() {
  TempDir tmp("wxdt_disc_err_");

  // Non-existent --root -> RootNotFound
  DiscoveryOptions missing_opts;
  missing_opts.explicit_root = tmp.path() / "does_not_exist";
  auto missing_res = Discovery::discover(missing_opts);
  WXDT_CHECK(!missing_res.ok());
  WXDT_CHECK_EQ(missing_res.error().code, ErrorCode::RootNotFound);

  // Existing root containing only incomplete fake accounts -> NoAccount
  const std::filesystem::path fake_root = tmp.path() / "only_fakes";
  std::error_code ec;
  std::filesystem::create_directories(fake_root / "wxid_incomplete" / "db_storage" / "message", ec);
  DiscoveryOptions fake_opts;
  fake_opts.explicit_root = fake_root;
  auto fake_res = Discovery::discover(fake_opts);
  WXDT_CHECK(!fake_res.ok());
  WXDT_CHECK_EQ(fake_res.error().code, ErrorCode::NoAccount);

  // Custom candidate list fallback when explicit_root is empty
  DiscoveryOptions cand_opts;
  cand_opts.use_env_override = false;
  cand_opts.custom_candidates = {tmp.path() / "nope1", tmp.path() / "nope2"};
  auto cand_res = Discovery::discover(cand_opts);
  WXDT_CHECK(!cand_res.ok());
  WXDT_CHECK_EQ(cand_res.error().code, ErrorCode::RootNotFound);
}

}  // namespace

void register_discovery_tests() {
  register_test("discovery", "recognize_valid_and_reject_invalid_structures",
                test_recognize_valid_accounts_and_reject_invalid_structures);
  register_test("discovery", "errors_on_missing_or_accountless_roots",
                test_discovery_errors_on_missing_or_accountless_roots);
}

}  // namespace wxdt::test
