#include "sync_fixture.h"

namespace wxdt::test {
namespace {

void test_version() {
  Fixture f;
  for (const auto* arg : {"--version", "version"}) {
    auto result = run_wxdt_cli({arg}, f.base / "capture");
    WXDT_CHECK(result.exit_code == 0);
    WXDT_CHECK(result.output.find("wxdt " WXDT_VERSION) == 0);
  }
  const auto version = run_wxdt_cli({"version", "--json"}, f.base / "capture");
  WXDT_CHECK(version.exit_code == 0);
  f.import_key();
  const auto doctor = run_wxdt_cli({"doctor", "--json", "--root", path_to_utf8(f.root),
                                    "--keystore", path_to_utf8(f.keys)}, f.base / "capture");
  WXDT_CHECK(doctor.exit_code == 0 || doctor.exit_code == 5);
  for (const auto& text : {version.output, doctor.output, f.cli({"doctor", "--probe", "--json"})}) {
    auto report = checked(parse_json(text));
    WXDT_CHECK(report.get("version") && report.get("version")->as_string() == WXDT_VERSION);
  }
}

void test_cleanup() {
  Fixture f;
  f.import_key();
  KeyStore keys(f.keys);
  checked(keys.import_image_key("account123456789", account));
  f.sync();
  for (const auto* name : {"store.db-wal", "store.db-shm", "store.db-journal",
                           "media_cache/content", "private-export.txt"}) {
    write_raw_file(f.out / name, Bytes(42, 1));
  }
  write_raw_file(f.keys / "other.txt", Bytes(6, 2));
  auto run = [&](std::vector<std::string> options) {
    options.insert(options.begin(), {"purge", "--json", "--keystore", path_to_utf8(f.keys),
                                     "--root", path_to_utf8(f.root)});
    return checked(parse_json(f.cli(options)));
  };
  const auto preview = run({});
  WXDT_CHECK(preview.get("dry_run")->as_bool() && preview.get("freed_bytes")->as_int() == 0);
  WXDT_CHECK(preview.get("targets")->as_array().size() == 6);
  WXDT_CHECK(fs::exists(f.store_path) && fs::exists(f.out / "media_cache/content"));
  WXDT_CHECK(fs::exists(f.out / "mirror" / account));
  const auto removed = run({"--yes"});
  WXDT_CHECK(!removed.get("dry_run")->as_bool());
  WXDT_CHECK(removed.get("freed_bytes")->as_int() == preview.get("total_bytes")->as_int());
  WXDT_CHECK(removed.get("freed_bytes")->as_int() > 168);
  for (const auto* name : {"store.db", "store.db-wal", "store.db-shm", "store.db-journal",
                           "mirror", "media_cache"}) WXDT_CHECK(!fs::exists(f.out / name));
  WXDT_CHECK(run({"--include-keys"}).get("targets")->as_array().size() == 2);
  WXDT_CHECK(!checked(keys.list()).empty() && !checked(keys.list_image_keys()).empty());
  WXDT_CHECK(run({"--include-keys", "--yes"}).get("freed_bytes")->as_int() > 0);
  WXDT_CHECK(!fs::exists(keys.storage_path()) && !fs::exists(keys.image_storage_path()));
  WXDT_CHECK(fs::exists(f.out / "private-export.txt") && fs::exists(f.keys / "other.txt"));
  WXDT_CHECK(run({"--yes"}).get("freed_bytes")->as_int() == 0);
}

void test_protection() {
  Fixture f;
  const auto source = f.storage.parent_path();
  const auto under = source / "nested";
  write_raw_file(under / "store.db", Bytes(16, 1));
  write_raw_file(f.store_path, Bytes(16, 2));
  auto reject = [&](const fs::path& out, const fs::path& keys) {
    auto r = run_wxdt_cli({"purge", "--out", path_to_utf8(out), "--keystore", path_to_utf8(keys),
                           "--include-keys", "--yes"}, f.base / "capture");
    WXDT_CHECK_MSG(r.exit_code == 2 && r.output.find("Refusing purge") != std::string::npos, r.output);
    WXDT_CHECK(fs::exists(under / "store.db") && fs::exists(f.store_path));
  };
  reject(source, f.keys);
  reject(under, f.keys);
  const auto key = KeyStore(under).storage_path();
  write_raw_file(key, Bytes(16, 3));
  reject(f.out, under);
  WXDT_CHECK(fs::exists(key));
  f.cli({"purge", "--dry-run", "--yes"}, 2);
  f.cli({"purge", "--root", path_to_utf8(f.out), "--yes"}, 2);
  const auto nested = f.out / "mirror" / "account" / "db_storage";
  fs::create_directories(nested);
  reject(f.out, f.keys);
  fs::remove(nested);
  const auto nested_key = KeyStore(nested.parent_path()).image_storage_path();
  write_raw_file(nested_key, Bytes(16, 4));
  f.cli({"purge", "--yes"}, 2);
  WXDT_CHECK(fs::exists(nested_key));
  fs::remove(nested_key);
#ifndef _WIN32
  fs::create_directory_symlink(under, f.out / "mirror" / "link");
  reject(f.out, f.keys);
  fs::create_directory_symlink(under, f.base / "alias");
  reject(f.base / "alias", f.keys);
#endif
}
}  // namespace

void register_p6_tests() {
  register_test("p6_version", "cli_and_doctor", test_version);
  register_test("p6_purge", "preview_delete_and_keys", test_cleanup);
  register_test("p6_purge", "source_and_link_guards", test_protection);
}
}  // namespace wxdt::test
