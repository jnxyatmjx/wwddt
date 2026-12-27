#pragma once
#include "cli_helpers.h"
#include "core/sync_service.h"

#include <memory>

namespace wxdt::test {
namespace {

using Bytes = std::vector<std::uint8_t>;
namespace fs = std::filesystem;

template <class T>
T checked(Result<T> result) {
  WXDT_CHECK_MSG(result.ok(), result.error().message);
  return std::move(result.value());
}

Bytes sqlite_fixture(const fs::path& file, const std::string& sql) {
  sqlite3* raw = nullptr;
  const int rc = sqlite3_open(path_to_utf8(file).c_str(), &raw);
  std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, sqlite3_close);
  WXDT_CHECK(rc == SQLITE_OK);
  int reserve = 80;
  WXDT_CHECK(sqlite3_exec(raw, "PRAGMA page_size=4096;", nullptr, nullptr, nullptr) == SQLITE_OK);
  WXDT_CHECK(sqlite3_file_control(raw, "main", SQLITE_FCNTL_RESERVE_BYTES, &reserve) == SQLITE_OK);
  WXDT_CHECK_MSG(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK,
                 sqlite3_errmsg(raw));
  db.reset();
  auto data = checked(read_shared_file_all(file));
  WXDT_CHECK(data.size() >= 4096 && data[20] == 80);
  return data;
}

const std::string room = "offline@chatroom";
const std::string secret = "SYNTHETIC_SECRET_72833";
const std::string account = "test_private_account";
const std::string orphan_hash = "0123456789abcdef0123456789abcdef";

// Synthetic mirror only. Install the declaration without registering a tokenizer.
constexpr auto private_fts_sql = R"SQL(
  CREATE TABLE "ordinary ""table"(body TEXT);
  CREATE TABLE ft_data(id INTEGER PRIMARY KEY, block BLOB);
  CREATE TABLE ft_idx(segid, term, pgno, PRIMARY KEY(segid, term)) WITHOUT ROWID;
  CREATE TABLE ft_content(id INTEGER PRIMARY KEY, c0);
  CREATE TABLE ft_docsize(id INTEGER PRIMARY KEY, sz BLOB);
  CREATE TABLE ft_config(k PRIMARY KEY, v) WITHOUT ROWID;
  PRAGMA writable_schema=ON;
  INSERT INTO sqlite_master(type,name,tbl_name,rootpage,sql)
  VALUES('table','ft','ft',0,
         'CREATE VIRTUAL TABLE "ft" USING FTS5(body, tokenize = ''MMFtsTokenizer'')');
  PRAGMA writable_schema=OFF;
)SQL";

struct Fixture {
  TempDir temp{"wxdt_p2_"};
  fs::path base = temp.path();
  fs::path root = base / "xwechat_files";
  fs::path storage = root / account / "db_storage";
  fs::path out = base / "cache";
  fs::path keys = base / "keys";
  fs::path store_path = out / "store.db";
  std::string table = "Msg_" + checked(compute_md5_hex(room));
  std::string shard0 = "message/message_0.db";
  std::string shard1 = "message/message_1.db";
  std::string schema = "CREATE TABLE " + table + R"SQL((
       local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, create_time INTEGER,
       sort_seq INTEGER, real_sender_id INTEGER, sender_username TEXT, status INTEGER,
       message_content BLOB, extra_field TEXT);
  )SQL";
  std::string insert = "INSERT INTO " + table + " VALUES ";
  std::string initial = schema + "CREATE INDEX idx_" + table + " ON " + table + "(create_time);" +
      "CREATE TABLE Name2Id(user_name TEXT);INSERT INTO Name2Id VALUES ('mapped');" +
      insert + "(1,101,1,10,0,1,NULL,0,'" + secret + "','extra-value'),"
      "(2,102,1,30,1,NULL,'direct_sender',0,'before-edit',NULL),"
      "(3,103,1,40,0,NULL,NULL,0,'prefix_sender:\nbody',NULL),"
      "(4,104,1,50,0,NULL,NULL,0,'duplicate',NULL);";
  std::string later = schema + insert +
      "(1,104,1,50,0,NULL,NULL,0,'duplicate',NULL),"
      "(2,105,777,30,0,NULL,NULL,0,'unknown-body',NULL),"
      "(3,106,1,60,0,NULL,NULL,0,X'28B52FFD1122',NULL),"
      "(4,107,49,70,0,NULL,NULL,0,"
      "'<msg><appmsg><type>57</type><title>quoted</title><refermsg><svrid>101</svrid>"
      "<fromusr>mapped</fromusr></refermsg></appmsg></msg>',NULL);"
      "CREATE TABLE Msg_" + orphan_hash +
      "(id INTEGER PRIMARY KEY,type INT,timestamp INT,content TEXT);"
      "INSERT INTO Msg_" + orphan_hash + " VALUES(1,1,2,'orphan-text');";

  Fixture() {
    publish("contact/contact.db", R"SQL(
      CREATE TABLE WCContact(user_name TEXT, conRemark TEXT, nick_name TEXT, alias TEXT, x TEXT);
      INSERT INTO WCContact VALUES ('offline@chatroom','','Room','',NULL),
          ('mapped','PrivateRemark','Nickname','private_alias','raw-contact'),
          ('fallback','','','',NULL),('gh_excluded','','Official','',NULL);
      CREATE TABLE chat_room(chatroom_name TEXT, owner TEXT, member_list TEXT, display_name_list TEXT);
      INSERT INTO chat_room VALUES('offline@chatroom','mapped','mapped;second','First;Second');
      CREATE TABLE room_member(room_name TEXT, username TEXT, nick_name TEXT, extra TEXT);
      INSERT INTO room_member VALUES('offline@chatroom','mapped','Override','member-raw');
    )SQL", 1);
    publish("session/session.db", R"SQL(
      CREATE TABLE SessionTable(username TEXT,summary TEXT,last_timestamp INTEGER,unread_count INT,x TEXT);
      INSERT INTO SessionTable VALUES ('offline@chatroom','session-secret',90,7,'session-raw'),
          ('fallback','old',5,0,NULL), ('gh_excluded','hidden-summary',120,0,NULL);
    )SQL", 2);
    publish(shard0, initial, 3);
    publish(shard1, later, 4, insert + "(5,108,1,20,0,NULL,NULL,0,'wal-only',NULL);");
  }

  void publish(const std::string& source, const std::string& sql, std::uint8_t seed,
               const std::string& wal_sql = {}) {
    const auto plain = base / "plain.db";
    fs::remove(plain);
    auto salt = make_test_salt(seed);
    auto key = checked(derive_key_from_raw(make_test_raw_key(42), salt));
    auto data = sqlite_fixture(plain, sql);
    write_raw_file(storage / source, encrypt_plain_db(data, key, salt));
    if (wal_sql.empty()) return;
    auto updated = sqlite_fixture(plain, wal_sql);
    SyntheticWalBuilder wal(kWalMagicLittleEndian, 123, 456);
    const auto pages = static_cast<std::uint32_t>(updated.size() / 4096);
    for (std::uint32_t i = 1; i <= pages; ++i) {
      wal.append_plain_frame(i, i == pages ? pages : 0,
                             Span<const std::uint8_t>(updated).subspan((i - 1) * 4096, 4096),
                             key, salt, static_cast<std::uint8_t>(100 + i));
    }
    write_raw_file(storage / (source + "-wal"), wal.bytes());
  }

  std::string cli(std::vector<std::string> args, int expected = 0) const {
    if (args.front() == "doctor" || args.front() == "sync" || args.front() == "key") {
      args.insert(args.end(), {"--root", path_to_utf8(root), "--keystore", path_to_utf8(keys)});
    }
    if (args.front() != "key") args.insert(args.end(), {"--out", path_to_utf8(out)});
    auto result = run_wxdt_cli(args, base / "capture");
    WXDT_CHECK_MSG(result.exit_code == expected, result.output);
    return result.output;
  }

  void import_key() const {
    const auto key = bytes_to_hex(make_test_raw_key(42));
    const auto file = base / "input";
    write_raw_file(file, {reinterpret_cast<const std::uint8_t*>(key.data()), key.size()});
    cli({"key", "import", "--from-file", path_to_utf8(file)});
  }

  AccountSyncResult sync(bool full = false, ExitCode expected = ExitCode::Ok) const {
    auto result = checked(SyncService::run({root, out, keys, full, false}));
    WXDT_CHECK(result.exit_code == expected);
    WXDT_CHECK(result.accounts.size() == 1);
    return std::move(result.accounts.front());
  }

  Message message(int id) const {
    auto store = checked(Store::open_readonly(store_path));
    auto value = checked(store.get_message_by_uid(account, compute_msg_uid_by_server_id(account, room, id)));
    WXDT_CHECK(value.has_value());
    return *value;
  }
};

}  // namespace
}  // namespace wxdt::test
