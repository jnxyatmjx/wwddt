#include "sync_fixture.h"

namespace wxdt::test {
namespace {

void test_private_fts_integrity() {
  Fixture f;
  const auto file = f.base / "private.plain.db";
  const auto bytes = sqlite_fixture(file, private_fts_sql);
  auto good = checked(MirrorWriter::verify_mirror(file));
  WXDT_CHECK(good.ok && good.checked && !good.skipped && good.index_gaps);
  WXDT_CHECK_EQ(good.detail, std::string("complete_with_index_gaps"));

  std::vector<std::size_t> roots;
  {
    auto db = checked(SqliteDb::open_readonly(file));
    auto q = checked(db.prepare("SELECT rootpage FROM sqlite_master WHERE type='table' AND rootpage>0"));
    while (checked(q.step())) roots.push_back(static_cast<std::size_t>(q.column_int64(0)));
  }
  WXDT_CHECK(roots.size() == 6);
  for (auto page : roots) {
    auto damaged = bytes;
    damaged.at((page - 1) * CipherParams::kPageSize) = 0xff;
    write_raw_file(file, damaged);
    const auto bad = checked(MirrorWriter::verify_mirror(file, true));
    WXDT_CHECK(bad.checked && !bad.ok && !bad.index_gaps);
  }

  const std::string source = "message/message_fts.db";
  f.publish(source, private_fts_sql, 7);
  f.import_key();
  for (const auto& args : std::vector<std::vector<std::string>>{
         {"doctor","--probe","--json"}, {"sync","--mirror-only","--json"}, {"sync","--json"}}) {
    auto output = f.cli(args, 5);
    WXDT_CHECK(output.find("complete_with_index_gaps") != std::string::npos);
    WXDT_CHECK(output.find(secret) == std::string::npos);
  }
  auto damaged = checked(read_shared_file_all(file));
  const auto salt = make_test_salt(7);
  const auto key = checked(derive_key_from_raw(make_test_raw_key(42), salt));
  write_raw_file(f.storage / source, encrypt_plain_db(damaged, key, salt));
  auto failed = f.cli({"sync","--mirror-only","--json"}, 4);
  WXDT_CHECK(failed.find("failed") != std::string::npos);
  WXDT_CHECK(failed.find("complete_with_index_gaps") == std::string::npos);
  auto probe = f.cli({"doctor","--probe"}, 4);
  WXDT_CHECK(probe.find("IntegrityCheckFailed") != std::string::npos);
}

void test_message_profile() {
  const auto& profile = SchemaProfile::wechat4_default();
  auto spec = profile.find_table_spec("message");
  WXDT_CHECK(spec);
  for (auto name : {"local_id", "server_id", "create_time", "local_type", "message_content",
                    "compress_content", "real_sender_id", "packed_info_data"}) {
    bool matched = false;
    for (const auto& field : spec->fields) {
      if (field.logical_name == name && !field.candidate_columns.empty() &&
          field.candidate_columns.front() == name) matched = true;
    }
    WXDT_CHECK(matched);
  }
  SourceDb db;
  db.kind = SourceDbKind::Message;
  for (auto prefix : {"message/message_", "message/biz_message_"}) {
    db.relative_path = std::string(prefix) + "12.db";
    WXDT_CHECK(profile.accepts(db));
    for (auto suffix : {".db", "-1.db", "1extra.db", "fts.db", "0.db.bak"}) {
      db.relative_path = std::string(prefix) + suffix;
      WXDT_CHECK(!profile.accepts(db));
    }
  }
}

void test_preallocated_sync() {
  Fixture f;
  const auto path = f.storage / f.shard0;
  f.initial = "PRAGMA auto_vacuum=NONE;" + f.initial;
  for (int i = 0; i < 14; ++i) {
    f.initial += "CREATE TABLE pad" + std::to_string(i) + "(x);";
  }
  auto publish = [&] {
    f.publish(f.shard0, f.initial, 3);
    auto bytes = checked(read_shared_file_all(path));
    bytes.resize(10 * 1024 * 1024, 0);
    write_raw_file(path, bytes);
  };
  publish();
  const auto time = fs::last_write_time(path);
  f.import_key();
  auto json = checked(parse_json(f.cli({"sync","--mirror-only","--json"})));
  bool found = false;
  WXDT_CHECK(json.get("databases") && json.get("databases")->is_array());
  for (const auto& db : json.get("databases")->as_array()) {
    if (db.get("database")->as_string() != f.shard0) continue;
    WXDT_CHECK(db.get("main_pages")->as_int() == 2560);
    WXDT_CHECK(db.get("effective_pages") && db.get("effective_pages")->as_int() == 18);
    WXDT_CHECK(db.get("pages")->as_int() == 18 && db.get("hmac_failures")->as_int() == 0);
    WXDT_CHECK(db.get("integrity_check")->as_string() == "ok");
    found = true;
  }
  WXDT_CHECK(found);
  auto sync = [&](std::uint32_t pages) {
    auto result = checked(SyncService::run({f.root, f.out, f.keys, false, false, true}));
    WXDT_CHECK(result.exit_code == ExitCode::Ok);
    auto store = checked(Store::open_readonly(f.store_path));
    auto cp = checked(store.load_db_checkpoint(account, f.shard0));
    WXDT_CHECK(cp && cp->output_pages == pages && cp->page_hmacs.size() == pages);
    WXDT_CHECK(cp->fingerprint == checked(SnapshotReader::read_fingerprint(path)));
  };
  sync(18);
  f.initial += "CREATE TABLE promoted(x);" + f.insert + "(5,109,1,100,0,NULL,NULL,0,'added',NULL);";
  publish();
  fs::last_write_time(path, time);  // NTFS can defer timestamp updates.
  sync(19);
  WXDT_CHECK(f.message(109).content_text == "added");
  sync(19);
}

void test_integer_chatroom_members() {
  Fixture f;
  const std::string sql = R"SQL(
    CREATE TABLE contact(username TEXT);
    INSERT INTO contact VALUES('offline@chatroom');
    CREATE TABLE chat_room(id INTEGER PRIMARY KEY, username TEXT, owner TEXT, ext_buffer BLOB);
    INSERT INTO chat_room VALUES(17,'offline@chatroom','owner',X'010203');
    CREATE TABLE chatroom_member(room_id INTEGER, member_id INTEGER);
    CREATE TABLE name2id(username TEXT);
    INSERT INTO name2id(rowid,username) VALUES(45,'offline@chatroom'),(12345678901,'private_member'),
      (17,'ordinary_contact');
    INSERT INTO chatroom_member VALUES(45,12345678901);
  )SQL";
  const std::string source = "contact/contact.db";
  f.publish(source, sql, 1);
  f.import_key();
  auto probe = f.cli({"doctor","--probe","--json"});
  WXDT_CHECK(probe.find("private_member") == std::string::npos);
  auto report = f.sync();
  WXDT_CHECK(!report.probe.contact_degraded && report.probe.profile_match == "compatible");
  bool bound = false;
  for (const auto& db : report.probe.databases) {
    for (const auto& table : db.table_patterns) {
      if (table.logical_entity != "chatroom_member") continue;
      WXDT_CHECK(!table.degraded && table.missing_required_fields.empty());
      bound = true;
    }
  }
  WXDT_CHECK(bound);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    auto group = checked(store.get_chatroom(account, room));
    WXDT_CHECK(group && group->members.size() == 1);
    WXDT_CHECK(group->members.front().username == "private_member");
  }

  // One missing member, one absent room and one collision with a non-room rowid.
  f.publish(source, sql + "INSERT INTO chatroom_member VALUES(45,999),(99,12345678901),"
                          "(17,12345678901),(45,'123xyz');", 1);
  probe = f.cli({"doctor","--probe","--json"}, 5);
  WXDT_CHECK(probe.find("unresolved") != std::string::npos);
  WXDT_CHECK(probe.find("12345678901") == std::string::npos && probe.find(room) == std::string::npos);
  WXDT_CHECK(f.sync(false, ExitCode::Degraded).probe.contact_degraded);
  auto read = checked(SchemaAdapter().read_contacts_and_chatrooms(f.base / "plain.db"));
  WXDT_CHECK(read.degraded && read.chatroom_members.size() == 1);
  WXDT_CHECK(read.chatroom_members.front().room_username == room);
  f.publish(source, sql + "DROP TABLE name2id;", 1);
  read = checked(SchemaAdapter().read_contacts_and_chatrooms(f.base / "plain.db"));
  WXDT_CHECK(read.degraded && read.chatroom_members.empty());
  WXDT_CHECK(f.sync(false, ExitCode::Degraded).probe.contact_degraded);
}

void test_pipeline() {
  Fixture f;
  f.import_key();
  auto report = f.sync(true);
  WXDT_CHECK(report.messages.inserted == 9 && report.messages.deduplicated == 1);
  WXDT_CHECK(report.unknown_types == 1 && report.compressed == 1);
  WXDT_CHECK(verify_private_permissions(f.out, true));
  WXDT_CHECK(verify_private_permissions(f.store_path, false));
  WXDT_CHECK(!fs::exists(f.storage / (f.shard1 + "-shm")));
  auto store = checked(Store::open_readonly(f.store_path));
  auto people = checked(store.list_contacts(account, "alias"));
  WXDT_CHECK(people.size() == 1 && people.front().display_name == "PrivateRemark");
  WXDT_CHECK(people[0].raw_json.find("raw-contact") != std::string::npos);
  WXDT_CHECK(checked(store.list_contacts(account, "fallback")).front().display_name == "fallback");
  auto group = checked(store.get_chatroom(account, room));
  WXDT_CHECK(group && group->name == "Room" && group->members.size() == 2);
  WXDT_CHECK(group->members[0].group_nickname == "Override");
  WXDT_CHECK(group->members[0].raw_json.find("member-raw") != std::string::npos);
  auto sessions = checked(store.list_conversations(account));
  WXDT_CHECK(sessions.size() == 3 && sessions[0].unread == 7 && sessions[0].last_activity == 90);
  WXDT_CHECK(sessions[0].raw_json.find("session-raw") != std::string::npos);
  WXDT_CHECK(sessions[0].summary == "session-secret" && sessions.back().is_orphan);
  auto orphan = checked(store.show_messages("orphan:" + orphan_hash));
  WXDT_CHECK(orphan.messages.size() == 1 && orphan.messages.front().content_text == "orphan-text");

  auto page = checked(store.show_messages(room));
  std::vector<std::int64_t> ids;
  for (const auto& m : page.messages) ids.push_back(m.server_id);
  WXDT_CHECK(ids == std::vector<std::int64_t>({101,108,105,102,103,104,106,107}));
  const auto& m = page.messages;
  WXDT_CHECK(m[0].sender == "mapped" && m[0].group_sender_source == "name2id");
  WXDT_CHECK(m[0].raw_json.find("extra-value") != std::string::npos);
  WXDT_CHECK(m[1].content_text == "wal-only");
  WXDT_CHECK(m[2].type == "unknown" && m[2].raw_type_code == 777 && m[2].content_text == "unknown-body");
  WXDT_CHECK(m[3].sender == "direct_sender" && m[3].group_sender_source == "dedicated_column");
  WXDT_CHECK(m[4].sender == "prefix_sender" && m[4].content_text == "body");
  WXDT_CHECK(m[5].revision == 1 && m[5].source_shard == f.shard1);
  WXDT_CHECK(m[6].parse_status == "decompress_failed" && m[6].raw_byte_len == 6);
  WXDT_CHECK(m[7].type == "app.quote" && m[7].quote_uid == m[0].msg_uid);
  auto cp = checked(store.load_table_checkpoint(account, f.shard0, f.table));
  WXDT_CHECK(cp.exists && cp.max_local_id == 4 && cp.window_hashes.size() == 4);
  auto db_cp = checked(store.load_db_checkpoint(account, f.shard1));
  WXDT_CHECK(db_cp && db_cp->fingerprint.wal_exists && !db_cp->page_hmacs.empty());
}

void test_incremental() {
  Fixture f;
  f.import_key();
  f.sync();
  f.initial += f.insert + "(5,109,1,100,0,NULL,NULL,0,'added',NULL);";
  f.publish(f.shard0, f.initial, 3);
  auto delta = f.sync();
  WXDT_CHECK(delta.new_rows == 1 && delta.window_checked == 10 && delta.window_changed == 0);
  WXDT_CHECK(delta.messages.inserted == 1 && delta.messages.unchanged == 0);
  f.initial += "UPDATE " + f.table + " SET message_content='edited' WHERE server_id=102;";
  f.publish(f.shard0, f.initial, 3);
  delta = f.sync();
  WXDT_CHECK(delta.window_changed == 1 && delta.new_rows == 0 && delta.messages.updated == 1);
  WXDT_CHECK(f.message(102).content_text == "edited" && f.message(102).revision == 2);
  f.initial += "UPDATE " + f.table + " SET status=5,message_content='placeholder' WHERE server_id=102;" +
      f.insert + "(6,110,10002,101,0,NULL,NULL,0,"
      "'<sysmsg type=\"revokemsg\"><revokemsg><newmsgid>101</newmsgid></revokemsg></sysmsg>',NULL);";
  f.publish(f.shard0, f.initial, 3);
  delta = f.sync();
  WXDT_CHECK(delta.messages.revoked_by_notice == 1 && delta.messages.updated == 1);
  WXDT_CHECK(f.message(102).status == "revoked" && f.message(102).content_text == "edited");
  WXDT_CHECK(f.message(101).status == "revoked" && f.message(101).content_text == secret);
  WXDT_CHECK(f.sync().window_changed == 0);
  WXDT_CHECK(f.sync(true).messages.updated == 0);
  WXDT_CHECK(f.message(101).revision == 2 && f.message(102).revision == 3);
}

void test_orphan_recovery() {
  Fixture f;
  f.import_key();
  auto contact = f.storage / "contact/contact.db";
  auto session = f.storage / "session/session.db";
  fs::rename(contact, f.base / "contacts-saved");
  fs::rename(session, f.base / "sessions-saved");
  f.sync(false, ExitCode::Degraded);
  const std::string old_conv = "orphan:" + f.table.substr(4);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    WXDT_CHECK(checked(store.show_messages(old_conv)).messages.size() == 8);
  }
  fs::rename(f.base / "contacts-saved", contact);
  fs::rename(f.base / "sessions-saved", session);
  f.sync();
  WXDT_CHECK(f.message(103).sender == "prefix_sender");
  WXDT_CHECK(f.message(107).quote_uid == f.message(101).msg_uid);
  auto store = checked(Store::open_readonly(f.store_path));
  WXDT_CHECK(checked(store.show_messages(room)).messages.size() == 8);
  WXDT_CHECK(checked(store.show_messages(old_conv)).messages.empty());
}

void test_degraded() {
  Fixture f;
  f.publish("session/session.db","CREATE TABLE session(summary TEXT);",2);
  f.initial += "CREATE TABLE Msg_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa(id INTEGER);";
  f.publish(f.shard0, f.initial, 3);
  f.import_key();
  auto r = f.sync(false, ExitCode::Degraded);
  WXDT_CHECK(r.probe.session_degraded && r.probe.message_degraded && !r.probe.contact_degraded);
  WXDT_CHECK(r.messages.inserted == 9 && r.contacts == 4);
  WXDT_CHECK(f.cli({"doctor","--probe","--json"},5).find("missing_required_fields") != std::string::npos);
  f.publish(f.shard1, f.later, 9);
  f.publish(f.shard0, f.initial + f.insert + "(5,200,1,200,0,NULL,NULL,0,'ok',NULL);", 3);
  WXDT_CHECK(f.cli({"sync","--json"},5).find("KeyNotFound") != std::string::npos);
  WXDT_CHECK(f.message(200).content_text == "ok");
}

void test_window_and_rollback() {
  Fixture f;
  f.initial += "WITH RECURSIVE n(i) AS (VALUES(5) UNION ALL SELECT i+1 FROM n WHERE i<205) "
      "INSERT INTO " + f.table + " SELECT i,1000+i,1,100+i,0,NULL,NULL,0,'batch',NULL FROM n;";
  f.publish(f.shard0, f.initial, 3);
  f.import_key();
  f.sync();
  f.initial += "UPDATE " + f.table + " SET message_content='boundary' WHERE local_id IN (5,6);";
  f.publish(f.shard0, f.initial, 3);
  const auto delta = f.sync();
  WXDT_CHECK(delta.window_checked == 206 && delta.window_changed == 1);
  WXDT_CHECK(f.message(1005).content_text == "batch");
  WXDT_CHECK(f.message(1006).content_text == "boundary");
  f.sync(true);
  WXDT_CHECK(f.message(1005).content_text == "boundary");

  {
    auto store = checked(Store::open_readwrite(f.store_path));
    WXDT_CHECK(store.db().exec(
        "CREATE TRIGGER fail_final BEFORE UPDATE ON accounts BEGIN SELECT RAISE(ABORT,'test'); END;"));
  }
  f.publish(f.shard0, f.initial + f.insert + "(206,1206,1,999,0,NULL,NULL,0,'retry',NULL);", 3);
  auto failed = SyncService::run({f.root, f.out, f.keys, false, false});
  WXDT_CHECK(!failed && failed.error().layer == ErrorLayer::Store);
  {
    auto store = checked(Store::open_readwrite(f.store_path));
    auto cp = checked(store.load_table_checkpoint(account, f.shard0, f.table));
    WXDT_CHECK(cp.max_local_id == 205 && cp.window_hashes.size() == 200);
    WXDT_CHECK(!checked(store.get_message_by_uid(account, compute_msg_uid_by_server_id(account,room,1206))));
    WXDT_CHECK(store.db().exec("DROP TRIGGER fail_final;"));
  }
  WXDT_CHECK(f.sync().messages.inserted == 1);
}

void test_multiple_accounts() {
  Fixture f;
  f.import_key();
  fs::copy(f.root / account, f.root / "another", fs::copy_options::recursive);
  f.cli({"sync"});
  f.cli({"show", room}, 2);
  auto page1 = checked(parse_json(f.cli({"show", room, "--account", account, "--json"})));
  auto page2 = checked(parse_json(f.cli({"show", room, "--account", "another", "--json"})));
  const auto& messages1 = page1.get("messages")->as_array();
  const auto& messages2 = page2.get("messages")->as_array();
  WXDT_CHECK(messages1.size() == 8 && messages2.size() == 8);
  WXDT_CHECK(messages1[0].get("msg_uid")->as_string() != messages2[0].get("msg_uid")->as_string());
}

void test_late_recall_and_fallback() {
  Fixture f;
  f.initial += f.insert +
      "(5,111,10002,80,0,NULL,NULL,0,"
      "'<sysmsg type=\"revokemsg\"><revokemsg><newmsgid>112</newmsgid></revokemsg></sysmsg>',NULL),"
      "(6,0,1,100,0,NULL,NULL,0,'same',NULL),(7,0,1,100,0,NULL,NULL,0,'same',NULL);";
  f.publish(f.shard0, f.initial, 3);
  f.import_key();
  WXDT_CHECK(f.sync().messages.possible_duplicates == 1);
  f.publish(f.shard0, f.initial + f.insert + "(8,112,1,79,0,NULL,NULL,0,'late',NULL);", 3);
  f.sync();
  WXDT_CHECK(f.message(112).status == "revoked");
  auto store = checked(Store::open_readonly(f.store_path));
  auto page = checked(store.show_messages(room, 2));
  WXDT_CHECK(page.messages.size() == 2 && page.messages[0].msg_uid != page.messages[1].msg_uid);
  WXDT_CHECK(page.messages[0].content_text == "same" && page.messages[1].content_text == "same");
}

void test_commands() {
  Fixture f;
  f.cli({"doctor","--probe"},3);
  f.cli({"sessions"},4);
  f.import_key();
  auto probe = f.cli({"doctor","--probe","--json"});
  WXDT_CHECK(checked(parse_json(probe)).get("accounts"));
  WXDT_CHECK(!fs::exists(f.store_path));
  WXDT_CHECK(probe.find("Msg_<32hex>") != std::string::npos);
  WXDT_CHECK(probe.find("type_code_distribution") != std::string::npos);
  WXDT_CHECK(probe.find("idx_Msg_<32hex>") != std::string::npos);
  WXDT_CHECK(probe.find("message_content.zstd") != std::string::npos);
  WXDT_CHECK(probe.find("schema_fingerprint") != std::string::npos);
  auto sync = f.cli({"sync","--full","--json"});
  for (auto& token : std::vector<std::string>{secret, room, account, "PrivateRemark", "session-secret",
          f.table.substr(4), orphan_hash, "wal-only", bytes_to_hex(make_test_raw_key(42))}) {
    WXDT_CHECK(probe.find(token) == std::string::npos && sync.find(token) == std::string::npos);
  }
  auto sessions = checked(parse_json(f.cli({"sessions","--limit","1","--json"})));
  WXDT_CHECK(sessions.as_array().size() == 1 && sessions.as_array()[0].get("conv_id")->as_string() == room);
  auto contacts = checked(parse_json(f.cli({"contacts","--search","private_alias","--json"})));
  WXDT_CHECK(contacts.as_array().size() == 1);
  WXDT_CHECK(f.cli({"contacts","--search","%"}).empty());
  auto page = checked(parse_json(f.cli({"show",room,"--limit","5","--json"})));
  WXDT_CHECK(page.get("messages")->as_array().size() == 5 && page.get("has_more")->as_bool());
  auto older = checked(parse_json(f.cli({"show",room,"--before",page.get("next_cursor")->as_string(),"--json"})));
  WXDT_CHECK(older.get("messages")->as_array().size() == 3 && !older.get("has_more")->as_bool());
  WXDT_CHECK(older.get("messages")->as_array()[0].get("content_text")->as_string() == secret);
  WXDT_CHECK(f.cli({"show",room}).find(secret) != std::string::npos);
  f.cli({"show",room,"--before","bad"},2);
  f.cli({"sessions","--limit","0"},2);
  f.cli({"show","--limit","2"},2);
  f.cli({"sync","--full","--mirror-only"},2);
}

void test_xml_and_types() {
  auto xml = parse_appmsg_xml_safe(R"(<msg><appmsg><type>6</type><title>A &amp; B</title>
      <des><![CDATA[message]]></des><url>offline</url>
      <appattach><filename>doc.txt</filename><fileext>txt</fileext><totallen>19</totallen></appattach>
      </appmsg></msg>)");
  WXDT_CHECK(xml.status == XmlParseStatus::Ok && xml.info.title == "A & B");
  WXDT_CHECK(xml.info.des == "message" && xml.info.file_name == "doc.txt" && xml.info.url == "offline");
  WXDT_CHECK(xml.info.file_size == 19);
  std::string deep;
  for (int i = 0; i < 35; ++i) deep += "<a>";
  for (const auto& input : std::vector<std::string>{
        "<!DOCTYPE a [<!ENTITY b 'boom'>]><appmsg>&b;</appmsg>", "<appmsg>&custom;</appmsg>",
        deep, std::string(262145, 'x')}) {
    RawMessageRow row;
    row.raw_type_code = 49;
    row.content_bytes.assign(input.begin(), input.end());
    auto m = DomainNormalizer().normalize_message("a", "", row);
    WXDT_CHECK(m.parse_status == "xml_security_rejected" && m.content_text == input);
  }
  WXDT_CHECK(parse_appmsg_xml_safe("<appmsg/><other/>").status == XmlParseStatus::Malformed);
  for (int type : {1,3,34,42,43,47,48,49,50,10000,10002}) {
    WXDT_CHECK(classify_raw_message_type(type).known);
  }
  WXDT_CHECK(classify_raw_message_type((6LL << 32) | 49).normalized_type == "app.file");
  WXDT_CHECK(checked(compute_md5_hex("abc")) == "900150983cd24fb0d6963f7d28e17f72");
  std::vector<std::string> warnings;
  auto routes = SchemaAdapter().build_conversation_routes({}, {"name"}, &warnings,
      [](std::string_view) -> Result<std::string> {
        return Error{ErrorLayer::Adapter, ErrorCode::CryptoError, "MD5 unavailable"};
      });
  WXDT_CHECK(routes && !warnings.empty());
}
}  // namespace

void register_p2_tests() {
  register_test("sqlite_integrity", "private_fts_physical_tables", test_private_fts_integrity);
  register_test("p2_domain", "message_profile", test_message_profile);
  register_test("p2_domain", "xml_types_and_provider_failure", test_xml_and_types);
  register_test("p2_sync", "preallocated_sync", test_preallocated_sync);
  register_test("p2_sync", "integer_chatroom_members", test_integer_chatroom_members);
  register_test("p2_sync", "encrypted_shards_and_wal", test_pipeline);
  register_test("p2_sync", "checkpoints_edits_and_recalls", test_incremental);
  register_test("p2_sync", "orphan_recovery", test_orphan_recovery);
  register_test("p2_sync", "source_and_table_isolation", test_degraded);
  register_test("p2_sync", "window_boundary_and_rollback", test_window_and_rollback);
  register_test("p2_sync", "late_recall_and_fallback", test_late_recall_and_fallback);
  register_test("p2_cli", "multiple_accounts", test_multiple_accounts);
  register_test("p2_cli", "commands_pagination_redaction", test_commands);
}

}  // namespace wxdt::test
