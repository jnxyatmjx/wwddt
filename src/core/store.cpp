#include "core/store.h"
#include "core/events.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <set>

#include "core/json_min.h"
#include "core/platform.h"
#include "core/search_index.h"

namespace wxdt {

namespace {

constexpr const char* kStoreSchemaSql = R"SQL(
CREATE TABLE IF NOT EXISTS wxdt_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

INSERT OR IGNORE INTO wxdt_meta(key, value) VALUES ('schema_version', '1');

CREATE TABLE IF NOT EXISTS accounts (
  account_id TEXT PRIMARY KEY,
  self_username TEXT NOT NULL DEFAULT '',
  root_path TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  schema_fingerprint TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ok',
  updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS contacts (
  account_id TEXT NOT NULL,
  username TEXT NOT NULL,
  alias TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  nickname TEXT NOT NULL DEFAULT '',
  display_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'person',
  avatar_ref TEXT NOT NULL DEFAULT '',
  raw_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (account_id, username)
);

CREATE INDEX IF NOT EXISTS idx_contacts_display
  ON contacts(account_id, display_name ASC, username ASC);

CREATE TABLE IF NOT EXISTS chatrooms (
  account_id TEXT NOT NULL,
  username TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  raw_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (account_id, username)
);

CREATE TABLE IF NOT EXISTS chatroom_members (
  account_id TEXT NOT NULL,
  chatroom_username TEXT NOT NULL,
  member_username TEXT NOT NULL,
  group_nickname TEXT NOT NULL DEFAULT '',
  raw_json TEXT NOT NULL DEFAULT '{}',
  member_order INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (account_id, chatroom_username, member_username)
);

CREATE INDEX IF NOT EXISTS idx_chatroom_members_order
  ON chatroom_members(account_id, chatroom_username, member_order ASC);

CREATE TABLE IF NOT EXISTS conversations (
  account_id TEXT NOT NULL,
  conv_id TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'direct',
  display_name TEXT NOT NULL DEFAULT '',
  last_msg_uid TEXT NOT NULL DEFAULT '',
  last_activity INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL DEFAULT '',
  unread INTEGER NOT NULL DEFAULT 0,
  is_orphan INTEGER NOT NULL DEFAULT 0,
  hidden INTEGER NOT NULL DEFAULT 0,
  raw_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (account_id, conv_id)
);

CREATE INDEX IF NOT EXISTS idx_conversations_activity
  ON conversations(account_id, hidden, last_activity DESC, conv_id ASC);

CREATE TABLE IF NOT EXISTS messages (
  account_id TEXT NOT NULL,
  msg_uid TEXT NOT NULL,
  msg_uid_kind TEXT NOT NULL DEFAULT 'local_fallback',
  conv_id TEXT NOT NULL,
  sender TEXT NOT NULL DEFAULT '',
  group_sender_source TEXT NOT NULL DEFAULT '',
  is_self INTEGER NOT NULL DEFAULT 0,
  ts INTEGER NOT NULL DEFAULT 0,
  sort_seq INTEGER NOT NULL DEFAULT 0,
  shard_order INTEGER NOT NULL DEFAULT 0,
  local_id INTEGER NOT NULL DEFAULT 0,
  sort_key TEXT NOT NULL,
  server_id INTEGER NOT NULL DEFAULT 0,
  type TEXT NOT NULL DEFAULT 'unknown',
  subtype TEXT NOT NULL DEFAULT '',
  raw_type_code INTEGER NOT NULL DEFAULT 0,
  content_text TEXT NOT NULL DEFAULT '',
  content_json TEXT NOT NULL DEFAULT '{}',
  quote_uid TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'normal',
  revision INTEGER NOT NULL DEFAULT 1,
  parse_status TEXT NOT NULL DEFAULT 'ok',
  raw_byte_len INTEGER NOT NULL DEFAULT 0,
  content_hash TEXT NOT NULL DEFAULT '',
  source_shard TEXT NOT NULL DEFAULT '',
  source_table TEXT NOT NULL DEFAULT '',
  raw_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (account_id, msg_uid)
);

CREATE INDEX IF NOT EXISTS idx_messages_timeline
  ON messages(account_id, conv_id, sort_key DESC, msg_uid DESC);

CREATE INDEX IF NOT EXISTS idx_messages_server_id
  ON messages(account_id, conv_id, server_id);

CREATE INDEX IF NOT EXISTS idx_messages_fallback
  ON messages(account_id, conv_id, ts, sender, content_hash) WHERE server_id=0;

CREATE TABLE IF NOT EXISTS message_sources (
  account_id TEXT NOT NULL,
  msg_uid TEXT NOT NULL,
  source_shard TEXT NOT NULL,
  source_table TEXT NOT NULL,
  local_id INTEGER NOT NULL,
  PRIMARY KEY(account_id, msg_uid, source_shard, source_table, local_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS recall_targets (
  account_id TEXT NOT NULL,
  conv_id TEXT NOT NULL,
  server_id INTEGER NOT NULL,
  PRIMARY KEY(account_id, conv_id, server_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sync_state (
  account_id TEXT NOT NULL,
  source_db TEXT NOT NULL,
  source_table TEXT NOT NULL,
  max_local_id INTEGER NOT NULL DEFAULT 0,
  window_hashes_json TEXT NOT NULL DEFAULT '{}',
  fingerprint_json TEXT NOT NULL DEFAULT '{}',
  page_hmacs_blob BLOB,
  updated_at TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (account_id, source_db, source_table)
);

CREATE TABLE IF NOT EXISTS media (
  media_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  msg_uid TEXT NOT NULL,
  kind TEXT NOT NULL,
  variant TEXT NOT NULL,
  local_path TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  mime TEXT NOT NULL DEFAULT '',
  width INTEGER,
  height INTEGER,
  duration_ms INTEGER,
  content_hash TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '',
  mtime_ns INTEGER NOT NULL DEFAULT 0,
  ref_json TEXT NOT NULL DEFAULT '{}',
  revision INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_media_msg
  ON media(account_id, msg_uid, variant ASC);

CREATE INDEX IF NOT EXISTS idx_media_account_state
  ON media(account_id, state, media_id ASC);

)SQL";

std::string escape_like_pattern(std::string_view needle) {
  std::string out;
  out.reserve(needle.size() + 4);
  out.push_back('%');
  for (char c : needle) {
    if (c == '\\' || c == '%' || c == '_') {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  out.push_back('%');
  return out;
}

std::string derive_message_summary(
    std::string_view type,
    std::string_view content_text,
    std::string_view parse_status) {
  if (parse_status == "decompress_failed") return "[decompress_failed]";
  if (parse_status == "compressed_unsupported") {
    return "[compressed]";
  }
  if (!content_text.empty()) {
    if (content_text.size() <= 120) {
      return std::string(content_text);
    }
    // Truncate cleanly at UTF-8 codepoint boundary near 120 bytes.
    std::size_t cut = 120;
    while (cut > 0 && (static_cast<unsigned char>(content_text[cut]) & 0xc0u) == 0x80u) {
      --cut;
    }
    return std::string(content_text.substr(0, cut)) + "...";
  }
  if (type == "image") return "[image]";
  if (type == "voice") return "[voice]";
  if (type == "video") return "[video]";
  if (type == "emoji") return "[emoji]";
  if (type == "location") return "[location]";
  if (type == "contact_card") return "[contact_card]";
  if (type == "call") return "[call]";
  return "[" + std::string(type) + "]";
}

}  // namespace

Message Store::read_message_row(const SqliteStmt& stmt) {
  Message m;
  m.account_id = stmt.column_text(0);
  m.msg_uid = stmt.column_text(1);
  m.msg_uid_kind = stmt.column_text(2);
  m.conv_id = stmt.column_text(3);
  m.sender = stmt.column_text(4);
  m.group_sender_source = stmt.column_text(5);
  m.is_self = stmt.column_int64(6) != 0;
  m.ts = stmt.column_int64(7);
  m.sort_seq = stmt.column_int64(8);
  m.shard_order = static_cast<std::uint32_t>(stmt.column_int64(9));
  m.local_id = stmt.column_int64(10);
  m.sort_key = stmt.column_text(11);
  m.server_id = stmt.column_int64(12);
  m.type = stmt.column_text(13);
  m.subtype = stmt.column_text(14);
  m.raw_type_code = stmt.column_int64(15);
  m.content_text = stmt.column_text(16);
  m.content_json = stmt.column_text(17);
  m.quote_uid = stmt.column_text(18);
  m.status = stmt.column_text(19);
  m.revision = stmt.column_int64(20);
  m.parse_status = stmt.column_text(21);
  m.raw_byte_len = stmt.column_int64(22);
  m.content_hash = stmt.column_text(23);
  m.source_shard = stmt.column_text(24);
  m.source_table = stmt.column_text(25);
  m.raw_json = stmt.column_text(26);
  return m;
}

namespace {
constexpr const char* kMessageSelectCols =
    "account_id, msg_uid, msg_uid_kind, conv_id, sender, group_sender_source, "
    "is_self, ts, sort_seq, shard_order, local_id, sort_key, server_id, "
    "type, subtype, raw_type_code, content_text, content_json, quote_uid, "
    "status, revision, parse_status, raw_byte_len, content_hash, "
    "source_shard, source_table, raw_json";

}  // namespace

Result<Store> Store::open_readwrite(const std::filesystem::path& store_path) {
  auto db_res = SqliteDb::open_readwrite_store(store_path);
  if (!db_res.ok()) {
    return db_res.error();
  }
  Store s(std::move(db_res.value()), store_path);
  auto init_res = s.init_schema();
  if (!init_res.ok()) {
    return init_res.error();
  }
  // Re-verify file permissions after schema initialization writes pages.
  auto perm_res = ensure_private_file_permissions(store_path);
  if (!perm_res.ok()) {
    return perm_res.error();
  }
  return s;
}

Result<Store> Store::open_readonly(const std::filesystem::path& store_path) {
  std::error_code ec;
  if (!std::filesystem::exists(store_path, ec) || ec) {
    return Error{ErrorLayer::Store, ErrorCode::StoreNotFound,
                 "Normalized store database not found (" + path_to_utf8(store_path) +
                     "); run 'wxdt sync' first"};
  }
  auto perm_res = verify_private_permissions(store_path, false);
  if (!perm_res.ok()) {
    return perm_res.error();
  }
  auto db_res = SqliteDb::open_readonly(store_path, ErrorLayer::Store);
  if (!db_res.ok()) {
    return db_res.error();
  }
  if (auto r = SearchIndex::initialize(db_res.value(), false); !r) return r.error();
  return Store(std::move(db_res.value()), store_path);
}

Result<void> Store::init_schema() {
  if (auto r = db_.exec(kStoreSchemaSql); !r) return r;
  if (auto r = initialize_events(db_); !r) return r;
  return SearchIndex::initialize(db_, true);
}

Result<void> Store::upsert_account(const AccountRecord& account) {
  auto stmt_res = db_.prepare(
      "INSERT INTO accounts("
      "  account_id, self_username, root_path, platform, schema_fingerprint, status, updated_at"
      ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) "
      "ON CONFLICT(account_id) DO UPDATE SET "
      "  self_username = excluded.self_username,"
      "  root_path = excluded.root_path,"
      "  platform = excluded.platform,"
      "  schema_fingerprint = excluded.schema_fingerprint,"
      "  status = excluded.status,"
      "  updated_at = excluded.updated_at;");
  if (!stmt_res.ok()) return stmt_res.error();
  auto& st = stmt_res.value();

  const std::string ts = account.updated_at.empty() ? current_utc_iso8601() : account.updated_at;
  if (auto r = st.bind_text(1, account.account_id); !r.ok()) return r;
  if (auto r = st.bind_text(2, account.self_username); !r.ok()) return r;
  if (auto r = st.bind_text(3, account.root_path); !r.ok()) return r;
  if (auto r = st.bind_text(4, account.platform); !r.ok()) return r;
  if (auto r = st.bind_text(5, account.schema_fingerprint); !r.ok()) return r;
  if (auto r = st.bind_text(6, account.status); !r.ok()) return r;
  if (auto r = st.bind_text(7, ts); !r.ok()) return r;
  return st.step_done();
}

Result<void> Store::upsert_contacts(const std::vector<Contact>& contacts) {
  if (contacts.empty()) {
    return Result<void>::success();
  }
  auto stmt_res = db_.prepare(
      "INSERT INTO contacts("
      "  account_id, username, alias, remark, nickname, display_name, kind, avatar_ref, raw_json"
      ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) "
      "ON CONFLICT(account_id, username) DO UPDATE SET "
      "  alias = excluded.alias,"
      "  remark = excluded.remark,"
      "  nickname = excluded.nickname,"
      "  display_name = excluded.display_name,"
      "  kind = excluded.kind,"
      "  avatar_ref = excluded.avatar_ref,"
      "  raw_json = excluded.raw_json;");
  if (!stmt_res.ok()) return stmt_res.error();
  auto& st = stmt_res.value();

  for (const auto& c : contacts) {
    if (auto r = st.reset(true); !r.ok()) return r;
    if (auto r = st.bind_text(1, c.account_id); !r.ok()) return r;
    if (auto r = st.bind_text(2, c.username); !r.ok()) return r;
    if (auto r = st.bind_text(3, c.alias); !r.ok()) return r;
    if (auto r = st.bind_text(4, c.remark); !r.ok()) return r;
    if (auto r = st.bind_text(5, c.nickname); !r.ok()) return r;
    if (auto r = st.bind_text(6, c.display_name); !r.ok()) return r;
    if (auto r = st.bind_text(7, c.kind); !r.ok()) return r;
    if (auto r = st.bind_text(8, c.avatar_ref); !r.ok()) return r;
    if (auto r = st.bind_text(9, c.raw_json); !r.ok()) return r;
    if (auto r = st.step_done(); !r.ok()) return r;
  }
  return Result<void>::success();
}

Result<void> Store::upsert_chatrooms(const std::vector<Chatroom>& chatrooms) {
  if (chatrooms.empty()) {
    return Result<void>::success();
  }
  auto room_stmt_res = db_.prepare(
      "INSERT INTO chatrooms(account_id, username, name, owner, raw_json) "
      "VALUES (?1, ?2, ?3, ?4, ?5) "
      "ON CONFLICT(account_id, username) DO UPDATE SET "
      "  name = CASE WHEN excluded.name != '' THEN excluded.name ELSE chatrooms.name END,"
      "  owner = CASE WHEN excluded.owner != '' THEN excluded.owner ELSE chatrooms.owner END,"
      "  raw_json = excluded.raw_json;");
  if (!room_stmt_res.ok()) return room_stmt_res.error();
  auto& room_st = room_stmt_res.value();

  auto del_mem_res = db_.prepare(
      "DELETE FROM chatroom_members WHERE account_id = ?1 AND chatroom_username = ?2;");
  if (!del_mem_res.ok()) return del_mem_res.error();
  auto& del_st = del_mem_res.value();

  auto ins_mem_res = db_.prepare(
      "INSERT OR REPLACE INTO chatroom_members("
      "  account_id, chatroom_username, member_username, group_nickname, member_order, raw_json"
      ") VALUES (?1, ?2, ?3, ?4, ?5, ?6);");
  if (!ins_mem_res.ok()) return ins_mem_res.error();
  auto& ins_st = ins_mem_res.value();

  for (const auto& cr : chatrooms) {
    if (auto r = room_st.reset(true); !r.ok()) return r;
    if (auto r = room_st.bind_text(1, cr.account_id); !r.ok()) return r;
    if (auto r = room_st.bind_text(2, cr.username); !r.ok()) return r;
    if (auto r = room_st.bind_text(3, cr.name); !r.ok()) return r;
    if (auto r = room_st.bind_text(4, cr.owner); !r.ok()) return r;
    if (auto r = room_st.bind_text(5, cr.raw_json); !r.ok()) return r;
    if (auto r = room_st.step_done(); !r.ok()) return r;

    if (!cr.members.empty()) {
      if (auto r = del_st.reset(true); !r.ok()) return r;
      if (auto r = del_st.bind_text(1, cr.account_id); !r.ok()) return r;
      if (auto r = del_st.bind_text(2, cr.username); !r.ok()) return r;
      if (auto r = del_st.step_done(); !r.ok()) return r;

      for (std::size_t idx = 0; idx < cr.members.size(); ++idx) {
        const auto& m = cr.members[idx];
        if (auto r = ins_st.reset(true); !r.ok()) return r;
        if (auto r = ins_st.bind_text(1, cr.account_id); !r.ok()) return r;
        if (auto r = ins_st.bind_text(2, cr.username); !r.ok()) return r;
        if (auto r = ins_st.bind_text(3, m.username); !r.ok()) return r;
        if (auto r = ins_st.bind_text(4, m.group_nickname); !r.ok()) return r;
        if (auto r = ins_st.bind_int64(5, static_cast<std::int64_t>(idx)); !r.ok()) return r;
        if (auto r = ins_st.bind_text(6, m.raw_json); !r) return r;
        if (auto r = ins_st.step_done(); !r.ok()) return r;
      }
    }
  }
  return Result<void>::success();
}

Result<void> Store::upsert_conversations(const std::vector<Conversation>& conversations, bool synthesized) {
  if (conversations.empty()) {
    return Result<void>::success();
  }
  auto stmt_res = db_.prepare(
      "INSERT INTO conversations("
      "  account_id, conv_id, kind, display_name, last_msg_uid, last_activity,"
      "  summary, unread, is_orphan, hidden, raw_json"
      ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) "
      "ON CONFLICT(account_id, conv_id) DO UPDATE SET "
      "  kind = excluded.kind,"
      "  display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name "
      "                      ELSE conversations.display_name END,"
      "  last_msg_uid = CASE WHEN excluded.last_msg_uid != '' THEN excluded.last_msg_uid "
      "                      ELSE conversations.last_msg_uid END,"
      "  last_activity = MAX(conversations.last_activity, excluded.last_activity),"
      "  summary = CASE WHEN excluded.summary != '' AND (conversations.summary='' "
      "                  OR excluded.last_activity >= conversations.last_activity) "
      "                  THEN excluded.summary "
      "                 ELSE conversations.summary END,"
      "  unread = CASE WHEN ?12 THEN conversations.unread ELSE excluded.unread END,"
      "  is_orphan = excluded.is_orphan,"
      "  raw_json = CASE WHEN ?12 THEN conversations.raw_json ELSE excluded.raw_json END;");
  if (!stmt_res.ok()) return stmt_res.error();
  auto& st = stmt_res.value();

  for (const auto& conv : conversations) {
    if (auto r = st.reset(true); !r.ok()) return r;
    if (auto r = st.bind_text(1, conv.account_id); !r.ok()) return r;
    if (auto r = st.bind_text(2, conv.conv_id); !r.ok()) return r;
    if (auto r = st.bind_text(3, conv.kind); !r.ok()) return r;
    if (auto r = st.bind_text(4, conv.display_name); !r.ok()) return r;
    if (auto r = st.bind_text(5, conv.last_msg_uid); !r.ok()) return r;
    if (auto r = st.bind_int64(6, conv.last_activity); !r.ok()) return r;
    if (auto r = st.bind_text(7, conv.summary); !r.ok()) return r;
    if (auto r = st.bind_int64(8, conv.unread); !r.ok()) return r;
    if (auto r = st.bind_int(9, conv.is_orphan ? 1 : 0); !r.ok()) return r;
    if (auto r = st.bind_int(10, conv.hidden ? 1 : 0); !r.ok()) return r;
    if (auto r = st.bind_text(11, conv.raw_json); !r.ok()) return r;
    if (auto r = st.bind_int(12, synthesized ? 1 : 0); !r) return r;
    if (auto r = st.step_done(); !r.ok()) return r;
  }
  return Result<void>::success();
}

Result<UpsertBatchStats> Store::upsert_messages(const std::vector<Message>& messages) {
  UpsertBatchStats stats;
  if (messages.empty()) {
    return stats;
  }

  auto sel_res = db_.prepare(
      "SELECT content_hash, status, revision, shard_order, local_id, source_shard,"
      "       type, sort_key, raw_json, group_sender_source, quote_uid, parse_status,"
      "       CASE WHEN type='app.chat_history' THEN content_json END,"
      "       CASE WHEN type='app.quote' THEN content_text END "
      "FROM messages WHERE account_id = ?1 AND msg_uid = ?2;");
  if (!sel_res.ok()) return sel_res.error();
  auto& sel_st = sel_res.value();

  auto ins_res = db_.prepare(
      "INSERT INTO messages("
      "  account_id, msg_uid, msg_uid_kind, conv_id, sender, group_sender_source,"
      "  is_self, ts, sort_seq, shard_order, local_id, sort_key, server_id,"
      "  type, subtype, raw_type_code, content_text, content_json, quote_uid,"
      "  status, revision, parse_status, raw_byte_len, content_hash,"
      "  source_shard, source_table, raw_json"
      ") VALUES ("
      "  ?1, ?2, ?3, ?4, ?5, ?6,"
      "  ?7, ?8, ?9, ?10, ?11, ?12, ?13,"
      "  ?14, ?15, ?16, ?17, ?18, ?19,"
      "  CASE WHEN ?13<>0 AND EXISTS(SELECT 1 FROM recall_targets "
      "    WHERE account_id=?1 AND conv_id=?4 AND server_id=?13) "
      "    THEN 'revoked' ELSE ?20 END, 1, ?21, ?22, ?23,"
      "  ?24, ?25, ?26"
      ");");
  if (!ins_res.ok()) return ins_res.error();
  auto& ins_st = ins_res.value();

  // Keep source aliases for server-ID duplicates, including the original shard.
  auto alias = db_.prepare(
      "INSERT OR IGNORE INTO message_sources VALUES (?1, ?2, ?3, ?4, ?5);");
  if (!alias) return alias.error();
  auto possible_duplicate = db_.prepare(
      "SELECT 1 FROM messages WHERE account_id=?1 AND conv_id=?2 AND ts=?3 "
      "AND sender=?4 AND content_hash=?5 AND server_id=0 AND msg_uid<>?6 LIMIT 1;");
  if (!possible_duplicate) return possible_duplicate.error();

  auto upd_full_res = db_.prepare(
      "UPDATE messages SET "
      "  sender = ?3, group_sender_source = ?4, is_self = ?5,"
      "  ts = ?6, sort_seq = ?7, shard_order = ?8, local_id = ?9, sort_key = ?10,"
      "  type = ?11, subtype = ?12, raw_type_code = ?13,"
      "  content_text = ?14, content_json = ?15, quote_uid = ?16,"
      "  status = ?17, revision = ?18, parse_status = ?19, raw_byte_len = ?20,"
      "  content_hash = ?21, source_shard = ?22, source_table = ?23, raw_json = ?24 "
      "WHERE account_id = ?1 AND msg_uid = ?2;");
  if (!upd_full_res.ok()) return upd_full_res.error();
  auto& upd_full_st = upd_full_res.value();

  auto rev_target_res = db_.prepare(
      "UPDATE messages SET status = 'revoked', revision = revision + 1 "
      "WHERE account_id = ?1 AND conv_id = ?2 AND server_id = ?3 AND status != 'revoked' "
      "  AND msg_uid != ?4;");
  if (!rev_target_res.ok()) return rev_target_res.error();
  auto& rev_target_st = rev_target_res.value();

  auto mark_revoked = db_.prepare(
      "UPDATE messages SET status='revoked', revision=revision+1 "
      "WHERE account_id=?1 AND msg_uid=?2;");
  if (!mark_revoked) return mark_revoked.error();
  auto remember = db_.prepare("INSERT OR IGNORE INTO recall_targets VALUES (?1, ?2, ?3);");
  if (!remember) return remember.error();

  for (const auto& m : messages) {
    if (m.server_id != 0) {
      auto& st = alias.value();
      if (auto r = st.reset(true); !r) return r.error();
      if (auto r = st.bind_text(1, m.account_id); !r) return r.error();
      if (auto r = st.bind_text(2, m.msg_uid); !r) return r.error();
      if (auto r = st.bind_text(3, m.source_shard); !r) return r.error();
      if (auto r = st.bind_text(4, m.source_table); !r) return r.error();
      if (auto r = st.bind_int64(5, m.local_id); !r) return r.error();
      if (auto r = st.step_done(); !r) return r.error();
    }

    if (auto r = sel_st.reset(true); !r.ok()) return r.error();
    if (auto r = sel_st.bind_text(1, m.account_id); !r.ok()) return r.error();
    if (auto r = sel_st.bind_text(2, m.msg_uid); !r.ok()) return r.error();
    auto exists_res = sel_st.step();
    if (!exists_res.ok()) return exists_res.error();

    if (!exists_res.value()) {
      if (m.server_id == 0) {
        auto& st = possible_duplicate.value();
        if (auto r = st.reset(true); !r) return r.error();
        if (auto r = st.bind_text(1, m.account_id); !r) return r.error();
        if (auto r = st.bind_text(2, m.conv_id); !r) return r.error();
        if (auto r = st.bind_int64(3, m.ts); !r) return r.error();
        if (auto r = st.bind_text(4, m.sender); !r) return r.error();
        if (auto r = st.bind_text(5, m.content_hash); !r) return r.error();
        if (auto r = st.bind_text(6, m.msg_uid); !r) return r.error();
        auto hit = st.step();
        if (!hit) return hit.error();
        if (hit.value()) ++stats.possible_duplicates;
      }
      if (auto r = ins_st.reset(true); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(1, m.account_id); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(2, m.msg_uid); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(3, m.msg_uid_kind); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(4, m.conv_id); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(5, m.sender); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(6, m.group_sender_source); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int(7, m.is_self ? 1 : 0); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(8, m.ts); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(9, m.sort_seq); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(10, m.shard_order); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(11, m.local_id); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(12, m.sort_key); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(13, m.server_id); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(14, m.type); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(15, m.subtype); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(16, m.raw_type_code); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(17, m.content_text); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(18, m.content_json); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(19, m.quote_uid); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(20, m.status); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(21, m.parse_status); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(22, m.raw_byte_len); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(23, m.content_hash); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(24, m.source_shard); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(25, m.source_table); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(26, m.raw_json); !r.ok()) return r.error();
      if (auto r = ins_st.step_done(); !r.ok()) return r.error();
      ++stats.inserted;
    } else {
      const std::string ex_hash = sel_st.column_text(0);
      const std::string ex_status = sel_st.column_text(1);
      const std::int64_t ex_rev = sel_st.column_int64(2);
      const auto ex_shard_order = static_cast<std::uint32_t>(sel_st.column_int64(3));
      const std::int64_t ex_local_id = sel_st.column_int64(4);
      const std::string ex_source_shard = sel_st.column_text(5);
      const std::string ex_type = sel_st.column_text(6);

      // A recall may replace the row with a nonempty placeholder. Never overwrite
      // an archived body with that placeholder or resurrect it from an older shard.
      const auto ex_parse = sel_st.column_text(11);
      if (ex_status == "revoked") {
        // Only reparse the identical archived source, keeping its revoked status.
        if (m.content_hash != ex_hash || m.source_shard != ex_source_shard ||
            (ex_parse != "compressed_unsupported" && ex_parse != "decompress_failed") ||
            ex_parse == m.parse_status) {
          ++stats.unchanged;
          continue;
        }
      } else if (m.status == "revoked" || (ex_type != "revoke" && m.type == "revoke")) {
        auto& mark = mark_revoked.value();
        if (auto r = mark.reset(true); !r) return r.error();
        if (auto r = mark.bind_text(1, m.account_id); !r) return r.error();
        if (auto r = mark.bind_text(2, m.msg_uid); !r) return r.error();
        if (auto r = mark.step_done(); !r) return r.error();
        ++stats.updated;
        continue;
      }
      if (m.source_shard != ex_source_shard) {
        ++stats.deduplicated;
        if (m.shard_order < ex_shard_order ||
            (m.shard_order == ex_shard_order && m.local_id < ex_local_id)) {
          ++stats.unchanged;
          continue;
        }
      }
      const bool changed = m.content_hash != ex_hash;
      // A parser upgrade can change the projection without changing source bytes.
      if (!changed && m.parse_status == ex_parse && m.source_shard == ex_source_shard &&
          m.sort_key == sel_st.column_text(7) && m.raw_json == sel_st.column_text(8) &&
          m.group_sender_source == sel_st.column_text(9) && m.quote_uid == sel_st.column_text(10) &&
          (m.type != "app.chat_history" || m.content_json == sel_st.column_text(12)) &&
          (m.type != "app.quote" || m.content_text == sel_st.column_text(13))) {
        ++stats.unchanged;
        continue;
      }
      const std::int64_t next_rev = ex_rev + (changed ? 1 : 0);

      if (auto r = upd_full_st.reset(true); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(1, m.account_id); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(2, m.msg_uid); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(3, m.sender); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(4, m.group_sender_source); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int(5, m.is_self ? 1 : 0); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int64(6, m.ts); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int64(7, m.sort_seq); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int64(8, m.shard_order); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int64(9, m.local_id); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(10, m.sort_key); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(11, m.type); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(12, m.subtype); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int64(13, m.raw_type_code); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(14, m.content_text); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(15, m.content_json); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(16, m.quote_uid); !r.ok()) return r.error();
      const auto& status = ex_status == "revoked" ? ex_status : m.status;
      if (auto r = upd_full_st.bind_text(17, status); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int64(18, next_rev); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(19, m.parse_status); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_int64(20, m.raw_byte_len); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(21, m.content_hash); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(22, m.source_shard); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(23, m.source_table); !r.ok()) return r.error();
      if (auto r = upd_full_st.bind_text(24, m.raw_json); !r.ok()) return r.error();
      if (auto r = upd_full_st.step_done(); !r.ok()) return r.error();
      if (changed) ++stats.updated;
      else ++stats.unchanged;
    }

    // If this row is a 10002 <revokemsg> notice referencing an earlier server_id, mark target revoked
    // while keeping target's original content intact!
    if (m.revoked_target_server_id != 0 && m.revoked_target_server_id != m.server_id) {
      // The target may be in a later shard or arrive on a subsequent sync.
      auto& st = remember.value();
      if (auto r = st.reset(true); !r) return r.error();
      if (auto r = st.bind_text(1, m.account_id); !r) return r.error();
      if (auto r = st.bind_text(2, m.conv_id); !r) return r.error();
      if (auto r = st.bind_int64(3, m.revoked_target_server_id); !r) return r.error();
      if (auto r = st.step_done(); !r) return r.error();
      if (auto r = rev_target_st.reset(true); !r.ok()) return r.error();
      if (auto r = rev_target_st.bind_text(1, m.account_id); !r.ok()) return r.error();
      if (auto r = rev_target_st.bind_text(2, m.conv_id); !r.ok()) return r.error();
      if (auto r = rev_target_st.bind_int64(3, m.revoked_target_server_id); !r.ok()) {
        return r.error();
      }
      if (auto r = rev_target_st.bind_text(4, m.msg_uid); !r.ok()) return r.error();
      if (auto r = rev_target_st.step_done(); !r.ok()) return r.error();
      const int n = db_.changes();
      if (n > 0) {
        stats.revoked_by_notice += static_cast<std::size_t>(n);
      }
    }
  }

  return stats;
}

Result<void> Store::consolidate_conversations(
    std::string_view account_id,
    const SchemaProfile& profile, std::map<std::string, Conversation> sessions) {
  DomainNormalizer normalizer(profile);

  // Load contact & chatroom display names for this account.
  std::map<std::string, std::string> display_map;
  {
    auto st_res = db_.prepare(
        "SELECT username, display_name FROM contacts WHERE account_id = ?1;");
    if (!st_res.ok()) return st_res.error();
    auto& st = st_res.value();
    if (auto r = st.bind_text(1, account_id); !r.ok()) return r;
    while (true) {
      auto sr = st.step();
      if (!sr.ok()) return sr.error();
      if (!sr.value()) break;
      display_map[st.column_text(0)] = st.column_text(1);
    }
  }
  {
    auto st_res = db_.prepare(
        "SELECT username, name FROM chatrooms WHERE account_id = ?1;");
    if (!st_res.ok()) return st_res.error();
    auto& st = st_res.value();
    if (auto r = st.bind_text(1, account_id); !r.ok()) return r;
    while (true) {
      auto sr = st.step();
      if (!sr.ok()) return sr.error();
      if (!sr.value()) break;
      const std::string u = st.column_text(0);
      const std::string n = st.column_text(1);
      if (!n.empty() && display_map.find(u) == display_map.end()) {
        display_map[u] = n;
      }
    }
  }

  // Gather all distinct conv_ids from messages for this account.
  std::vector<std::string> msg_convs;
  {
    auto st_res = db_.prepare(
        "SELECT DISTINCT conv_id FROM messages WHERE account_id = ?1;");
    if (!st_res.ok()) return st_res.error();
    auto& st = st_res.value();
    if (auto r = st.bind_text(1, account_id); !r.ok()) return r;
    while (true) {
      auto sr = st.step();
      if (!sr.ok()) return sr.error();
      if (!sr.value()) break;
      msg_convs.push_back(st.column_text(0));
    }
  }

  auto latest_msg_res = db_.prepare(
      "SELECT msg_uid, ts, type, content_text, parse_status "
      "FROM messages WHERE account_id = ?1 AND conv_id = ?2 "
      "ORDER BY sort_key DESC, msg_uid DESC LIMIT 1;");
  if (!latest_msg_res.ok()) return latest_msg_res.error();
  auto& latest_st = latest_msg_res.value();

  std::vector<Conversation> synthesized;
  for (const auto& cid : msg_convs) {
    if (auto r = latest_st.reset(true); !r.ok()) return r;
    if (auto r = latest_st.bind_text(1, account_id); !r.ok()) return r;
    if (auto r = latest_st.bind_text(2, cid); !r.ok()) return r;
    auto sr = latest_st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) continue;

    Conversation c;
    c.account_id = std::string(account_id);
    c.conv_id = cid;
    c.is_orphan = (cid.rfind("orphan:", 0) == 0);
    c.kind = normalizer.classify_conversation_kind(cid, c.is_orphan);
    c.last_msg_uid = latest_st.column_text(0);
    c.last_activity = latest_st.column_int64(1);
    c.summary = derive_message_summary(
        latest_st.column_text(2),
        latest_st.column_text(3),
        latest_st.column_text(4));

    if (c.is_orphan) {
      const std::string short_hash = cid.size() >= 15 ? cid.substr(7, 8) : cid;
      c.display_name = "[orphan:" + short_hash + "]";
    } else if (auto dit = display_map.find(cid); dit != display_map.end() && !dit->second.empty()) {
      c.display_name = dit->second;
    } else {
      c.display_name = cid;
    }
    // Merge the session and fallback before writing so a reconciliation cannot
    // publish two transient summaries (or oscillate on equal timestamps).
    auto session = sessions.find(cid);
    if (session == sessions.end()) {
      synthesized.push_back(std::move(c));
    } else {
      auto& row = session->second;
      row.last_msg_uid = c.last_msg_uid;
      if (row.summary.empty() || c.last_activity >= row.last_activity) row.summary = c.summary;
      row.last_activity = std::max(row.last_activity, c.last_activity);
    }
  }

  std::vector<Conversation> merged;
  for (auto& pair : sessions) merged.push_back(std::move(pair.second));
  if (auto r = upsert_conversations(merged); !r) return r;
  return upsert_conversations(synthesized, true);
}

// A previous degraded sync may have imported the table before its username
// became known. Move the archive, including already recalled bodies, before
// re-reading the table with the new sender and quote context.
Result<bool> Store::resolve_orphan(std::string_view account_id, const ConversationRoute& route) {
  if (route.is_orphan) return false;
  const auto orphan = "orphan:" + route.table_hash_lower;
  auto select = db_.prepare(
      "SELECT msg_uid, server_id, source_shard, local_id, ts FROM messages "
      "WHERE account_id=?1 AND conv_id=?2;");
  if (!select) return select.error();
  auto& st = select.value();
  if (auto r = st.bind_text(1, account_id); !r) return r.error();
  if (auto r = st.bind_text(2, orphan); !r) return r.error();
  std::vector<std::pair<std::string, std::string>> remap;
  while (true) {
    auto row = st.step();
    if (!row) return row.error();
    if (!row.value()) break;
    const auto sid = st.column_int64(1);
    auto uid = sid ? compute_msg_uid_by_server_id(account_id, route.conv_id, sid)
                   : compute_msg_uid_fallback(account_id, route.conv_id, st.column_text(2),
                                               st.column_int64(3), st.column_int64(4));
    remap.emplace_back(st.column_text(0), std::move(uid));
  }
  if (remap.empty()) return false;

  for (const char* sql : {
           "UPDATE messages SET msg_uid=?3,conv_id=?4 WHERE account_id=?1 AND msg_uid=?2;",
           "UPDATE message_sources SET msg_uid=?3 WHERE account_id=?1 AND msg_uid=?2;"}) {
    auto update = db_.prepare(sql);
    if (!update) return update.error();
    auto& stmt = update.value();
    for (const auto& [old_uid, new_uid] : remap) {
      if (auto r = stmt.reset(true); !r) return r.error();
      if (auto r = stmt.bind_text(1, account_id); !r) return r.error();
      if (auto r = stmt.bind_text(2, old_uid); !r) return r.error();
      if (auto r = stmt.bind_text(3, new_uid); !r) return r.error();
      if (sqlite3_bind_parameter_count(stmt.raw()) == 4) {
        if (auto r = stmt.bind_text(4, route.conv_id); !r) return r.error();
      }
      if (auto r = stmt.step_done(); !r) return r.error();
    }
  }
  {
    auto sel_m = db_.prepare(
        "SELECT media_id, kind, variant FROM media WHERE account_id=?1 AND msg_uid=?2;");
    if (!sel_m) return sel_m.error();
    auto upd_m = db_.prepare(
        "UPDATE media SET media_id=?2, msg_uid=?3 WHERE media_id=?1;");
    if (!upd_m) return upd_m.error();
    for (const auto& [old_uid, new_uid] : remap) {
      if (auto r = sel_m.value().reset(true); !r) return r.error();
      if (auto r = sel_m.value().bind_text(1, account_id); !r) return r.error();
      if (auto r = sel_m.value().bind_text(2, old_uid); !r) return r.error();
      std::vector<std::pair<std::string, std::string>> m_remap;
      while (true) {
        auto mr = sel_m.value().step();
        if (!mr) return mr.error();
        if (!mr.value()) break;
        const std::string old_mid = sel_m.value().column_text(0);
        const std::string new_mid = compute_media_id(
            account_id, new_uid, sel_m.value().column_text(1), sel_m.value().column_text(2));
        m_remap.emplace_back(old_mid, new_mid);
      }
      for (const auto& [old_mid, new_mid] : m_remap) {
        if (auto r = upd_m.value().reset(true); !r) return r.error();
        if (auto r = upd_m.value().bind_text(1, old_mid); !r) return r.error();
        if (auto r = upd_m.value().bind_text(2, new_mid); !r) return r.error();
        if (auto r = upd_m.value().bind_text(3, new_uid); !r) return r.error();
        if (auto r = upd_m.value().step_done(); !r) return r.error();
      }
    }
  }
  auto recalls = db_.prepare(
      "UPDATE recall_targets SET conv_id=?3 WHERE account_id=?1 AND conv_id=?2;");
  if (!recalls) return recalls.error();
  if (auto r = recalls.value().bind_text(1, account_id); !r) return r.error();
  if (auto r = recalls.value().bind_text(2, orphan); !r) return r.error();
  if (auto r = recalls.value().bind_text(3, route.conv_id); !r) return r.error();
  if (auto r = recalls.value().step_done(); !r) return r.error();

  auto del = db_.prepare("DELETE FROM conversations WHERE account_id=?1 AND conv_id=?2 AND is_orphan=1;");
  if (!del) return del.error();
  if (auto r = del.value().bind_text(1, account_id); !r) return r.error();
  if (auto r = del.value().bind_text(2, orphan); !r) return r.error();
  if (auto r = del.value().step_done(); !r) return r.error();
  return true;
}

// --- Checkpoints ---

Result<std::optional<MirrorCheckpoint>> Store::load_db_checkpoint(
    std::string_view account_id,
    std::string_view source_db) const {
  auto st_res = db_.prepare(
      "SELECT fingerprint_json, page_hmacs_blob FROM sync_state "
      "WHERE account_id = ?1 AND source_db = ?2 AND source_table = '';");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  if (auto r = st.bind_text(2, source_db); !r.ok()) return r.error();
  auto sr = st.step();
  if (!sr.ok()) return sr.error();
  if (!sr.value()) {
    return std::optional<MirrorCheckpoint>{};
  }

  auto fp_json = parse_json(st.column_text(0));
  if (!fp_json.ok() || !fp_json.value().is_object()) {
    return std::optional<MirrorCheckpoint>{};
  }
  const JsonValue& fp = fp_json.value();

  MirrorCheckpoint cp;
  if (const auto* v = fp.get("db_size"); v != nullptr && v->is_int()) {
    cp.fingerprint.db_size = static_cast<std::uint64_t>(v->as_int());
  }
  if (const auto* v = fp.get("db_mtime_ns"); v != nullptr && v->is_int()) {
    cp.fingerprint.db_mtime_ns = static_cast<std::uint64_t>(v->as_int());
  }
  if (const auto* v = fp.get("db_salt_hex"); v != nullptr && v->is_string()) {
    std::vector<std::uint8_t> sb;
    if (hex_to_bytes(v->as_string(), sb) && !sb.empty() && sb.size() <= CipherParams::kSaltSize) {
      std::memcpy(cp.fingerprint.db_salt.data(), sb.data(), sb.size());
      cp.fingerprint.db_salt_len = static_cast<std::uint32_t>(sb.size());
    }
  }
  if (const auto* v = fp.get("db_page1_hmac_hex"); v && v->is_string()) {
    std::vector<std::uint8_t> tag;
    if (hex_to_bytes(v->as_string(), tag) && tag.size() == CipherParams::kHmacSize) {
      std::memcpy(cp.fingerprint.db_page1_hmac.data(), tag.data(), tag.size());
    }
  }
  if (const auto* v = fp.get("wal_exists"); v != nullptr && v->is_bool()) {
    cp.fingerprint.wal_exists = v->as_bool();
  }
  if (const auto* v = fp.get("wal_size"); v != nullptr && v->is_int()) {
    cp.fingerprint.wal_size = static_cast<std::uint64_t>(v->as_int());
  }
  if (const auto* v = fp.get("wal_mtime_ns"); v != nullptr && v->is_int()) {
    cp.fingerprint.wal_mtime_ns = static_cast<std::uint64_t>(v->as_int());
  }
  if (const auto* v = fp.get("wal_header_hex"); v != nullptr && v->is_string()) {
    std::vector<std::uint8_t> wb;
    if (hex_to_bytes(v->as_string(), wb) && !wb.empty() && wb.size() <= kWalHeaderSize) {
      std::memcpy(cp.fingerprint.wal_header.data(), wb.data(), wb.size());
      cp.fingerprint.wal_header_len = static_cast<std::uint32_t>(wb.size());
    }
  }
  if (const auto* v = fp.get("integrity_check"); v && v->is_string()) {
    cp.integrity_status = v->as_string();
  }
  if (const auto* v = fp.get("output_pages"); v != nullptr && v->is_int() && v->as_int() >= 0) {
    cp.output_pages = static_cast<std::uint32_t>(v->as_int());
  }

  const std::vector<std::uint8_t> blob = st.column_blob(1);
  if (cp.output_pages == 0 || blob.size() != static_cast<std::size_t>(cp.output_pages) *
                                                 CipherParams::kHmacSize) {
    return std::optional<MirrorCheckpoint>{};
  }
  cp.page_hmacs.resize(cp.output_pages);
  for (std::uint32_t i = 0; i < cp.output_pages; ++i) {
    std::memcpy(cp.page_hmacs[i].data(),
                blob.data() + static_cast<std::size_t>(i) * CipherParams::kHmacSize,
                CipherParams::kHmacSize);
  }
  return std::optional<MirrorCheckpoint>(std::move(cp));
}

Result<void> Store::save_db_checkpoint(
    std::string_view account_id,
    std::string_view source_db,
    const MirrorCheckpoint& cp) {
  JsonValue fp = JsonValue::make_object();
  fp.set("db_size", JsonValue::make_int(static_cast<std::int64_t>(cp.fingerprint.db_size)));
  fp.set("db_mtime_ns",
         JsonValue::make_int(static_cast<std::int64_t>(cp.fingerprint.db_mtime_ns)));
  fp.set("db_salt_hex",
         JsonValue::make_string(bytes_to_hex(Span<const std::uint8_t>(
             cp.fingerprint.db_salt.data(), cp.fingerprint.db_salt_len))));
  fp.set("db_page1_hmac_hex", JsonValue::make_string(bytes_to_hex(cp.fingerprint.db_page1_hmac)));
  fp.set("wal_exists", JsonValue::make_bool(cp.fingerprint.wal_exists));
  fp.set("wal_size", JsonValue::make_int(static_cast<std::int64_t>(cp.fingerprint.wal_size)));
  fp.set("wal_mtime_ns",
         JsonValue::make_int(static_cast<std::int64_t>(cp.fingerprint.wal_mtime_ns)));
  fp.set("wal_header_hex",
         JsonValue::make_string(bytes_to_hex(Span<const std::uint8_t>(
             cp.fingerprint.wal_header.data(), cp.fingerprint.wal_header_len))));
  fp.set("integrity_check", JsonValue::make_string(cp.integrity_status));
  fp.set("output_pages", JsonValue::make_int(cp.output_pages));

  std::vector<std::uint8_t> packed_hmacs;
  packed_hmacs.reserve(cp.page_hmacs.size() * CipherParams::kHmacSize);
  for (const auto& h : cp.page_hmacs) {
    packed_hmacs.insert(packed_hmacs.end(), h.begin(), h.end());
  }

  auto st_res = db_.prepare(
      "INSERT INTO sync_state("
      "  account_id, source_db, source_table, max_local_id, window_hashes_json,"
      "  fingerprint_json, page_hmacs_blob, updated_at"
      ") VALUES (?1, ?2, '', 0, '{}', ?3, ?4, ?5) "
      "ON CONFLICT(account_id, source_db, source_table) DO UPDATE SET "
      "  fingerprint_json = excluded.fingerprint_json,"
      "  page_hmacs_blob = excluded.page_hmacs_blob,"
      "  updated_at = excluded.updated_at;");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();

  if (auto r = st.bind_text(1, account_id); !r.ok()) return r;
  if (auto r = st.bind_text(2, source_db); !r.ok()) return r;
  if (auto r = st.bind_text(3, serialize_json(fp, false)); !r.ok()) return r;
  if (auto r = st.bind_blob(4, packed_hmacs); !r.ok()) return r;
  if (auto r = st.bind_text(5, current_utc_iso8601()); !r.ok()) return r;
  return st.step_done();
}

Result<TableSyncCheckpoint> Store::load_table_checkpoint(
    std::string_view account_id,
    std::string_view source_db,
    std::string_view source_table) const {
  TableSyncCheckpoint cp;
  auto st_res = db_.prepare(
      "SELECT max_local_id, window_hashes_json FROM sync_state "
      "WHERE account_id = ?1 AND source_db = ?2 AND source_table = ?3;");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  if (auto r = st.bind_text(2, source_db); !r.ok()) return r.error();
  if (auto r = st.bind_text(3, source_table); !r.ok()) return r.error();
  auto sr = st.step();
  if (!sr.ok()) return sr.error();
  if (!sr.value()) {
    return cp;
  }

  cp.exists = true;
  cp.max_local_id = st.column_int64(0);
  auto w_json = parse_json(st.column_text(1));
  if (w_json.ok() && w_json.value().is_object()) {
    for (const auto& [k, v] : w_json.value().as_object()) {
      if (!v.is_string()) continue;
      char* endp = nullptr;
      const long long lid = std::strtoll(k.c_str(), &endp, 10);
      if (endp != nullptr && *endp == '\0') {
        cp.window_hashes[static_cast<std::int64_t>(lid)] = v.as_string();
      }
    }
  }
  return cp;
}

Result<void> Store::save_table_checkpoint(
    std::string_view account_id,
    std::string_view source_db,
    std::string_view source_table,
    std::int64_t max_local_id,
    const std::map<std::int64_t, std::string>& window_hashes) {
  JsonValue w = JsonValue::make_object();
  for (const auto& [lid, rhash] : window_hashes) {
    w.set(std::to_string(lid), JsonValue::make_string(rhash));
  }

  auto st_res = db_.prepare(
      "INSERT INTO sync_state("
      "  account_id, source_db, source_table, max_local_id, window_hashes_json,"
      "  fingerprint_json, updated_at"
      ") VALUES (?1, ?2, ?3, ?4, ?5, '{}', ?6) "
      "ON CONFLICT(account_id, source_db, source_table) DO UPDATE SET "
      "  max_local_id = excluded.max_local_id,"
      "  window_hashes_json = excluded.window_hashes_json,"
      "  updated_at = excluded.updated_at;");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();

  if (auto r = st.bind_text(1, account_id); !r.ok()) return r;
  if (auto r = st.bind_text(2, source_db); !r.ok()) return r;
  if (auto r = st.bind_text(3, source_table); !r.ok()) return r;
  if (auto r = st.bind_int64(4, max_local_id); !r.ok()) return r;
  if (auto r = st.bind_text(5, serialize_json(w, false)); !r.ok()) return r;
  if (auto r = st.bind_text(6, current_utc_iso8601()); !r.ok()) return r;
  return st.step_done();
}

// --- Queries ---

Result<std::vector<std::string>> Store::known_usernames(std::string_view account_id) const {
  auto st = db_.prepare(
      "SELECT username FROM contacts WHERE account_id=?1 "
      "UNION SELECT conv_id FROM conversations WHERE account_id=?1 AND is_orphan=0 "
      "UNION SELECT username FROM chatrooms WHERE account_id=?1;");
  if (!st) return st.error();
  if (auto r = st.value().bind_text(1, account_id); !r) return r.error();
  std::vector<std::string> out;
  while (true) {
    auto row = st.value().step();
    if (!row) return row.error();
    if (!row.value()) break;
    out.push_back(st.value().column_text(0));
  }
  return out;
}

Result<std::vector<AccountRecord>> Store::list_accounts() const {
  auto st_res = db_.prepare(
      "SELECT account_id, self_username, root_path, platform, schema_fingerprint, status, updated_at "
      "FROM accounts ORDER BY account_id ASC;");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();

  std::vector<AccountRecord> out;
  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    AccountRecord a;
    a.account_id = st.column_text(0);
    a.self_username = st.column_text(1);
    a.root_path = st.column_text(2);
    a.platform = st.column_text(3);
    a.schema_fingerprint = st.column_text(4);
    a.status = st.column_text(5);
    a.updated_at = st.column_text(6);
    out.push_back(std::move(a));
  }
  return out;
}

Result<std::vector<Conversation>> Store::list_conversations(
    std::string_view account_id,
    std::size_t limit, const Conversation* after) const {
  if (limit == 0) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "--limit must be a positive integer"};
  }

  std::string sql =
      "SELECT account_id, conv_id, kind, display_name, last_msg_uid, last_activity,"
      "       summary, unread, is_orphan, hidden, raw_json "
      "FROM conversations WHERE hidden = 0 ";
  if (!account_id.empty()) {
    sql.append("AND account_id = ?1 ");
  }
  if (after) sql.append("AND (last_activity<?3 OR (last_activity=?3 AND (conv_id,account_id)>(?4,?5))) ");
  sql.append("ORDER BY last_activity DESC, conv_id ASC, account_id ASC LIMIT ?2;");

  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (!account_id.empty()) {
    if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  }
  if (auto r = st.bind_int64(2, static_cast<std::int64_t>(limit)); !r.ok()) return r.error();

  if (after) {
    if (auto r = st.bind_int64(3, after->last_activity); !r) return r.error();
    if (auto r = st.bind_text(4, after->conv_id); !r) return r.error();
    if (auto r = st.bind_text(5, after->account_id); !r) return r.error();
  }
  std::vector<Conversation> out;
  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    Conversation c;
    c.account_id = st.column_text(0);
    c.conv_id = st.column_text(1);
    c.kind = st.column_text(2);
    c.display_name = st.column_text(3);
    c.last_msg_uid = st.column_text(4);
    c.last_activity = st.column_int64(5);
    c.summary = st.column_text(6);
    c.unread = st.column_int64(7);
    c.is_orphan = st.column_int64(8) != 0;
    c.hidden = st.column_int64(9) != 0;
    c.raw_json = st.column_text(10);
    out.push_back(std::move(c));
  }
  return out;
}

Result<std::vector<Contact>> Store::list_contacts(
    std::string_view account_id,
    std::string_view search_text, std::int64_t limit, const Contact* after) const {
  std::string sql =
      "SELECT account_id, username, alias, remark, nickname, display_name, kind, avatar_ref, raw_json "
      "FROM contacts WHERE 1 = 1 ";
  if (!account_id.empty()) {
    sql.append("AND account_id = ?1 ");
  }
  if (!search_text.empty()) {
    sql.append(
        "AND (display_name LIKE ?2 ESCAPE '\\' OR remark LIKE ?2 ESCAPE '\\' "
        "     OR nickname LIKE ?2 ESCAPE '\\' OR alias LIKE ?2 ESCAPE '\\' "
        "     OR username LIKE ?2 ESCAPE '\\') ");
  }
  if (after) sql.append("AND (display_name,username,account_id)>(?4,?5,?6) ");
  sql.append("ORDER BY display_name ASC, username ASC, account_id ASC LIMIT ?3;");

  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();

  if (!account_id.empty()) {
    if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  }
  if (!search_text.empty()) {
    const std::string pattern = escape_like_pattern(search_text);
    if (auto r = st.bind_text(2, pattern); !r.ok()) return r.error();
  }

  if (auto r = st.bind_int64(3, limit); !r) return r.error();
  if (after) {
    if (auto r = st.bind_text(4, after->display_name); !r) return r.error();
    if (auto r = st.bind_text(5, after->username); !r) return r.error();
    if (auto r = st.bind_text(6, after->account_id); !r) return r.error();
  }
  std::vector<Contact> out;
  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    Contact c;
    c.account_id = st.column_text(0);
    c.username = st.column_text(1);
    c.alias = st.column_text(2);
    c.remark = st.column_text(3);
    c.nickname = st.column_text(4);
    c.display_name = st.column_text(5);
    c.kind = st.column_text(6);
    c.avatar_ref = st.column_text(7);
    c.raw_json = st.column_text(8);
    out.push_back(std::move(c));
  }
  return out;
}

Result<std::vector<ChatroomMember>> Store::list_chatroom_members(
    std::string_view account_id,
    std::string_view chatroom_username) const {
  auto st_res = db_.prepare(
      "SELECT member_username, group_nickname, raw_json FROM chatroom_members "
      "WHERE account_id = ?1 AND chatroom_username = ?2 "
      "ORDER BY member_order ASC, member_username ASC;");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  if (auto r = st.bind_text(2, chatroom_username); !r.ok()) return r.error();

  std::vector<ChatroomMember> out;
  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    out.push_back(ChatroomMember{st.column_text(0), st.column_text(1), st.column_text(2)});
  }
  return out;
}

Result<std::optional<Chatroom>> Store::get_chatroom(
    std::string_view account_id,
    std::string_view chatroom_username) const {
  auto st_res = db_.prepare(
      "SELECT account_id, username, name, owner, raw_json FROM chatrooms "
      "WHERE account_id = ?1 AND username = ?2;");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  if (auto r = st.bind_text(2, chatroom_username); !r.ok()) return r.error();

  auto sr = st.step();
  if (!sr.ok()) return sr.error();
  if (!sr.value()) {
    return std::optional<Chatroom>{};
  }

  Chatroom cr;
  cr.account_id = st.column_text(0);
  cr.username = st.column_text(1);
  cr.name = st.column_text(2);
  cr.owner = st.column_text(3);
  cr.raw_json = st.column_text(4);

  auto mem_res = list_chatroom_members(account_id, chatroom_username);
  if (!mem_res.ok()) return mem_res.error();
  cr.members = std::move(mem_res.value());
  return std::optional<Chatroom>(std::move(cr));
}

Result<TimelinePage> Store::show_messages(
    std::string_view conv_id,
    std::size_t limit,
    std::string_view before_cursor,
    std::string_view account_id) const {
  if (conv_id.empty()) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Conversation ID <conv_id> must not be empty"};
  }
  if (limit == 0) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "--limit must be a positive integer"};
  }

  ParsedMessageCursor parsed_cursor;
  const bool has_cursor = !before_cursor.empty();
  if (has_cursor) {
    auto cur_res = decode_message_cursor(before_cursor);
    if (!cur_res.ok()) {
      return cur_res.error();
    }
    parsed_cursor = std::move(cur_res.value());
  }

  // Resolve account_id if omitted by caller.
  std::string resolved_account(account_id);
  if (resolved_account.empty()) {
    auto find_acct = db_.prepare(
        "SELECT account_id FROM conversations WHERE conv_id = ?1 "
        "ORDER BY last_activity DESC LIMIT 2;");
    if (!find_acct.ok()) return find_acct.error();
    if (auto r = find_acct.value().bind_text(1, conv_id); !r.ok()) return r.error();
    auto sr = find_acct.value().step();
    if (!sr.ok()) return sr.error();
    if (sr.value()) {
      resolved_account = find_acct.value().column_text(0);
      auto more = find_acct.value().step();
      if (!more) return more.error();
      if (more.value()) {
        return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                     "Conversation exists under multiple accounts. Specify --account."};
      }
    } else {
      auto find_msg_acct = db_.prepare(
          "SELECT account_id FROM messages WHERE conv_id = ?1 LIMIT 1;");
      if (!find_msg_acct.ok()) return find_msg_acct.error();
      if (auto r = find_msg_acct.value().bind_text(1, conv_id); !r.ok()) return r.error();
      auto mr = find_msg_acct.value().step();
      if (!mr.ok()) return mr.error();
      if (mr.value()) {
        resolved_account = find_msg_acct.value().column_text(0);
      }
    }
  }

  TimelinePage page;
  page.account_id = resolved_account;
  page.conv_id = std::string(conv_id);
  if (resolved_account.empty()) {
    return page;
  }

  std::string sql = std::string("SELECT ") + kMessageSelectCols +
                    " FROM messages WHERE account_id = ?1 AND conv_id = ?2 "
                    "AND NOT EXISTS(SELECT 1 FROM conversations WHERE account_id=?1 AND conv_id=?2 AND hidden) ";
  if (has_cursor) {
    sql.append("AND (sort_key < ?3 OR (sort_key = ?3 AND msg_uid < ?4)) ");
  }
  sql.append("ORDER BY sort_key DESC, msg_uid DESC LIMIT ?5;");

  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();

  if (auto r = st.bind_text(1, resolved_account); !r.ok()) return r.error();
  if (auto r = st.bind_text(2, conv_id); !r.ok()) return r.error();
  if (has_cursor) {
    if (auto r = st.bind_text(3, parsed_cursor.sort_key); !r.ok()) return r.error();
    if (auto r = st.bind_text(4, parsed_cursor.msg_uid); !r.ok()) return r.error();
  }
  // Fetch limit + 1 rows to determine has_more without a second COUNT(*) query.
  if (auto r = st.bind_int64(5, static_cast<std::int64_t>(limit + 1)); !r.ok()) {
    return r.error();
  }

  std::vector<Message> fetched;
  fetched.reserve(std::min<std::size_t>(limit, 256));
  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    fetched.push_back(read_message_row(st));
  }

  if (fetched.size() > limit) {
    page.has_more = true;
    fetched.resize(limit);
  }

  // Reverse into chronological order (oldest -> newest within this page window).
  std::reverse(fetched.begin(), fetched.end());
  if (page.has_more && !fetched.empty()) {
    page.next_cursor = fetched.front().cursor();
  }
  page.messages = std::move(fetched);
  return page;
}

Result<std::optional<Message>> Store::get_message_by_uid(
    std::string_view account_id,
    std::string_view msg_uid) const {
  const std::string sql = std::string("SELECT ") + kMessageSelectCols +
                          " FROM messages WHERE account_id = ?1 AND msg_uid = ?2;";
  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  if (auto r = st.bind_text(2, msg_uid); !r.ok()) return r.error();
  auto sr = st.step();
  if (!sr.ok()) return sr.error();
  if (!sr.value()) {
    return std::optional<Message>{};
  }
  return std::optional<Message>(read_message_row(st));
}

Result<std::optional<AccountRecord>> Store::get_account(std::string_view account_id) const {
  auto st_res = db_.prepare(
      "SELECT account_id, self_username, root_path, platform, schema_fingerprint, status, updated_at "
      "FROM accounts WHERE account_id = ?1;");
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  auto sr = st.step();
  if (!sr.ok()) return sr.error();
  if (!sr.value()) return std::optional<AccountRecord>{};

  AccountRecord a;
  a.account_id = st.column_text(0);
  a.self_username = st.column_text(1);
  a.root_path = st.column_text(2);
  a.platform = st.column_text(3);
  a.schema_fingerprint = st.column_text(4);
  a.status = st.column_text(5);
  a.updated_at = st.column_text(6);
  return std::optional<AccountRecord>(std::move(a));
}

// --- Media Storage & Queries (P5) ---

namespace {

constexpr const char* kMediaSelectCols =
    "d.media_id, d.account_id, d.msg_uid, d.kind, d.variant, d.local_path, "
    "d.state, d.size, d.mime, d.width, d.height, d.duration_ms, "
    "d.content_hash, d.updated_at, d.mtime_ns, d.ref_json";

MediaRecord read_media_row(const SqliteStmt& stmt, int base_col = 0) {
  MediaRecord m;
  m.media_id = stmt.column_text(base_col + 0);
  m.account_id = stmt.column_text(base_col + 1);
  m.msg_uid = stmt.column_text(base_col + 2);
  m.kind = stmt.column_text(base_col + 3);
  m.variant = stmt.column_text(base_col + 4);
  m.local_path = stmt.column_text(base_col + 5);
  m.state = stmt.column_text(base_col + 6);
  m.size = stmt.column_int64(base_col + 7);
  m.mime = stmt.column_text(base_col + 8);
  if (!stmt.column_is_null(base_col + 9)) m.width = stmt.column_int64(base_col + 9);
  if (!stmt.column_is_null(base_col + 10)) m.height = stmt.column_int64(base_col + 10);
  if (!stmt.column_is_null(base_col + 11)) m.duration_ms = stmt.column_int64(base_col + 11);
  m.content_hash = stmt.column_text(base_col + 12);
  m.updated_at = stmt.column_text(base_col + 13);
  m.mtime_ns = static_cast<std::uint64_t>(stmt.column_int64(base_col + 14));
  m.ref_json = stmt.column_text(base_col + 15);
  return m;
}

Result<void> bind_opt_i64(SqliteStmt& st, int idx, const std::optional<std::int64_t>& v) {
  if (v.has_value()) return st.bind_int64(idx, *v);
  return st.bind_null(idx);
}

}  // namespace

Result<MediaUpsertStats> Store::upsert_media(
    const std::vector<MediaRecord>& records,
    bool is_new_message) {
  MediaUpsertStats stats;
  if (records.empty()) return stats;

  auto sel_res = db_.prepare(
      "SELECT state, content_hash, local_path, size, mime, width, height, duration_ms, "
      "       mtime_ns, ref_json, revision "
      "FROM media WHERE media_id = ?1;");
  if (!sel_res.ok()) return sel_res.error();
  auto& sel_st = sel_res.value();

  auto ins_res = db_.prepare(
      "INSERT INTO media("
      "  media_id, account_id, msg_uid, kind, variant, local_path, state, size, mime,"
      "  width, height, duration_ms, content_hash, updated_at, mtime_ns, ref_json, revision"
      ") VALUES ("
      "  ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,"
      "  ?10, ?11, ?12, ?13, ?14, ?15, ?16, 1"
      ");");
  if (!ins_res.ok()) return ins_res.error();
  auto& ins_st = ins_res.value();

  auto upd_res = db_.prepare(
      "UPDATE media SET "
      "  local_path = ?2, state = ?3, size = ?4, mime = ?5,"
      "  width = ?6, height = ?7, duration_ms = ?8, content_hash = ?9,"
      "  updated_at = ?10, mtime_ns = ?11, ref_json = ?12, revision = ?13 "
      "WHERE media_id = ?1;");
  if (!upd_res.ok()) return upd_res.error();
  auto& upd_st = upd_res.value();

  auto upd_meta_res = db_.prepare(
      "UPDATE media SET mtime_ns = ?2, ref_json = ?3 WHERE media_id = ?1;");
  if (!upd_meta_res.ok()) return upd_meta_res.error();
  auto& upd_meta_st = upd_meta_res.value();

  auto conv_res = db_.prepare(
      "SELECT conv_id FROM messages WHERE account_id = ?1 AND msg_uid = ?2;");
  if (!conv_res.ok()) return conv_res.error();
  auto& conv_st = conv_res.value();

  auto evt_res = db_.prepare(
      "INSERT INTO event_log(event_type, account_id, conv_id, msg_uid, revision, payload_json) "
      "VALUES ('media.updated', ?1, ?2, ?3, ?4, ?5);");
  if (!evt_res.ok()) return evt_res.error();
  auto& evt_st = evt_res.value();

  auto emit_media_event = [&](const MediaRecord& rec,
                              std::string_view prev_state,
                              std::int64_t rev) -> Result<void> {
    std::string conv_id = rec.conv_id;
    if (conv_id.empty()) {
      if (auto r = conv_st.reset(true); !r.ok()) return r;
      if (auto r = conv_st.bind_text(1, rec.account_id); !r.ok()) return r;
      if (auto r = conv_st.bind_text(2, rec.msg_uid); !r.ok()) return r;
      auto cr = conv_st.step();
      if (!cr.ok()) return cr.error();
      if (cr.value()) conv_id = conv_st.column_text(0);
    }

    JsonValue payload = JsonValue::make_object();
    payload.set("media_id", JsonValue::make_string(rec.media_id));
    payload.set("kind", JsonValue::make_string(rec.kind));
    payload.set("variant", JsonValue::make_string(rec.variant));
    payload.set("prev_state", JsonValue::make_string(std::string(prev_state)));
    payload.set("state", JsonValue::make_string(rec.state));
    payload.set("mime", JsonValue::make_string(rec.mime));
    payload.set("size", JsonValue::make_int(rec.size));

    if (auto r = evt_st.reset(true); !r.ok()) return r;
    if (auto r = evt_st.bind_text(1, rec.account_id); !r.ok()) return r;
    if (auto r = evt_st.bind_text(2, conv_id); !r.ok()) return r;
    if (auto r = evt_st.bind_text(3, rec.msg_uid); !r.ok()) return r;
    if (auto r = evt_st.bind_int64(4, rev); !r.ok()) return r;
    if (auto r = evt_st.bind_text(5, serialize_json(payload, false)); !r.ok()) return r;
    return evt_st.step_done();
  };

  for (const auto& m : records) {
    const std::string mid = m.media_id.empty()
                                ? compute_media_id(m.account_id, m.msg_uid, m.kind, m.variant)
                                : m.media_id;
    const std::string ts = m.updated_at.empty() ? current_utc_iso8601() : m.updated_at;

    if (auto r = sel_st.reset(true); !r.ok()) return r.error();
    if (auto r = sel_st.bind_text(1, mid); !r.ok()) return r.error();
    auto ex_res = sel_st.step();
    if (!ex_res.ok()) return ex_res.error();

    if (!ex_res.value()) {
      if (auto r = ins_st.reset(true); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(1, mid); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(2, m.account_id); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(3, m.msg_uid); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(4, m.kind); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(5, m.variant); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(6, m.local_path); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(7, m.state); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(8, m.size); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(9, m.mime); !r.ok()) return r.error();
      if (auto r = bind_opt_i64(ins_st, 10, m.width); !r.ok()) return r.error();
      if (auto r = bind_opt_i64(ins_st, 11, m.height); !r.ok()) return r.error();
      if (auto r = bind_opt_i64(ins_st, 12, m.duration_ms); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(13, m.content_hash); !r.ok()) return r.error();
      if (auto r = ins_st.bind_text(14, ts); !r.ok()) return r.error();
      if (auto r = ins_st.bind_int64(15, static_cast<std::int64_t>(m.mtime_ns)); !r.ok()) {
        return r.error();
      }
      if (auto r = ins_st.bind_text(16, m.ref_json.empty() ? "{}" : m.ref_json); !r.ok()) {
        return r.error();
      }
      if (auto r = ins_st.step_done(); !r.ok()) return r.error();
      ++stats.inserted;

      // If a new variant (e.g. thumbnail) appeared on disk for an already-existing message,
      // emit media.updated!
      if (!is_new_message && m.state != "missing") {
        MediaRecord copy = m;
        copy.media_id = mid;
        if (auto r = emit_media_event(copy, "missing", 1); !r.ok()) return r.error();
      }
      continue;
    }

    const std::string ex_state = sel_st.column_text(0);
    const std::string ex_hash = sel_st.column_text(1);
    const std::string ex_path = sel_st.column_text(2);
    const std::int64_t ex_size = sel_st.column_int64(3);
    const std::string ex_mime = sel_st.column_text(4);
    std::optional<std::int64_t> ex_w;
    std::optional<std::int64_t> ex_h;
    std::optional<std::int64_t> ex_dur;
    if (!sel_st.column_is_null(5)) ex_w = sel_st.column_int64(5);
    if (!sel_st.column_is_null(6)) ex_h = sel_st.column_int64(6);
    if (!sel_st.column_is_null(7)) ex_dur = sel_st.column_int64(7);
    const auto ex_mtime = static_cast<std::uint64_t>(sel_st.column_int64(8));
    const std::string ex_ref = sel_st.column_text(9);
    const std::int64_t ex_rev = sel_st.column_int64(10);

    const bool changed = (ex_state != m.state || ex_hash != m.content_hash ||
                          ex_path != m.local_path || ex_size != m.size ||
                          ex_mime != m.mime || ex_w != m.width ||
                          ex_h != m.height || ex_dur != m.duration_ms);
    if (!changed) {
      const std::string next_ref = m.ref_json.empty() ? "{}" : m.ref_json;
      if (ex_mtime != m.mtime_ns || ex_ref != next_ref) {
        if (auto r = upd_meta_st.reset(true); !r.ok()) return r.error();
        if (auto r = upd_meta_st.bind_text(1, mid); !r.ok()) return r.error();
        if (auto r = upd_meta_st.bind_int64(2, static_cast<std::int64_t>(m.mtime_ns)); !r.ok()) {
          return r.error();
        }
        if (auto r = upd_meta_st.bind_text(3, next_ref); !r.ok()) return r.error();
        if (auto r = upd_meta_st.step_done(); !r.ok()) return r.error();
      }
      ++stats.unchanged;
      continue;
    }

    const std::int64_t next_rev = ex_rev + 1;
    if (auto r = upd_st.reset(true); !r.ok()) return r.error();
    if (auto r = upd_st.bind_text(1, mid); !r.ok()) return r.error();
    if (auto r = upd_st.bind_text(2, m.local_path); !r.ok()) return r.error();
    if (auto r = upd_st.bind_text(3, m.state); !r.ok()) return r.error();
    if (auto r = upd_st.bind_int64(4, m.size); !r.ok()) return r.error();
    if (auto r = upd_st.bind_text(5, m.mime); !r.ok()) return r.error();
    if (auto r = bind_opt_i64(upd_st, 6, m.width); !r.ok()) return r.error();
    if (auto r = bind_opt_i64(upd_st, 7, m.height); !r.ok()) return r.error();
    if (auto r = bind_opt_i64(upd_st, 8, m.duration_ms); !r.ok()) return r.error();
    if (auto r = upd_st.bind_text(9, m.content_hash); !r.ok()) return r.error();
    if (auto r = upd_st.bind_text(10, ts); !r.ok()) return r.error();
    if (auto r = upd_st.bind_int64(11, static_cast<std::int64_t>(m.mtime_ns)); !r.ok()) {
      return r.error();
    }
    if (auto r = upd_st.bind_text(12, m.ref_json.empty() ? "{}" : m.ref_json); !r.ok()) {
      return r.error();
    }
    if (auto r = upd_st.bind_int64(13, next_rev); !r.ok()) return r.error();
    if (auto r = upd_st.step_done(); !r.ok()) return r.error();
    ++stats.updated;

    MediaRecord copy = m;
    copy.media_id = mid;
    if (auto r = emit_media_event(copy, ex_state, next_rev); !r.ok()) return r.error();
  }

  return stats;
}

Result<bool> Store::has_any_media() const {
  auto tbl = db_.table_exists("media");
  if (!tbl.ok()) return tbl.error();
  if (!tbl.value()) return false;
  auto st = db_.prepare("SELECT 1 FROM media LIMIT 1;");
  if (!st.ok()) return st.error();
  return st.value().step();
}

Result<std::optional<MediaRecord>> Store::get_media_by_id(
    std::string_view media_id,
    bool respect_hidden) const {
  auto tbl = db_.table_exists("media");
  if (!tbl.ok()) return tbl.error();
  if (!tbl.value()) return std::optional<MediaRecord>{};

  std::string sql = std::string("SELECT ") + kMediaSelectCols + ", coalesce(m.conv_id, '') "
                    "FROM media d "
                    "LEFT JOIN messages m ON m.account_id = d.account_id AND m.msg_uid = d.msg_uid "
                    "LEFT JOIN conversations c ON c.account_id = d.account_id AND c.conv_id = m.conv_id "
                    "WHERE d.media_id = ?1";
  if (respect_hidden) {
    sql.append(" AND coalesce(c.hidden, 0) = 0");
  }
  sql.push_back(';');

  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, media_id); !r.ok()) return r.error();
  auto sr = st.step();
  if (!sr.ok()) return sr.error();
  if (!sr.value()) return std::optional<MediaRecord>{};

  MediaRecord rec = read_media_row(st, 0);
  rec.conv_id = st.column_text(16);
  return std::optional<MediaRecord>(std::move(rec));
}

Result<std::vector<MediaRecord>> Store::list_message_media(
    std::string_view account_id,
    std::string_view msg_uid) const {
  std::vector<MediaRecord> out;
  auto tbl = db_.table_exists("media");
  if (!tbl.ok()) return tbl.error();
  if (!tbl.value()) return out;

  const std::string sql =
      std::string("SELECT ") + kMediaSelectCols +
      " FROM media d WHERE d.account_id = ?1 AND d.msg_uid = ?2 "
      "ORDER BY CASE d.variant WHEN 'original' THEN 0 ELSE 1 END ASC, d.media_id ASC;";
  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();
  if (auto r = st.bind_text(2, msg_uid); !r.ok()) return r.error();

  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    out.push_back(read_media_row(st, 0));
  }
  return out;
}

Result<std::vector<MediaRecord>> Store::list_media(
    const MediaListFilter& filter) const {
  if (!filter.state.empty() && !is_valid_media_state(filter.state)) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Invalid --state value (expected available|thumbnail_only|missing|key_missing|unsupported|decode_failed)"};
  }
  if (!filter.kind.empty() && !is_valid_media_kind(filter.kind)) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Invalid --kind value (expected image|voice|video|file|sticker)"};
  }
  if (!filter.variant.empty() && !is_valid_media_variant(filter.variant)) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Invalid --variant value (expected original|thumbnail|hd)"};
  }

  std::vector<MediaRecord> out;
  auto tbl = db_.table_exists("media");
  if (!tbl.ok()) return tbl.error();
  if (!tbl.value()) return out;

  std::string sql = std::string("SELECT ") + kMediaSelectCols + ", coalesce(m.conv_id, '') "
                    "FROM media d "
                    "LEFT JOIN messages m ON m.account_id = d.account_id AND m.msg_uid = d.msg_uid "
                    "LEFT JOIN conversations c ON c.account_id = d.account_id AND c.conv_id = m.conv_id "
                    "WHERE coalesce(c.hidden, 0) = 0";
  if (!filter.account_id.empty()) sql.append(" AND d.account_id = ?1");
  if (!filter.conv_id.empty()) sql.append(" AND m.conv_id = ?2");
  if (!filter.state.empty()) sql.append(" AND d.state = ?3");
  if (!filter.kind.empty()) sql.append(" AND d.kind = ?4");
  if (!filter.variant.empty()) sql.append(" AND d.variant = ?5");
  sql.append(" ORDER BY coalesce(m.sort_key, '') ASC, d.msg_uid ASC, "
             "CASE d.variant WHEN 'original' THEN 0 ELSE 1 END ASC, d.media_id ASC");
  if (filter.limit > 0) sql.append(" LIMIT ?6");
  sql.push_back(';');

  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (!filter.account_id.empty()) {
    if (auto r = st.bind_text(1, filter.account_id); !r.ok()) return r.error();
  }
  if (!filter.conv_id.empty()) {
    if (auto r = st.bind_text(2, filter.conv_id); !r.ok()) return r.error();
  }
  if (!filter.state.empty()) {
    if (auto r = st.bind_text(3, filter.state); !r.ok()) return r.error();
  }
  if (!filter.kind.empty()) {
    if (auto r = st.bind_text(4, filter.kind); !r.ok()) return r.error();
  }
  if (!filter.variant.empty()) {
    if (auto r = st.bind_text(5, filter.variant); !r.ok()) return r.error();
  }
  if (filter.limit > 0) {
    if (auto r = st.bind_int64(6, static_cast<std::int64_t>(filter.limit)); !r.ok()) {
      return r.error();
    }
  }

  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    MediaRecord rec = read_media_row(st, 0);
    rec.conv_id = st.column_text(16);
    out.push_back(std::move(rec));
  }
  return out;
}

Result<std::vector<MediaRecord>> Store::list_account_media_for_refresh(
    std::string_view account_id) const {
  std::vector<MediaRecord> out;
  auto tbl = db_.table_exists("media");
  if (!tbl.ok()) return tbl.error();
  if (!tbl.value()) return out;

  const std::string sql =
      std::string("SELECT ") + kMediaSelectCols + ", coalesce(m.conv_id, '') "
      "FROM media d "
      "LEFT JOIN messages m ON m.account_id = d.account_id AND m.msg_uid = d.msg_uid "
      "WHERE d.account_id = ?1 "
      "ORDER BY d.msg_uid ASC, CASE d.variant WHEN 'original' THEN 0 ELSE 1 END ASC;";
  auto st_res = db_.prepare(sql);
  if (!st_res.ok()) return st_res.error();
  auto& st = st_res.value();
  if (auto r = st.bind_text(1, account_id); !r.ok()) return r.error();

  while (true) {
    auto sr = st.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    MediaRecord rec = read_media_row(st, 0);
    rec.conv_id = st.column_text(16);
    out.push_back(std::move(rec));
  }
  return out;
}

}  // namespace wxdt
