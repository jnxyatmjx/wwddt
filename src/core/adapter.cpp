#include "core/adapter.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <memory>

#include "core/mirror_writer.h"
#include "core/platform.h"
#include "core/span.h"

namespace wxdt {

const char* group_sender_strategy_name(GroupSenderStrategy s) noexcept {
  switch (s) {
    case GroupSenderStrategy::DedicatedColumn:
      return "dedicated_column";
    case GroupSenderStrategy::Name2IdLookup:
      return "name2id";
    case GroupSenderStrategy::ContentPrefix:
      return "content_prefix";
  }
  return "unknown";
}

namespace {

std::string ascii_lower(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (std::size_t i = 0; i < sv.size(); ++i) {
    out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
  }
  return out;
}

std::string ascii_upper(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (std::size_t i = 0; i < sv.size(); ++i) {
    out[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(sv[i])));
  }
  return out;
}

bool is_hex_char(char c) noexcept {
  return (c >= '0' && c <= '9') ||
         (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

bool is_hex32(std::string_view sv) noexcept {
  if (sv.size() != 32) {
    return false;
  }
  for (char c : sv) {
    if (!is_hex_char(c)) {
      return false;
    }
  }
  return true;
}

bool match_prefix_hex32(
    std::string_view table_name,
    const std::vector<std::string>& prefixes,
    std::string* out_matched_prefix,
    std::string* out_hex_lower) {
  const std::string lower_name = ascii_lower(table_name);
  for (const auto& pfx : prefixes) {
    const std::string lower_pfx = ascii_lower(pfx);
    if (lower_name.size() == lower_pfx.size() + 32 &&
        lower_name.compare(0, lower_pfx.size(), lower_pfx) == 0) {
      const std::string_view tail(lower_name.data() + lower_pfx.size(), 32);
      if (is_hex32(tail)) {
        if (out_matched_prefix != nullptr) {
          *out_matched_prefix = pfx;
        }
        if (out_hex_lower != nullptr) {
          *out_hex_lower = std::string(tail);
        }
        return true;
      }
    }
  }
  return false;
}

bool match_exact_ci(std::string_view table_name, const std::vector<std::string>& candidates) {
  const std::string lower_name = ascii_lower(table_name);
  for (const auto& cand : candidates) {
    if (lower_name == ascii_lower(cand)) {
      return true;
    }
  }
  return false;
}

std::string format_row_magnitude(std::uint64_t total_rows) {
  if (total_rows == 0) return "0";
  if (total_rows < 10) return "1-9";
  if (total_rows < 100) return "10-99";
  if (total_rows < 1000) return "100-999";
  if (total_rows < 10000) return "1k-9.9k";
  if (total_rows < 100000) return "10k-99.9k";
  return "100k+";
}

struct TableBinding {
  const TableSpec* spec = nullptr;
  std::string table_name;
  std::vector<ColumnProbeInfo> columns;
  // Logical field -> actual column name (including implicit rowid).
  std::map<std::string, std::string> bound_columns;
  std::vector<std::string> missing_required;
  std::vector<std::string> unknown_columns;
  bool degraded = false;
  bool member_ids = false;
};

Result<std::vector<std::string>> list_user_tables(const SqliteDb& db) {
  auto stmt_res = db.prepare(
      "SELECT name FROM sqlite_master "
      "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
      "ORDER BY name ASC;");
  if (!stmt_res.ok()) {
    return stmt_res.error();
  }
  auto& stmt = stmt_res.value();
  std::vector<std::string> names;
  while (true) {
    auto step_res = stmt.step();
    if (!step_res.ok()) {
      return step_res.error();
    }
    if (!step_res.value()) {
      break;
    }
    names.push_back(stmt.column_text(0));
  }
  return names;
}

Result<std::vector<ColumnProbeInfo>> read_table_columns(
    const SqliteDb& db,
    std::string_view table_name) {
  const std::string sql = "PRAGMA table_info(" + sqlite_quote_ident(table_name) + ");";
  auto stmt_res = db.prepare(sql);
  if (!stmt_res.ok()) {
    return stmt_res.error();
  }
  auto& stmt = stmt_res.value();
  std::vector<ColumnProbeInfo> cols;
  while (true) {
    auto step_res = stmt.step();
    if (!step_res.ok()) {
      return step_res.error();
    }
    if (!step_res.value()) {
      break;
    }
    ColumnProbeInfo info;
    info.name = stmt.column_text(1);
    info.declared_type = stmt.column_text(2);
    info.not_null = stmt.column_int64(3) != 0;
    info.primary_key = stmt.column_int64(5) != 0;
    cols.push_back(std::move(info));
  }
  return cols;
}

bool table_supports_implicit_rowid(const SqliteDb& db, std::string_view table_name) {
  const std::string sql =
      "SELECT rowid FROM " + sqlite_quote_ident(table_name) + " LIMIT 0;";
  return db.prepare(sql).ok();
}

TableBinding bind_table_columns(
    const SqliteDb& db,
    std::string_view table_name,
    const std::vector<ColumnProbeInfo>& cols,
    const TableSpec& spec) {
  TableBinding binding;
  binding.spec = &spec;
  binding.table_name = std::string(table_name);
  binding.columns = cols;

  std::set<std::string> claimed_actual_lower;

  for (const auto& fspec : spec.fields) {
    bool found = false;
    for (const auto& cand : fspec.candidate_columns) {
      const std::string cand_lower = ascii_lower(cand);
      for (const auto& col : cols) {
        if (ascii_lower(col.name) == cand_lower) {
          if (spec.logical_entity == "contact_name2id" && cand_lower == "rowid") {
            // A declared column shadows the implicit rowid. Do not guess its semantics.
            binding.degraded = true;
          }
          binding.bound_columns[fspec.logical_name] = col.name;
          claimed_actual_lower.insert(ascii_lower(col.name));
          found = true;
          break;
        }
      }
      if (found) {
        break;
      }
      // Special SQLite implicit rowid support when "rowid" is listed in candidate_columns
      // (e.g. Name2Id(user_name TEXT) where rowid is the 1-based sender ID).
      if (cand_lower == "rowid" && table_supports_implicit_rowid(db, table_name)) {
        binding.bound_columns[fspec.logical_name] = "rowid";
        found = true;
        break;
      }
    }
    if (!found && fspec.required) {
      binding.missing_required.push_back(fspec.logical_name);
    }
  }

  for (const auto& col : cols) {
    if (claimed_actual_lower.find(ascii_lower(col.name)) == claimed_actual_lower.end()) {
      binding.unknown_columns.push_back(col.name);
    }
  }

  // Prefer the complete legacy username pair. Never mix an ID with a username.
  if (spec.logical_entity == "chatroom_member" &&
      (!binding.bound_columns.count("room_username") ||
       !binding.bound_columns.count("member_username")) &&
      binding.bound_columns.count("room_id") && binding.bound_columns.count("member_id")) {
    binding.member_ids = true;
    auto& missing = binding.missing_required;
    missing.erase(std::remove_if(missing.begin(), missing.end(), [](const std::string& field) {
      return field == "room_username" || field == "member_username";
    }), missing.end());
  }
  binding.degraded = binding.degraded || !binding.missing_required.empty();
  return binding;
}

JsonValue extract_unmapped_column_value(const SqliteStmt& stmt, int col) {
  switch (stmt.column_type(col)) {
    case SQLITE_NULL:
      return JsonValue::make_null();
    case SQLITE_INTEGER:
      return JsonValue::make_int(stmt.column_int64(col));
    case SQLITE_FLOAT:
      return JsonValue::make_string(stmt.column_text(col));
    case SQLITE_TEXT:
      return JsonValue::make_string(stmt.column_text(col));
    case SQLITE_BLOB: {
      const std::vector<std::uint8_t> blob = stmt.column_blob(col);
      JsonValue obj = JsonValue::make_object();
      obj.set("blob_bytes", JsonValue::make_int(static_cast<std::int64_t>(blob.size())));
      obj.set("hex", JsonValue::make_string(bytes_to_hex(blob)));
      return obj;
    }
    default:
      return JsonValue::make_null();
  }
}

TableBinding contact_binding(const SqliteDb& db, const SchemaProfile& profile,
                             const std::vector<std::string>& tables, std::string_view entity) {
  const auto* spec = profile.find_table_spec(entity);
  if (!spec) return {};
  for (const auto& table : tables) {
    if (!match_exact_ci(table, spec->candidates)) continue;
    auto cols = read_table_columns(db, table);
    if (cols) return bind_table_columns(db, table, cols.value(), *spec);
    TableBinding failed;
    failed.degraded = true;
    return failed;
  }
  return {};
}

constexpr char kMemberWarning[] =
    "chatroom_member: unresolved room_id or member_id in contact name2id.rowid";

// Probe and import share the same joins. Probe returns only an existence flag,
// never usernames or IDs. Import keeps valid rows when other IDs are unresolved.
bool read_members(const SqliteDb& db, const SchemaProfile& profile,
                  const std::vector<std::string>& tables, const TableBinding& members,
                  ContactReadResult* output) {
  const auto column = [&](const char* field) {
    return "m." + sqlite_quote_ident(members.bound_columns.at(field));
  };
  std::string from = " FROM " + sqlite_quote_ident(members.table_name) + " AS m";
  std::string room, member;
  bool check_suffix = false;
  if (members.member_ids) {
    const auto names = contact_binding(db, profile, tables, "contact_name2id");
    if (!names.spec || names.degraded) return false;
    const auto table = sqlite_quote_ident(names.table_name);
    const auto username = sqlite_quote_ident(names.bound_columns.at("username"));
    const auto room_id = column("room_id");
    const auto member_id = column("member_id");
    room = "r." + username;
    member = "u." + username;
    // Never substitute chat_room.id. An unrelated contact can have that rowid.
    from += " LEFT JOIN " + table + " AS r ON r.rowid=" + room_id +
            " AND typeof(" + room_id + ")='integer'";
    const auto rooms = contact_binding(db, profile, tables, "chatroom");
    if (rooms.degraded) return false;
    if (rooms.spec) {
      from += " AND " + room + " IN (SELECT " +
              sqlite_quote_ident(rooms.bound_columns.at("username")) + " FROM " +
              sqlite_quote_ident(rooms.table_name) + ")";
    } else {
      check_suffix = true;
      from += " AND substr(" + room + ",-length(?1))=?1";
    }
    from += " LEFT JOIN " + table + " AS u ON u.rowid=" + member_id +
            " AND typeof(" + member_id + ")='integer'";
  } else {
    room = column("room_username");
    member = column("member_username");
  }

  std::string sql;
  if (!output) {
    sql = "SELECT 1" + from + " WHERE typeof(" + room + ")!='text' OR " + room +
          "='' OR typeof(" + member + ")!='text' OR " + member + "='' LIMIT 1";
  } else {
    sql = "SELECT " + room + "," + member + ",";
    sql += members.bound_columns.count("group_nickname") ? column("group_nickname") : "NULL";
    for (const auto& name : members.unknown_columns) sql += ",m." + sqlite_quote_ident(name);
    sql += from;
  }
  auto query = db.prepare(sql);
  if (!query) return false;
  auto& stmt = query.value();
  if (check_suffix && !stmt.bind_text(1, profile.chatroom_suffix)) return false;
  bool complete = true;
  for (;;) {
    auto step = stmt.step();
    if (!step) return false;
    if (!step.value()) return complete;
    if (!output) return false;
    if (members.member_ids &&
        (stmt.column_type(0) != SQLITE_TEXT || stmt.column_type(1) != SQLITE_TEXT)) {
      complete = false;
      continue;
    }
    RawChatroomMemberRow row;
    row.room_username = stmt.column_text(0);
    row.member_username = stmt.column_text(1);
    if (row.room_username.empty() || row.member_username.empty()) {
      if (members.member_ids) complete = false;
      continue;
    }
    row.group_nickname = stmt.column_text(2);
    int index = 3;
    for (const auto& name : members.unknown_columns) {
      row.unmapped.push_back({name, extract_unmapped_column_value(stmt, index++)});
    }
    output->chatroom_members.push_back(std::move(row));
  }
}

struct HasherSha256 {
  EVP_MD_CTX* ctx = nullptr;

  HasherSha256() : ctx(EVP_MD_CTX_new()) {
    if (ctx != nullptr) {
      (void)EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    }
  }
  ~HasherSha256() {
    if (ctx != nullptr) {
      EVP_MD_CTX_free(ctx);
    }
  }
  HasherSha256(const HasherSha256&) = delete;
  HasherSha256& operator=(const HasherSha256&) = delete;

  void update_bytes(const void* data, std::size_t len) {
    if (ctx != nullptr && len > 0) {
      (void)EVP_DigestUpdate(ctx, data, len);
    }
  }

  void update_u64(std::uint64_t v) {
    std::uint8_t buf[8];
    for (int i = 0; i < 8; ++i) {
      buf[i] = static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu);
    }
    update_bytes(buf, sizeof(buf));
  }

  void update_str(std::string_view sv) {
    update_u64(static_cast<std::uint64_t>(sv.size()));
    update_bytes(sv.data(), sv.size());
  }

  std::string finish_hex(std::size_t truncate_bytes = 16) {
    std::array<std::uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (ctx != nullptr) {
      (void)EVP_DigestFinal_ex(ctx, digest.data(), &dlen);
    }
    const std::size_t take = std::min<std::size_t>(truncate_bytes, digest.size());
    return bytes_to_hex(Span<const std::uint8_t>(digest.data(), take));
  }
};

std::string compute_statement_row_hash(const SqliteStmt& stmt) {
  HasherSha256 h;
  const int ncols = stmt.column_count();
  h.update_u64(static_cast<std::uint64_t>(ncols));
  for (int c = 0; c < ncols; ++c) {
    const int t = stmt.column_type(c);
    h.update_u64(static_cast<std::uint64_t>(t));
    switch (t) {
      case SQLITE_NULL:
        break;
      case SQLITE_INTEGER:
        h.update_u64(static_cast<std::uint64_t>(stmt.column_int64(c)));
        break;
      case SQLITE_FLOAT:
      case SQLITE_TEXT:
        h.update_str(stmt.column_text(c));
        break;
      case SQLITE_BLOB: {
        const auto b = stmt.column_blob(c);
        h.update_u64(static_cast<std::uint64_t>(b.size()));
        h.update_bytes(b.data(), b.size());
        break;
      }
      default:
        break;
    }
  }
  return h.finish_hex(16);
}

std::int64_t normalize_epoch_seconds(std::int64_t raw_ts, const SchemaProfile& profile) noexcept {
  // 【需探查】 若源表时间戳为毫秒级 (>= 10^12, 即 ~2001 年以后的毫秒时间戳)，统一折算为秒。
  if (raw_ts >= profile.millis_threshold) {
    return raw_ts / 1000LL;
  }
  return raw_ts;
}

}  // namespace

bool SchemaProfile::accepts(const SourceDb& source) const {
  const auto path = ascii_lower(source.relative_path);
  if (source.kind == SourceDbKind::Contact) return path == contact_path;
  if (source.kind == SourceDbKind::Session) return path == session_path;
  if ((source.kind != SourceDbKind::Message && source.kind != SourceDbKind::MessageFts) ||
      path.size() <= message_path_suffix.size()) {
    return false;
  }
  const auto end = path.size() - message_path_suffix.size();
  if (path.compare(end, message_path_suffix.size(), message_path_suffix) != 0) return false;
  for (const auto& prefix : message_path_prefixes) {
    if (prefix.size() >= end || path.rfind(prefix, 0) != 0) continue;
    if (source.kind == SourceDbKind::MessageFts) {
      if (path.compare(prefix.size(), end - prefix.size(), "fts") == 0) return true;
    } else if (path.find_first_not_of("0123456789", prefix.size()) == end) {
      return true;
    }
  }
  return false;
}

bool SchemaProfile::is_official(std::string_view username) const {
  for (const auto& prefix : official_prefixes) {
    if (username.rfind(prefix, 0) == 0) return true;
  }
  return false;
}

const SchemaProfile& SchemaProfile::wechat4_default() {
  static const SchemaProfile kProfile = []() {
    SchemaProfile p;
    p.name = "wechat4_default_v1";
    // 【需探查】库路径、分片数字序号（较大视为较新）、时间单位、自发标志和群前缀。
    p.contact_path = "contact/contact.db";
    p.session_path = "session/session.db";
    p.message_path_prefixes = {"message/message_", "message/biz_message_"};
    p.message_path_suffix = ".db";
    p.millis_threshold = 1000000000000LL;
    p.self_sender_value = 1;
    p.sender_separators = {":\n", ":\r\n"};

    // 【需探查】 群聊消息发送者解析策略优先级：
    // 1. DedicatedColumn: Msg_<32hex> 中直接含字符串发送者列
    // 2. Name2IdLookup:   Msg_<32hex> 中含 real_sender_id 整数列，关联同分片 Name2Id 表
    // 3. ContentPrefix:   message_content 以 "<wxid>:\n<正文>" 前缀承载发送者
    p.group_sender_strategies = {
        GroupSenderStrategy::DedicatedColumn,
        GroupSenderStrategy::Name2IdLookup,
        GroupSenderStrategy::ContentPrefix,
    };

    // 【需探查】 微信群 username 后缀、公众号前缀与内置系统号集合
    p.chatroom_suffix = "@chatroom";
    p.official_prefixes = {"gh_"};
    p.system_usernames = {
        "weixin",       "fmessage",    "newsapp",     "notifymessage",
        "qmessage",     "floatbottle", "medianote",   "brandsessionholder",
        "brandservicesessionholder",
    };

    // 【需探查】 群表内联成员列表分隔符候选（常见 ';'、0x07('^G')、换行、','）
    p.chatroom_member_delimiters = {';', '\x07', '\n', ','};

    // 【需探查】 消息行原地标记为撤回时的 status 状态码候选（避开常规 1/2/3/4 发送状态）
    p.revoked_status_codes = {5, 10002};

    // 【需探查】 已知实机验证 schema 指纹集合（待 Hong 在 Windows 实机运行 doctor --probe 后锁定）
    p.known_fingerprints = {};

    // -------------------------------------------------------------------------
    // 1. Contact 库：联系人表（【需探查】）
    // -------------------------------------------------------------------------
    TableSpec contact_tbl;
    contact_tbl.logical_entity = "contact";
    contact_tbl.expected_db_kind = SourceDbKind::Contact;
    contact_tbl.match_kind = TableMatchKind::ExactCaseInsensitive;
    // 【需探查】 contact.db 中联系人主表候选表名
    contact_tbl.candidates = {"contact", "WCContact", "rcontact"};
    contact_tbl.table_required = true;
    contact_tbl.probe_note = "【需探查】联系人主表名及列结构";
    contact_tbl.fields = {
        // 【需探查】 联系人唯一标识 username 候选列名
        {"username", {"username", "user_name", "usrName", "wxid"}, true,
         FieldTransform::None, "【需探查】联系人 username 列名"},
        // 【需探查】 微信号（自定义 alias）候选列名
        {"alias", {"alias", "alias_name", "m_nsAliasName"}, false,
         FieldTransform::None, "【需探查】联系人自定义微信号 alias 列名"},
        // 【需探查】 备注名候选列名
        {"remark", {"remark", "con_remark", "conRemark", "m_nsRemark"}, false,
         FieldTransform::None, "【需探查】联系人备注名列名"},
        // 【需探查】 昵称候选列名
        {"nickname", {"nick_name", "nickname", "m_nsNickName"}, false,
         FieldTransform::None, "【需探查】联系人昵称列名"},
        // 【需探查】 联系人类型/标志位候选列名
        {"contact_type", {"local_type", "type", "contact_type", "m_uiType", "verify_flag"}, false,
         FieldTransform::None, "【需探查】联系人分类标志位列名与编码"},
        // 【需探查】 头像 URL/引用候选列名
        {"avatar_url",
         {"small_head_url", "big_head_url", "avatar_url", "head_img_url",
          "m_nsHeadImgUrl", "smallHeadImgUrl", "bigHeadImgUrl"},
         false, FieldTransform::None, "【需探查】联系人头像 URL 列名"},
    };
    p.tables.push_back(std::move(contact_tbl));

    // -------------------------------------------------------------------------
    // 2. Contact 库：群信息表（2026-12-28 Windows 真机 probe）
    // -------------------------------------------------------------------------
    TableSpec chatroom_tbl;
    chatroom_tbl.logical_entity = "chatroom";
    chatroom_tbl.expected_db_kind = SourceDbKind::Contact;
    chatroom_tbl.match_kind = TableMatchKind::ExactCaseInsensitive;
    // 【需探查】 contact.db 中群聊表候选表名（可选，部分版本以独立表或关联成员表表达）
    chatroom_tbl.candidates = {"chatroom", "chat_room", "chatroom_info", "GroupContact"};
    chatroom_tbl.table_required = false;
    chatroom_tbl.probe_note = "Windows chat_room 已确认，ext_buffer 编码待核实";
    chatroom_tbl.fields = {
        // 【需探查】 群 username 候选列名
        {"username", {"chatroom_name", "username", "user_name", "room_name", "usrName"}, true,
         FieldTransform::None, "【需探查】群 username 列名"},
        // 【需探查】 群主 username 候选列名
        {"owner", {"owner", "room_owner", "chatroom_owner"}, false,
         FieldTransform::None, "【需探查】群主 username 列名"},
        // 【需探查】 群成员列表字段（分隔符文本或 protobuf/roomdata blob）候选列名
        {"members_blob",
         {"member_list", "members", "user_name_list", "room_data"},
         false, FieldTransform::ChatroomMemberListFormat,
         "【需探查】群成员列表字段名与编码格式"},
        {"room_extension", {"ext_buffer"}, false, FieldTransform::None,
         "【需探查】仅在旧版无独立整数成员表时尝试成员列表解析"},
        // 【需探查】 群内昵称列表候选列名
        {"display_names",
         {"display_name_list", "member_nick_list", "room_nick_list"},
         false, FieldTransform::ChatroomMemberListFormat,
         "【需探查】群成员群昵称列表字段名"},
    };
    p.tables.push_back(std::move(chatroom_tbl));

    // -------------------------------------------------------------------------
    // 3. Contact 库：独立群成员关联表（2026-12-28 Windows 真机 probe）
    // -------------------------------------------------------------------------
    TableSpec member_tbl;
    member_tbl.logical_entity = "chatroom_member";
    member_tbl.expected_db_kind = SourceDbKind::Contact;
    member_tbl.match_kind = TableMatchKind::ExactCaseInsensitive;
    member_tbl.candidates = {"chatroom_member", "chatroom_members", "room_member"};
    member_tbl.table_required = false;
    member_tbl.probe_note = "文本用户名对或经同库 name2id.rowid 解析的整数 ID 对";
    member_tbl.fields = {
        {"room_username", {"room_username", "chatroom_name", "room_name", "chatroom"}, true,
         FieldTransform::None, "【需探查】群成员表所属群列名"},
        {"member_username", {"member_username", "username", "user_name", "wxid"}, true,
         FieldTransform::None, "【需探查】群成员表成员 username 列名"},
        {"room_id", {"room_id"}, false, FieldTransform::None, "contact name2id.rowid"},
        {"member_id", {"member_id"}, false, FieldTransform::None, "contact name2id.rowid"},
        {"group_nickname",
         {"group_nickname", "display_name", "member_nickname", "nick_name", "room_nick"},
         false, FieldTransform::None, "【需探查】群成员表群内昵称列名"},
    };
    p.tables.push_back(std::move(member_tbl));

    // 2026-12-28 Windows probe: contact IDs use the local implicit rowid.
    // Message shards have a separate mapping with different candidate columns.
    TableSpec contact_names;
    contact_names.logical_entity = "contact_name2id";
    contact_names.expected_db_kind = SourceDbKind::Contact;
    contact_names.candidates = {"name2id"};
    contact_names.fields = {
        {"id", {"rowid"}, true, FieldTransform::None, "SQLite implicit rowid"},
        {"username", {"username"}, true, FieldTransform::None, "Windows contact name2id"},
    };
    p.tables.push_back(std::move(contact_names));

    // -------------------------------------------------------------------------
    // 4. Session 库：会话摘要表（【需探查】）
    // -------------------------------------------------------------------------
    TableSpec session_tbl;
    session_tbl.logical_entity = "session";
    session_tbl.expected_db_kind = SourceDbKind::Session;
    session_tbl.match_kind = TableMatchKind::ExactCaseInsensitive;
    // 【需探查】 session.db 中会话表候选表名
    session_tbl.candidates = {"SessionTable", "session", "rconversation", "SessionAbstract"};
    session_tbl.table_required = true;
    session_tbl.probe_note = "【需探查】会话摘要表名与时间戳精度";
    session_tbl.fields = {
        // 【需探查】 会话对方/群 username 候选列名
        {"username", {"username", "user_name", "usrName", "strUsrName", "talker", "conv_id"}, true,
         FieldTransform::None, "【需探查】会话 username 列名"},
        // 【需探查】 最后一条消息摘要文本候选列名
        {"summary", {"summary", "digest", "content", "strContent", "last_msg_summary"}, false,
         FieldTransform::None, "【需探查】会话最后摘要列名"},
        // 【需探查】 会话最后活跃时间候选列名（秒或毫秒）
        {"last_timestamp",
         {"last_timestamp", "sort_timestamp", "last_time", "nTime",
          "update_time", "timestamp", "conversationTime"},
         false, FieldTransform::EpochSecondsOrMillis,
         "【需探查】会话最后活跃时间列名及秒/毫秒单位"},
        // 【需探查】 未读计数候选列名
        {"unread_count", {"unread_count", "unread_cnt", "nUnReadCount", "unReadCount", "unread"},
         false, FieldTransform::None, "【需探查】会话未读消息数列名"},
        // 【需探查】 最后消息类型候选列名
        {"last_msg_type", {"last_msg_type", "last_msg_local_type", "msg_type", "nMsgType"}, false,
         FieldTransform::None, "【需探查】会话最后消息类型码列名"},
        // 【需探查】 最后消息发送者候选列名
        {"last_msg_sender", {"last_msg_sender", "last_sender_display_name", "sender"}, false,
         FieldTransform::None, "【需探查】会话最后消息发送者列名"},
    };
    p.tables.push_back(std::move(session_tbl));

    // -------------------------------------------------------------------------
    // 5. Message 分片库：Name2Id 发送者/会话 ID 映射表（【需探查】）
    // -------------------------------------------------------------------------
    TableSpec name2id_tbl;
    name2id_tbl.logical_entity = "name2id";
    name2id_tbl.expected_db_kind = SourceDbKind::Message;
    name2id_tbl.match_kind = TableMatchKind::ExactCaseInsensitive;
    // 【需探查】 message_*.db 内 username <-> 整数 id 映射表名
    name2id_tbl.candidates = {"Name2Id", "wxid_map", "user_id_map"};
    name2id_tbl.table_required = false;
    name2id_tbl.probe_note = "【需探查】分片内 Name2Id 表名及主键形态（显式 id 列或隐式 rowid）";
    name2id_tbl.fields = {
        // 【需探查】 Name2Id 整数主键列（若建表仅含 user_name TEXT，则自动回退绑定 SQLite 隐式 rowid）
        {"id", {"id", "user_id", "local_id", "name_id", "rowid"}, true,
         FieldTransform::None, "【需探查】Name2Id 整数 id 列或隐式 rowid"},
        // 【需探查】 Name2Id username 文本列
        {"username", {"user_name", "username", "usrName", "wxid", "name"}, true,
         FieldTransform::None, "【需探查】Name2Id username 列名"},
    };
    p.tables.push_back(std::move(name2id_tbl));

    // -------------------------------------------------------------------------
    // 6. Message 分片库：按会话哈希分表的消息表 Msg_<32hex>（【需探查】）
    // -------------------------------------------------------------------------
    TableSpec msg_tbl;
    msg_tbl.logical_entity = "message";
    msg_tbl.expected_db_kind = SourceDbKind::Message;
    msg_tbl.match_kind = TableMatchKind::PrefixPlusHex32CaseInsensitive;
    // 【需探查】 会话消息表名前缀（常见 Msg_<md5(username)>）
    msg_tbl.candidates = {"Msg_"};
    msg_tbl.table_required = true;
    msg_tbl.probe_note = "【需探查】消息分表前缀模式 Msg_<md5(username)> 及列结构";
    // 社区 Windows 真机报告中的列名优先，保留旧别名，仍待本机复核。
    msg_tbl.fields = {
        // 【需探查】 分片表内单调自增主键 local_id
        {"local_id", {"local_id", "localId", "mesLocalID", "msg_id", "id"}, true,
         FieldTransform::None, "【需探查】消息表本地自增主键列名"},
        // 【需探查】 全局服务器消息 ID（64 位整数）
        {"server_id", {"server_id", "msgSvrID", "mesSvrID", "svr_id", "server_seq"}, false,
         FieldTransform::None, "【需探查】服务器全局消息 ID 列名"},
        // 【需探查】 消息类型码（可能为 64 位整数：低 32 位主类型、高 32 位子类型）
        {"local_type", {"local_type", "type", "mesType", "msg_type"}, true,
         FieldTransform::High32SubtypePackedType,
         "【需探查】消息类型列名及高 32 位子类型编码规则"},
        // 【需探查】 专用同秒排序序号列
        {"sort_seq", {"sort_seq", "seq", "create_seq", "msgSeq"}, false,
         FieldTransform::None, "【需探查】消息专用排序序号列名"},
        // 【需探查】 消息创建时间戳（秒或毫秒）
        {"create_time", {"create_time", "createTime", "mesCreateTime", "timestamp"}, true,
         FieldTransform::EpochSecondsOrMillis, "【需探查】消息创建时间列名及单位"},
        // 【需探查】 关联 Name2Id 的发送者整数 ID 列
        {"real_sender_id", {"real_sender_id", "sender_id", "des_id", "name_id"}, false,
         FieldTransform::None, "【需探查】关联 Name2Id 的发送者整数 ID 列名"},
        // 【需探查】 独立发送者 username 字符串列
        {"sender_username",
         {"sender_username", "sender", "real_sender", "talker_wxid", "from_username"},
         false, FieldTransform::None, "【需探查】独立发送者 username 列名"},
        // 【需探查】 是否本人发送（1=本人, 0=对方；注意部分旧版 WCDB Des 列极性相反，待实机核实）
        {"is_sender", {"is_sender", "isSend", "is_self"}, false,
         FieldTransform::None, "【需探查】是否本人发送列名及布尔极性"},
        // 【需探查】 消息状态码列
        {"status", {"status", "mesStatus", "msg_status", "flag"}, false,
         FieldTransform::None, "【需探查】消息状态码列名及撤回状态值"},
        // 【需探查】 消息主内容列（可能为 UTF-8 文本、XML 或带 zstd 28 b5 2f fd 魔数的压缩二进制）
        {"message_content",
         {"message_content", "content", "strContent", "mesContent"},
         true, FieldTransform::MaybeCompressedBlobOrText,
         "【需探查】消息内容列名及压缩算法（zstd 等）"},
        // 【需探查】 独立压缩内容列（若存在）
        {"compress_content", {"compress_content", "compressed_content", "CompressContent"}, false,
         FieldTransform::MaybeCompressedBlobOrText, "【需探查】独立压缩内容列名"},
        // 【需探查】 附加元数据二进制列
        {"packed_info_data",
         {"packed_info_data", "extra_buf", "bytes_extra", "BytesExtra", "ext_info"},
         false, FieldTransform::None, "【需探查】packed_info_data 本地图片哈希及二进制结构"},
    };
    p.tables.push_back(std::move(msg_tbl));

    return p;
  }();
  return kProfile;
}

const TableSpec* SchemaProfile::find_table_spec(std::string_view logical_entity) const noexcept {
  for (const auto& t : tables) {
    if (t.logical_entity == logical_entity) {
      return &t;
    }
  }
  return nullptr;
}

Result<std::string> compute_md5_hex(std::string_view input) {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (ctx == nullptr) {
    return Error{ErrorLayer::Adapter, ErrorCode::CryptoError,
                 "EVP_MD_CTX_new failed for MD5"};
  }

  // OpenSSL 3: prefer explicit EVP_MD_fetch; fall back to EVP_md5().
  // In FIPS-only environments where MD5 is disabled in available providers,
  // fetch or DigestInit_ex fails cleanly and we return ErrorCode::CryptoError.
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  EVP_MD* fetched_md = EVP_MD_fetch(nullptr, "MD5", nullptr);
  const EVP_MD* md = (fetched_md != nullptr) ? fetched_md : EVP_md5();
#else
  const EVP_MD* md = EVP_md5();
#endif
  if (md == nullptr) {
    EVP_MD_CTX_free(ctx);
    return Error{ErrorLayer::Adapter, ErrorCode::CryptoError,
                 "MD5 digest algorithm unavailable in OpenSSL provider"};
  }

  std::array<std::uint8_t, 16> digest{};
  unsigned int dlen = 0;
  const char empty_byte = '\0';
  const void* ptr = input.empty() ? static_cast<const void*>(&empty_byte)
                                  : static_cast<const void*>(input.data());
  const bool ok =
      (EVP_DigestInit_ex(ctx, md, nullptr) == 1) &&
      (EVP_DigestUpdate(ctx, ptr, input.size()) == 1) &&
      (EVP_DigestFinal_ex(ctx, digest.data(), &dlen) == 1) &&
      (dlen == digest.size());

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  EVP_MD_free(fetched_md);
#endif
  EVP_MD_CTX_free(ctx);

  if (!ok) {
    return Error{ErrorLayer::Adapter, ErrorCode::CryptoError,
                 "OpenSSL EVP MD5 computation failed (possibly blocked by FIPS provider)"};
  }
  return bytes_to_hex(digest);
}

std::uint32_t extract_message_shard_order(std::string_view relative_path) noexcept {
  const std::size_t slash = relative_path.rfind('/');
  std::string_view fname =
      (slash != std::string_view::npos) ? relative_path.substr(slash + 1) : relative_path;
  const std::size_t dot = fname.find('.');
  if (dot != std::string_view::npos) {
    fname = fname.substr(0, dot);
  }
  // Parse trailing digits (e.g. "message_0" -> 0, "message_12" -> 12).
  std::size_t digit_end = fname.size();
  std::size_t digit_start = digit_end;
  while (digit_start > 0 &&
         std::isdigit(static_cast<unsigned char>(fname[digit_start - 1]))) {
    --digit_start;
  }
  if (digit_start == digit_end) {
    return 0;
  }
  std::uint64_t acc = 0;
  for (std::size_t i = digit_start; i < digit_end; ++i) {
    acc = acc * 10ULL + static_cast<std::uint64_t>(fname[i] - '0');
    if (acc > 0xffffffffULL) {
      return 0xffffffffu;
    }
  }
  return static_cast<std::uint32_t>(acc);
}

std::string anonymize_table_pattern(
    std::string_view table_name,
    const SchemaProfile& profile) {
  for (const auto& tspec : profile.tables) {
    if (tspec.match_kind == TableMatchKind::PrefixPlusHex32CaseInsensitive) {
      std::string matched_prefix;
      if (match_prefix_hex32(table_name, tspec.candidates, &matched_prefix, nullptr)) {
        const std::string canonical_prefix =
            tspec.candidates.empty() ? matched_prefix : tspec.candidates.front();
        return canonical_prefix + "<32hex>";
      }
    }
  }

  // Defense-in-depth: replace any contiguous >=32 hex run in unrecognized table names
  // so MD5/SHA hashes of usernames can never leak into ProbeReport.
  std::string out;
  std::size_t i = 0;
  while (i < table_name.size()) {
    if (is_hex_char(table_name[i])) {
      std::size_t j = i;
      while (j < table_name.size() && is_hex_char(table_name[j])) {
        ++j;
      }
      if (j - i == 32) {
        out.append("<32hex>");
        i = j;
        continue;
      }
      if (j - i > 32) {
        out.append("<hex>");
        i = j;
        continue;
      }
    }
    out.push_back(table_name[i]);
    ++i;
  }
  return out;
}

const char* ProbeReport::sync_status() const noexcept {
  if (integrity_failed) return "failed";
  if (has_sync_errors()) return "degraded";
  return index_gaps ? kIndexGapsStatus : "ok";
}

JsonValue ProbeReport::to_json() const {
  JsonValue root = JsonValue::make_object();
  root.set("account", JsonValue::make_string(redacted_account_id));
  root.set("status", JsonValue::make_string(sync_status()));
  root.set("degraded", JsonValue::make_bool(any_degraded()));
  root.set("profile", JsonValue::make_string(profile_name));
  root.set("schema_fingerprint", JsonValue::make_string(schema_fingerprint));
  root.set("profile_match", JsonValue::make_string(profile_match));
  root.set("contact_degraded", JsonValue::make_bool(contact_degraded));
  root.set("session_degraded", JsonValue::make_bool(session_degraded));
  root.set("message_degraded", JsonValue::make_bool(message_degraded));

  JsonValue warn_arr = JsonValue::make_array();
  for (const auto& w : warnings) {
    warn_arr.push(JsonValue::make_string(w));
  }
  root.set("warnings", std::move(warn_arr));

  JsonValue dbs_arr = JsonValue::make_array();
  for (const auto& db : databases) {
    JsonValue d = JsonValue::make_object();
    d.set("relative_path", JsonValue::make_string(db.relative_path));
    d.set("integrity_check", JsonValue::make_string(db.integrity_status));
    d.set("kind", JsonValue::make_string(source_db_kind_name(db.kind)));
    d.set("readable", JsonValue::make_bool(db.readable));
    d.set("degraded", JsonValue::make_bool(db.degraded));
    if (!db.error_detail.empty()) {
      d.set("error", JsonValue::make_string(db.error_detail));
    }

    JsonValue pats_arr = JsonValue::make_array();
    for (const auto& tp : db.table_patterns) {
      JsonValue p = JsonValue::make_object();
      p.set("logical_entity", JsonValue::make_string(tp.logical_entity));
      p.set("table_pattern", JsonValue::make_string(tp.table_pattern));
      p.set("matching_tables", JsonValue::make_int(tp.matching_table_count));
      p.set("row_magnitude", JsonValue::make_string(tp.row_magnitude));
      p.set("degraded", JsonValue::make_bool(tp.degraded));
      if (!tp.group_sender_binding.empty()) {
        p.set("group_sender_binding", JsonValue::make_string(tp.group_sender_binding));
      }

      JsonValue cols_arr = JsonValue::make_array();
      for (const auto& c : tp.columns) {
        JsonValue co = JsonValue::make_object();
        co.set("name", JsonValue::make_string(c.name));
        co.set("type", JsonValue::make_string(c.declared_type));
        co.set("not_null", JsonValue::make_bool(c.not_null));
        co.set("pk", JsonValue::make_bool(c.primary_key));
        cols_arr.push(std::move(co));
      }
      p.set("columns", std::move(cols_arr));
      auto indexes = JsonValue::make_array();
      for (const auto& name : tp.index_patterns) indexes.push(JsonValue::make_string(name));
      p.set("index_patterns", std::move(indexes));
      if (!tp.content_formats.empty()) {
        auto formats = JsonValue::make_object();
        for (const auto& [name, count] : tp.content_formats) {
          formats.set(name, JsonValue::make_int(static_cast<std::int64_t>(count)));
        }
        p.set("content_formats", std::move(formats));
      }

      JsonValue bound_obj = JsonValue::make_object();
      for (const auto& bf : tp.bound_fields) {
        bound_obj.set(bf.logical_field, JsonValue::make_string(bf.actual_column));
      }
      p.set("bound_fields", std::move(bound_obj));

      JsonValue miss_arr = JsonValue::make_array();
      for (const auto& m : tp.missing_required_fields) {
        miss_arr.push(JsonValue::make_string(m));
      }
      p.set("missing_required_fields", std::move(miss_arr));

      JsonValue unk_arr = JsonValue::make_array();
      for (const auto& u : tp.unknown_columns) {
        unk_arr.push(JsonValue::make_string(u));
      }
      p.set("unknown_columns", std::move(unk_arr));

      if (!tp.type_code_distribution.empty()) {
        JsonValue dist_obj = JsonValue::make_object();
        for (const auto& kv : tp.type_code_distribution) {
          dist_obj.set(std::to_string(kv.first),
                       JsonValue::make_int(static_cast<std::int64_t>(kv.second)));
        }
        p.set("type_code_distribution", std::move(dist_obj));
      }
      pats_arr.push(std::move(p));
    }
    d.set("table_patterns", std::move(pats_arr));
    dbs_arr.push(std::move(d));
  }
  root.set("databases", std::move(dbs_arr));
  return root;
}

ProbeReport SchemaAdapter::probe_account(
    std::string_view account_id,
    const std::vector<MirrorDbInput>& mirrors,
    bool collect_statistics) const {
  ProbeReport report;
  report.redacted_account_id = Discovery::redact_account_id(account_id);
  report.profile_name = profile_.name;

  bool found_contact_db = false;
  bool found_session_db = false;
  bool found_message_db = false;
  bool found_any_msg_table = false;

  // Canonical items for deterministic schema fingerprint:
  // sorted strings of "<db_kind>|<table_pattern>|<sorted_col_lower:type_upper,...>"
  std::set<std::string> fingerprint_components;

  for (const auto& mir : mirrors) {
    DbProbeReport db_rep;
    db_rep.relative_path = mir.relative_path;
    db_rep.kind = mir.kind;
    db_rep.integrity_status = mir.integrity_status;
    if (mir.integrity_status == kIndexGapsStatus) {
      db_rep.degraded = true;
      report.index_gaps = true;
      report.warnings.push_back(mir.relative_path +
          ": MMFtsTokenizer unavailable, physical tables checked, virtual index unchecked");
    } else if (mir.integrity_status == "failed") {
      report.integrity_failed = true;
    }
    // Source search indexes participate in verification only. Never use them
    // for routing, schema fingerprints, message ingestion or search.
    if (mir.kind == SourceDbKind::MessageFts) {
      db_rep.readable = mir.available;
      db_rep.error_detail = mir.error_detail;
      if (!mir.available) {
        db_rep.degraded = true;
        report.profile_match = "degraded";
      }
      report.databases.push_back(std::move(db_rep));
      continue;
    }

    if (!mir.available) {
      db_rep.readable = false;
      db_rep.degraded = true;
      db_rep.error_detail = mir.error_detail.empty() ? "Mirror unavailable" : mir.error_detail;
      if (mir.kind == SourceDbKind::Contact) report.contact_degraded = true;
      if (mir.kind == SourceDbKind::Session) report.session_degraded = true;
      if (mir.kind == SourceDbKind::Message) report.message_degraded = true;
      report.databases.push_back(std::move(db_rep));
      continue;
    }

    auto db_open = SqliteDb::open_readonly(mir.mirror_path, ErrorLayer::Adapter);
    if (!db_open.ok()) {
      db_rep.readable = false;
      db_rep.degraded = true;
      db_rep.error_detail = db_open.error().code_name();
      if (mir.kind == SourceDbKind::Contact) report.contact_degraded = true;
      if (mir.kind == SourceDbKind::Session) report.session_degraded = true;
      if (mir.kind == SourceDbKind::Message) report.message_degraded = true;
      report.databases.push_back(std::move(db_rep));
      continue;
    }
    const SqliteDb& db = db_open.value();

    if (mir.kind == SourceDbKind::Contact) found_contact_db = true;
    if (mir.kind == SourceDbKind::Session) found_session_db = true;
    if (mir.kind == SourceDbKind::Message) found_message_db = true;

    auto tables_res = list_user_tables(db);
    if (!tables_res.ok()) {
      db_rep.readable = false;
      db_rep.degraded = true;
      db_rep.error_detail = tables_res.error().code_name();
      if (mir.kind == SourceDbKind::Contact) report.contact_degraded = true;
      if (mir.kind == SourceDbKind::Session) report.session_degraded = true;
      if (mir.kind == SourceDbKind::Message) report.message_degraded = true;
      report.databases.push_back(std::move(db_rep));
      continue;
    }

    bool shard_has_name2id = false;
    struct AggregatedPattern {
      TablePatternProbe probe;
      std::uint64_t total_rows = 0;
      bool columns_initialized = false;
    };
    std::map<std::string, AggregatedPattern> grouped;
    std::set<std::string> matched_logical_entities;

    // First check if Name2Id is present in message shard for group sender binding diagnosis.
    if (mir.kind == SourceDbKind::Message) {
      if (const TableSpec* n2i_spec = profile_.find_table_spec("name2id")) {
        for (const auto& tname : tables_res.value()) {
          if (match_exact_ci(tname, n2i_spec->candidates)) {
            auto cols = read_table_columns(db, tname);
            if (cols.ok()) {
              auto b = bind_table_columns(db, tname, cols.value(), *n2i_spec);
              if (!b.degraded) {
                shard_has_name2id = true;
              }
            }
          }
        }
      }
    }

    for (const auto& tname : tables_res.value()) {
      const TableSpec* matched_spec = nullptr;
      for (const auto& tspec : profile_.tables) {
        if (tspec.expected_db_kind != mir.kind) {
          continue;
        }
        if (tspec.match_kind == TableMatchKind::ExactCaseInsensitive &&
            match_exact_ci(tname, tspec.candidates)) {
          matched_spec = &tspec;
          break;
        }
        if (tspec.match_kind == TableMatchKind::PrefixPlusHex32CaseInsensitive &&
            match_prefix_hex32(tname, tspec.candidates, nullptr, nullptr)) {
          matched_spec = &tspec;
          break;
        }
      }

      auto cols_res = read_table_columns(db, tname);
      if (!cols_res.ok()) {
        continue;
      }
      const auto& cols = cols_res.value();

      const std::string pattern = anonymize_table_pattern(tname, profile_);
      const std::string logical =
          (matched_spec != nullptr) ? matched_spec->logical_entity : "unrecognized";
      std::string group_key = logical;

      // Record fingerprint component (table pattern + sorted col_name:type).
      {
        std::vector<std::string> col_sigs;
        col_sigs.reserve(cols.size());
        for (const auto& c : cols) {
          col_sigs.push_back(ascii_lower(c.name) + ":" + ascii_upper(c.declared_type));
        }
        std::sort(col_sigs.begin(), col_sigs.end());
        std::string comp = std::string(source_db_kind_name(mir.kind)) + "|" + pattern + "|";
        for (std::size_t i = 0; i < col_sigs.size(); ++i) {
          if (i > 0) comp.push_back(',');
          comp.append(col_sigs[i]);
        }
        group_key += "|" + comp;
        fingerprint_components.insert(std::move(comp));
      }

      auto& agg = grouped[group_key];
      agg.probe.logical_entity = logical;
      agg.probe.table_pattern = pattern;
      ++agg.probe.matching_table_count;

      // Inspect structure only. Never include index SQL or expression literals.
      if (collect_statistics) {
        auto indexes = db.prepare("PRAGMA index_list(" + sqlite_quote_ident(tname) + ");");
        if (indexes) {
          while (true) {
            auto step = indexes.value().step();
            if (!step || !step.value()) break;
            agg.probe.index_patterns.insert(
                anonymize_table_pattern(indexes.value().column_text(1), profile_));
          }
        }
        const std::string cnt_sql = "SELECT COUNT(*) FROM " + sqlite_quote_ident(tname) + ";";
        auto cnt_stmt = db.prepare(cnt_sql);
        if (cnt_stmt.ok() && cnt_stmt.value().step().ok()) {
          const auto n = cnt_stmt.value().column_int64(0);
          if (n > 0) {
            agg.total_rows += static_cast<std::uint64_t>(n);
          }
        }
      }

      if (matched_spec != nullptr) {
        matched_logical_entities.insert(matched_spec->logical_entity);
        if (matched_spec->logical_entity == "message") {
          found_any_msg_table = true;
        }
        TableBinding binding = bind_table_columns(db, tname, cols, *matched_spec);
        if (binding.member_ids && !binding.degraded &&
            !read_members(db, profile_, tables_res.value(), binding, nullptr)) {
          binding.degraded = true;
          report.warnings.push_back(kMemberWarning);
        }
        if (!agg.columns_initialized) {
          agg.columns_initialized = true;
          agg.probe.columns = cols;
          for (const auto& kv : binding.bound_columns) {
            agg.probe.bound_fields.push_back(BoundFieldInfo{kv.first, kv.second});
          }
          agg.probe.missing_required_fields = binding.missing_required;
          agg.probe.unknown_columns = binding.unknown_columns;

          if (matched_spec->logical_entity == "message") {
            std::string chosen_sender = "unbound";
            for (GroupSenderStrategy strat : profile_.group_sender_strategies) {
              if (strat == GroupSenderStrategy::DedicatedColumn &&
                  binding.bound_columns.count("sender_username") > 0) {
                chosen_sender = group_sender_strategy_name(strat);
                break;
              }
              if (strat == GroupSenderStrategy::Name2IdLookup &&
                  binding.bound_columns.count("real_sender_id") > 0 &&
                  shard_has_name2id) {
                chosen_sender = group_sender_strategy_name(strat);
                break;
              }
              if (strat == GroupSenderStrategy::ContentPrefix &&
                  binding.bound_columns.count("message_content") > 0) {
                chosen_sender = group_sender_strategy_name(strat);
                break;
              }
            }
            agg.probe.group_sender_binding = chosen_sender;
          }
        } else {
          // If another Msg_<32hex> table in the same shard lacks a required column, union it.
          for (const auto& m : binding.missing_required) {
            if (std::find(agg.probe.missing_required_fields.begin(),
                          agg.probe.missing_required_fields.end(),
                          m) == agg.probe.missing_required_fields.end()) {
              agg.probe.missing_required_fields.push_back(m);
            }
          }
        }

        if (binding.degraded) {
          agg.probe.degraded = true;
          db_rep.degraded = true;
          if (mir.kind == SourceDbKind::Contact) report.contact_degraded = true;
          if (mir.kind == SourceDbKind::Session) report.session_degraded = true;
          if (mir.kind == SourceDbKind::Message) report.message_degraded = true;
        }

        // Type code histogram for message tables (reads ONLY integer type column, zero content!).
        if (collect_statistics && matched_spec->logical_entity == "message") {
          // Return only fixed format labels. No user bytes or XML text leave SQLite.
          for (const char* field : {"message_content", "compress_content"}) {
            auto content = binding.bound_columns.find(field);
            if (content == binding.bound_columns.end()) continue;
            const auto col = sqlite_quote_ident(content->second);
            auto formats = db.prepare(
                "SELECT CASE WHEN length(b)=0 THEN 'empty' "
                "WHEN substr(b,1,4)=X'28B52FFD' THEN 'zstd' "
                "WHEN substr(b,1,4)=X'04224D18' THEN 'lz4' "
                "WHEN substr(b,1,2)=X'1F8B' THEN 'gzip' "
                "WHEN substr(b,1,1)=X'3C' THEN 'xml_like' "
                "ELSE 'other' END AS fmt, COUNT(*) "
                "FROM (SELECT substr(CAST(" + col + " AS BLOB),1,4) AS b FROM " +
                sqlite_quote_ident(tname) + " WHERE " + col + " IS NOT NULL) GROUP BY 1;");
            if (!formats) continue;
            while (true) {
              auto row = formats.value().step();
              if (!row || !row.value()) break;
              const auto key = std::string(field) + "." + formats.value().column_text(0);
              agg.probe.content_formats[key] +=
                  static_cast<std::uint64_t>(formats.value().column_int64(1));
            }
          }
          auto type_it = binding.bound_columns.find("local_type");
          if (type_it != binding.bound_columns.end()) {
            const std::string q_col = sqlite_quote_ident(type_it->second);
            const std::string q_tbl = sqlite_quote_ident(tname);
            const std::string dist_sql =
                "SELECT " + q_col + ", COUNT(*) FROM " + q_tbl + " GROUP BY " + q_col + ";";
            auto dist_stmt = db.prepare(dist_sql);
            if (dist_stmt.ok()) {
              while (true) {
                auto sr = dist_stmt.value().step();
                if (!sr.ok() || !sr.value()) break;
                const std::int64_t code = dist_stmt.value().column_int64(0);
                const std::int64_t cnt = dist_stmt.value().column_int64(1);
                if (cnt > 0) {
                  agg.probe.type_code_distribution[code] += static_cast<std::uint64_t>(cnt);
                }
              }
            }
          }
        }
      } else if (!agg.columns_initialized) {
        agg.columns_initialized = true;
        agg.probe.columns = cols;
      }
    }

    // Check required TableSpecs for Contact / Session DBs (message tables may span multiple shards,
    // so message table presence is checked across all shards below).
    for (const auto& tspec : profile_.tables) {
      if (tspec.expected_db_kind == mir.kind && tspec.table_required &&
          mir.kind != SourceDbKind::Message) {
        if (matched_logical_entities.find(tspec.logical_entity) == matched_logical_entities.end()) {
          db_rep.degraded = true;
          if (mir.kind == SourceDbKind::Contact) report.contact_degraded = true;
          if (mir.kind == SourceDbKind::Session) report.session_degraded = true;
          report.warnings.push_back(
              "Missing required logical table '" + tspec.logical_entity +
              "' in " + mir.relative_path);
        }
      }
    }

    for (auto& kv : grouped) {
      kv.second.probe.row_magnitude = format_row_magnitude(kv.second.total_rows);
      db_rep.table_patterns.push_back(std::move(kv.second.probe));
    }
    report.databases.push_back(std::move(db_rep));
  }

  if (found_message_db && !found_any_msg_table) {
    report.message_degraded = true;
    report.warnings.push_back("No Msg_<32hex> tables found in message database(s)");
  }
  if (!found_contact_db) {
    report.contact_degraded = true;
    report.warnings.push_back("No readable contact database found");
  }
  if (!found_session_db) {
    report.session_degraded = true;
    report.warnings.push_back("No readable session database found");
  }
  if (!found_message_db) {
    report.message_degraded = true;
    report.warnings.push_back("No readable message database found");
  }

  HasherSha256 fp_hasher;
  fp_hasher.update_str(profile_.name);
  for (const auto& comp : fingerprint_components) {
    fp_hasher.update_str(comp);
  }
  report.schema_fingerprint = fp_hasher.finish_hex(16);

  if (report.has_sync_errors()) {
    report.profile_match = "degraded";
  } else if (profile_.known_fingerprints.count(report.schema_fingerprint) > 0) {
    report.profile_match = "verified";
  } else {
    report.profile_match = "compatible";
  }

  return report;
}

Result<ContactReadResult> SchemaAdapter::read_contacts_and_chatrooms(
    const std::filesystem::path& contact_mirror_path) const {
  auto db_res = SqliteDb::open_readonly(contact_mirror_path, ErrorLayer::Adapter);
  if (!db_res.ok()) {
    return db_res.error();
  }
  const SqliteDb& db = db_res.value();

  auto tables_res = list_user_tables(db);
  if (!tables_res.ok()) {
    return tables_res.error();
  }
  const auto& tables = tables_res.value();

  ContactReadResult out;

  // 1) Read required contact table
  const TableSpec* contact_spec = profile_.find_table_spec("contact");
  std::string contact_table_name;
  if (contact_spec != nullptr) {
    for (const auto& t : tables) {
      if (match_exact_ci(t, contact_spec->candidates)) {
        contact_table_name = t;
        break;
      }
    }
  }
  if (contact_spec == nullptr || contact_table_name.empty()) {
    out.degraded = true;
    out.degraded_reason = "Required contact table not found in contact.db";
  } else {
    auto cols_res = read_table_columns(db, contact_table_name);
    if (!cols_res.ok()) {
      return cols_res.error();
    }
    TableBinding b = bind_table_columns(db, contact_table_name, cols_res.value(), *contact_spec);
    if (b.degraded) {
      out.degraded = true;
      out.degraded_reason =
          "Contact table missing required field(s): " + b.missing_required.front();
    } else {
      const std::string sql = "SELECT * FROM " + sqlite_quote_ident(contact_table_name) + ";";
      auto stmt_res = db.prepare(sql);
      if (!stmt_res.ok()) {
        return stmt_res.error();
      }
      auto& stmt = stmt_res.value();

      std::map<std::string, int> col_idx;
      for (int c = 0; c < stmt.column_count(); ++c) {
        col_idx[ascii_lower(stmt.column_name(c))] = c;
      }
      const auto idx_of = [&](const char* logical) -> int {
        auto it = b.bound_columns.find(logical);
        if (it == b.bound_columns.end()) return -1;
        auto cit = col_idx.find(ascii_lower(it->second));
        return cit != col_idx.end() ? cit->second : -1;
      };

      const int i_user = idx_of("username");
      const int i_alias = idx_of("alias");
      const int i_remark = idx_of("remark");
      const int i_nick = idx_of("nickname");
      const int i_type = idx_of("contact_type");
      const int i_avatar = idx_of("avatar_url");

      std::vector<std::pair<std::string, int>> unmapped_indices;
      for (const auto& ucol : b.unknown_columns) {
        auto cit = col_idx.find(ascii_lower(ucol));
        if (cit != col_idx.end()) {
          unmapped_indices.emplace_back(ucol, cit->second);
        }
      }

      while (true) {
        auto sr = stmt.step();
        if (!sr.ok()) return sr.error();
        if (!sr.value()) break;

        RawContactRow row;
        if (i_user >= 0) row.username = stmt.column_text(i_user);
        if (row.username.empty()) continue;
        if (i_alias >= 0) row.alias = stmt.column_text(i_alias);
        if (i_remark >= 0) row.remark = stmt.column_text(i_remark);
        if (i_nick >= 0) row.nickname = stmt.column_text(i_nick);
        if (i_type >= 0 && !stmt.column_is_null(i_type)) {
          row.contact_type = stmt.column_int64(i_type);
          row.has_contact_type = true;
        }
        if (i_avatar >= 0) row.avatar_url = stmt.column_text(i_avatar);

        for (const auto& [uname, uidx] : unmapped_indices) {
          if (!stmt.column_is_null(uidx)) {
            row.unmapped.push_back(UnmappedField{uname, extract_unmapped_column_value(stmt, uidx)});
          }
        }
        out.contacts.push_back(std::move(row));
      }
    }
  }

  const auto members = contact_binding(db, profile_, tables, "chatroom_member");
  // 2) Optional chatroom table
  if (const TableSpec* cr_spec = profile_.find_table_spec("chatroom")) {
    std::string cr_table;
    for (const auto& t : tables) {
      if (match_exact_ci(t, cr_spec->candidates)) {
        cr_table = t;
        break;
      }
    }
    if (!cr_table.empty()) {
      auto cols_res = read_table_columns(db, cr_table);
      if (cols_res.ok()) {
        TableBinding b = bind_table_columns(db, cr_table, cols_res.value(), *cr_spec);
        if (!b.degraded) {
          const std::string sql = "SELECT * FROM " + sqlite_quote_ident(cr_table) + ";";
          auto stmt_res = db.prepare(sql);
          if (stmt_res.ok()) {
            auto& stmt = stmt_res.value();
            std::map<std::string, int> col_idx;
            for (int c = 0; c < stmt.column_count(); ++c) {
              col_idx[ascii_lower(stmt.column_name(c))] = c;
            }
            const auto idx_of = [&](const char* logical) -> int {
              auto it = b.bound_columns.find(logical);
              if (it == b.bound_columns.end()) return -1;
              auto cit = col_idx.find(ascii_lower(it->second));
              return cit != col_idx.end() ? cit->second : -1;
            };
            const int i_user = idx_of("username");
            const int i_owner = idx_of("owner");
            int i_members = idx_of("members_blob");
            // The Windows ID layout stores opaque metadata in the room extension.
            if (i_members < 0 && !members.member_ids) i_members = idx_of("room_extension");
            const int i_dnames = idx_of("display_names");

            std::vector<std::pair<std::string, int>> unmapped_indices;
            for (const auto& ucol : b.unknown_columns) {
              auto cit = col_idx.find(ascii_lower(ucol));
              if (cit != col_idx.end()) {
                unmapped_indices.emplace_back(ucol, cit->second);
              }
            }

            while (true) {
              auto sr = stmt.step();
              if (!sr.ok() || !sr.value()) break;
              RawChatroomRow row;
              if (i_user >= 0) row.username = stmt.column_text(i_user);
              if (row.username.empty()) continue;
              if (i_owner >= 0) row.owner = stmt.column_text(i_owner);
              if (i_members >= 0) row.members_raw = stmt.column_text(i_members);
              if (i_dnames >= 0) row.display_names_raw = stmt.column_text(i_dnames);
              for (const auto& [uname, uidx] : unmapped_indices) {
                if (!stmt.column_is_null(uidx)) {
                  row.unmapped.push_back(
                      UnmappedField{uname, extract_unmapped_column_value(stmt, uidx)});
                }
              }
              out.chatrooms.push_back(std::move(row));
            }
          }
        }
      }
    }
  }

  // 3) Optional chatroom_member table
  if (members.degraded || (members.spec && !read_members(db, profile_, tables, members, &out))) {
    out.degraded = true;
    if (out.degraded_reason.empty()) {
      out.degraded_reason = members.member_ids ? kMemberWarning : "Invalid chatroom_member binding";
    }
  }

  return out;
}

Result<SessionReadResult> SchemaAdapter::read_sessions(
    const std::filesystem::path& session_mirror_path) const {
  auto db_res = SqliteDb::open_readonly(session_mirror_path, ErrorLayer::Adapter);
  if (!db_res.ok()) {
    return db_res.error();
  }
  const SqliteDb& db = db_res.value();

  auto tables_res = list_user_tables(db);
  if (!tables_res.ok()) {
    return tables_res.error();
  }

  SessionReadResult out;
  const TableSpec* sess_spec = profile_.find_table_spec("session");
  std::string sess_table;
  if (sess_spec != nullptr) {
    for (const auto& t : tables_res.value()) {
      if (match_exact_ci(t, sess_spec->candidates)) {
        sess_table = t;
        break;
      }
    }
  }
  if (sess_spec == nullptr || sess_table.empty()) {
    out.degraded = true;
    out.degraded_reason = "Required session table not found in session.db";
    return out;
  }

  auto cols_res = read_table_columns(db, sess_table);
  if (!cols_res.ok()) {
    return cols_res.error();
  }
  TableBinding b = bind_table_columns(db, sess_table, cols_res.value(), *sess_spec);
  if (b.degraded) {
    out.degraded = true;
    out.degraded_reason =
        "Session table missing required field(s): " + b.missing_required.front();
    return out;
  }

  const std::string sql = "SELECT * FROM " + sqlite_quote_ident(sess_table) + ";";
  auto stmt_res = db.prepare(sql);
  if (!stmt_res.ok()) {
    return stmt_res.error();
  }
  auto& stmt = stmt_res.value();

  std::map<std::string, int> col_idx;
  for (int c = 0; c < stmt.column_count(); ++c) {
    col_idx[ascii_lower(stmt.column_name(c))] = c;
  }
  const auto idx_of = [&](const char* logical) -> int {
    auto it = b.bound_columns.find(logical);
    if (it == b.bound_columns.end()) return -1;
    auto cit = col_idx.find(ascii_lower(it->second));
    return cit != col_idx.end() ? cit->second : -1;
  };

  const int i_user = idx_of("username");
  const int i_sum = idx_of("summary");
  const int i_ts = idx_of("last_timestamp");
  const int i_unread = idx_of("unread_count");
  const int i_mtype = idx_of("last_msg_type");
  const int i_sender = idx_of("last_msg_sender");

  std::vector<std::pair<std::string, int>> unmapped_indices;
  for (const auto& ucol : b.unknown_columns) {
    auto cit = col_idx.find(ascii_lower(ucol));
    if (cit != col_idx.end()) {
      unmapped_indices.emplace_back(ucol, cit->second);
    }
  }

  while (true) {
    auto sr = stmt.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;

    RawSessionRow row;
    if (i_user >= 0) row.username = stmt.column_text(i_user);
    if (row.username.empty()) continue;
    if (i_sum >= 0) row.summary = stmt.column_text(i_sum);
    if (i_ts >= 0) row.last_timestamp = normalize_epoch_seconds(stmt.column_int64(i_ts), profile_);
    if (i_unread >= 0) row.unread_count = stmt.column_int64(i_unread);
    if (i_mtype >= 0) row.last_msg_type = stmt.column_int64(i_mtype);
    if (i_sender >= 0) row.last_msg_sender = stmt.column_text(i_sender);

    for (const auto& [uname, uidx] : unmapped_indices) {
      if (!stmt.column_is_null(uidx)) {
        row.unmapped.push_back(UnmappedField{uname, extract_unmapped_column_value(stmt, uidx)});
      }
    }
    out.sessions.push_back(std::move(row));
  }
  return out;
}

Result<std::map<std::int64_t, std::string>> SchemaAdapter::read_name2id(
    const SqliteDb& shard_db) const {
  std::map<std::int64_t, std::string> out;
  const TableSpec* n2i_spec = profile_.find_table_spec("name2id");
  if (n2i_spec == nullptr) {
    return out;
  }
  auto tables_res = list_user_tables(shard_db);
  if (!tables_res.ok()) {
    return tables_res.error();
  }
  std::string table_name;
  for (const auto& t : tables_res.value()) {
    if (match_exact_ci(t, n2i_spec->candidates)) {
      table_name = t;
      break;
    }
  }
  if (table_name.empty()) {
    return out;
  }

  auto cols_res = read_table_columns(shard_db, table_name);
  if (!cols_res.ok()) {
    return cols_res.error();
  }
  TableBinding b = bind_table_columns(shard_db, table_name, cols_res.value(), *n2i_spec);
  if (b.degraded) {
    return out;
  }

  const std::string id_col = b.bound_columns.at("id");
  const std::string user_col = b.bound_columns.at("username");
  const std::string id_expr =
      (ascii_lower(id_col) == "rowid") ? std::string("rowid") : sqlite_quote_ident(id_col);
  const std::string sql =
      "SELECT " + id_expr + ", " + sqlite_quote_ident(user_col) +
      " FROM " + sqlite_quote_ident(table_name) + ";";

  auto stmt_res = shard_db.prepare(sql);
  if (!stmt_res.ok()) {
    return stmt_res.error();
  }
  auto& stmt = stmt_res.value();
  while (true) {
    auto sr = stmt.step();
    if (!sr.ok()) return sr.error();
    if (!sr.value()) break;
    const std::int64_t id = stmt.column_int64(0);
    std::string uname = stmt.column_text(1);
    if (!uname.empty()) {
      out[id] = std::move(uname);
    }
  }
  return out;
}

Result<std::vector<ConversationRoute>> SchemaAdapter::build_conversation_routes(
    const std::vector<MirrorDbInput>& message_mirrors,
    const std::set<std::string>& candidate_usernames,
    std::vector<std::string>* out_warnings,
    const Md5HexFn& md5_fn) const {
  const TableSpec* msg_spec = profile_.find_table_spec("message");
  if (msg_spec == nullptr) {
    return std::vector<ConversationRoute>{};
  }

  // Build md5(username) -> username reverse-lookup map.
  std::map<std::string, std::string> md5_to_username;
  bool md5_failed = false;
  std::string md5_error_msg;
  for (const auto& uname : candidate_usernames) {
    if (uname.empty()) continue;
    auto md5_res = md5_fn(uname);
    if (!md5_res.ok()) {
      md5_failed = true;
      md5_error_msg = md5_res.error().message;
      break;
    }
    md5_to_username[ascii_lower(md5_res.value())] = uname;
  }
  if (md5_failed && out_warnings != nullptr) {
    out_warnings->push_back(
        "MD5 reverse-lookup unavailable (" + md5_error_msg +
        "); importing Msg_<32hex> tables as orphan conversations");
  }

  // Scan message shards for Msg_<32hex> tables and index by 32-hex hash.
  std::map<std::string, std::vector<ShardSessionTableRef>> hash_to_shards;
  for (const auto& mir : message_mirrors) {
    if (mir.kind != SourceDbKind::Message || !mir.available) {
      continue;
    }
    auto db_res = SqliteDb::open_readonly(mir.mirror_path, ErrorLayer::Adapter);
    if (!db_res.ok()) {
      if (out_warnings != nullptr) {
        out_warnings->push_back(
            "Failed to open message mirror " + mir.relative_path + ": " + db_res.error().message);
      }
      continue;
    }
    auto tables_res = list_user_tables(db_res.value());
    if (!tables_res.ok()) {
      if (out_warnings) out_warnings->push_back("Unable to enumerate shard tables");
      continue;
    }
    const std::uint32_t shard_order = extract_message_shard_order(mir.relative_path);
    for (const auto& tname : tables_res.value()) {
      std::string hex_lower;
      if (match_prefix_hex32(tname, msg_spec->candidates, nullptr, &hex_lower)) {
        ShardSessionTableRef ref;
        ref.shard_relative_path = mir.relative_path;
        ref.shard_order = shard_order;
        ref.mirror_path = mir.mirror_path;
        ref.table_name = tname;
        ref.table_hash_lower = hex_lower;
        hash_to_shards[hex_lower].push_back(std::move(ref));
      }
    }
  }

  std::vector<ConversationRoute> routes;
  routes.reserve(hash_to_shards.size());
  for (auto& [hex_lower, refs] : hash_to_shards) {
    std::sort(refs.begin(), refs.end(),
              [](const ShardSessionTableRef& a, const ShardSessionTableRef& b) {
                if (a.shard_order != b.shard_order) {
                  return a.shard_order < b.shard_order;
                }
                return a.shard_relative_path < b.shard_relative_path;
              });

    ConversationRoute route;
    route.table_hash_lower = hex_lower;
    auto it = md5_to_username.find(hex_lower);
    if (it != md5_to_username.end()) {
      route.conv_id = it->second;
      route.is_orphan = false;
    } else {
      route.conv_id = "orphan:" + hex_lower;
      route.is_orphan = true;
    }
    route.shards = std::move(refs);
    routes.push_back(std::move(route));
  }
  return routes;
}

Result<TableMessageReadResult> SchemaAdapter::read_shard_messages(
    const SqliteDb& shard_db,
    const ShardSessionTableRef& ref,
    std::string_view conv_id,
    bool is_orphan_conv,
    const std::map<std::int64_t, std::string>& name2id_map,
    const TableIncrementalSpec& inc_spec) const {
  TableMessageReadResult out;
  const TableSpec* msg_spec = profile_.find_table_spec("message");
  if (msg_spec == nullptr) {
    out.table_degraded = true;
    out.degraded_reason = "No message TableSpec in SchemaProfile";
    return out;
  }

  auto cols_res = read_table_columns(shard_db, ref.table_name);
  if (!cols_res.ok()) {
    return cols_res.error();
  }
  TableBinding b = bind_table_columns(shard_db, ref.table_name, cols_res.value(), *msg_spec);
  if (b.degraded) {
    out.table_degraded = true;
    out.degraded_reason =
        "Message table missing required field(s): " + b.missing_required.front();
    return out;
  }

  const std::string q_tbl = sqlite_quote_ident(ref.table_name);
  const std::string q_lid = sqlite_quote_ident(b.bound_columns.at("local_id"));

  const auto parse_stmt_row = [&](const SqliteStmt& stmt,
                                  const std::map<std::string, int>& col_idx,
                                  const std::vector<std::pair<std::string, int>>& unmapped_indices,
                                  const std::string& precomputed_hash) -> RawMessageRow {
    const auto idx_of = [&](const char* logical) -> int {
      auto it = b.bound_columns.find(logical);
      if (it == b.bound_columns.end()) return -1;
      auto cit = col_idx.find(ascii_lower(it->second));
      return cit != col_idx.end() ? cit->second : -1;
    };

    RawMessageRow row;
    row.source_shard = ref.shard_relative_path;
    row.shard_order = ref.shard_order;
    row.source_table = ref.table_name;
    row.conv_id = std::string(conv_id);
    row.is_orphan_conv = is_orphan_conv;
    row.row_hash = precomputed_hash.empty() ? compute_statement_row_hash(stmt) : precomputed_hash;

    const int i_lid = idx_of("local_id");
    const int i_sid = idx_of("server_id");
    const int i_type = idx_of("local_type");
    const int i_seq = idx_of("sort_seq");
    const int i_ts = idx_of("create_time");
    const int i_rsid = idx_of("real_sender_id");
    const int i_suser = idx_of("sender_username");
    const int i_issend = idx_of("is_sender");
    const int i_status = idx_of("status");
    const int i_content = idx_of("message_content");
    const int i_comp = idx_of("compress_content");
    const int i_packed = idx_of("packed_info_data");

    if (i_lid >= 0) row.local_id = stmt.column_int64(i_lid);
    if (i_sid >= 0 && !stmt.column_is_null(i_sid)) {
      row.server_id = stmt.column_int64(i_sid);
      row.has_server_id = (row.server_id != 0);
    }
    if (i_type >= 0) row.raw_type_code = stmt.column_int64(i_type);
    if (i_seq >= 0 && !stmt.column_is_null(i_seq)) {
      row.sort_seq = stmt.column_int64(i_seq);
      row.has_sort_seq = true;
    }
    if (i_ts >= 0) row.create_time = normalize_epoch_seconds(stmt.column_int64(i_ts), profile_);

    if (i_rsid >= 0 && !stmt.column_is_null(i_rsid)) {
      row.real_sender_id = stmt.column_int64(i_rsid);
      row.has_real_sender_id = true;
      auto nit = name2id_map.find(row.real_sender_id);
      if (nit != name2id_map.end()) {
        row.name2id_sender_username = nit->second;
      }
    }
    if (i_suser >= 0) {
      row.dedicated_sender_username = stmt.column_text(i_suser);
    }
    if (i_issend >= 0 && !stmt.column_is_null(i_issend)) {
      row.is_sender = stmt.column_int64(i_issend);
      row.has_is_sender = true;
    }
    if (i_status >= 0 && !stmt.column_is_null(i_status)) {
      row.raw_status = stmt.column_int64(i_status);
      row.has_status = true;
    }

    if (i_content >= 0 && !stmt.column_is_null(i_content)) {
      if (stmt.column_type(i_content) == SQLITE_BLOB) {
        row.content_bytes = stmt.column_blob(i_content);
        row.content_was_blob = true;
      } else {
        const std::string txt = stmt.column_text(i_content);
        row.content_bytes.assign(
            reinterpret_cast<const std::uint8_t*>(txt.data()),
            reinterpret_cast<const std::uint8_t*>(txt.data()) + txt.size());
        row.content_was_blob = false;
      }
    }
    if (i_comp >= 0 && !stmt.column_is_null(i_comp)) {
      row.compress_content_bytes = stmt.column_blob(i_comp);
    }
    if (i_packed >= 0 && !stmt.column_is_null(i_packed)) {
      row.packed_info_bytes = stmt.column_blob(i_packed);
    }

    for (const auto& [uname, uidx] : unmapped_indices) {
      if (!stmt.column_is_null(uidx)) {
        row.unmapped.push_back(UnmappedField{uname, extract_unmapped_column_value(stmt, uidx)});
      }
    }
    return row;
  };

  const auto build_col_maps = [&](const SqliteStmt& stmt,
                                  std::map<std::string, int>& col_idx,
                                  std::vector<std::pair<std::string, int>>& unmapped_indices) {
    col_idx.clear();
    unmapped_indices.clear();
    for (int c = 0; c < stmt.column_count(); ++c) {
      col_idx[ascii_lower(stmt.column_name(c))] = c;
    }
    for (const auto& ucol : b.unknown_columns) {
      auto cit = col_idx.find(ascii_lower(ucol));
      if (cit != col_idx.end()) {
        unmapped_indices.emplace_back(ucol, cit->second);
      }
    }
  };

  const std::size_t win_limit =
      (inc_spec.recent_window_limit > 0) ? inc_spec.recent_window_limit : 200;

  if (!inc_spec.incremental) {
    const std::string sql = "SELECT * FROM " + q_tbl + " ORDER BY " + q_lid + " ASC;";
    auto stmt_res = shard_db.prepare(sql);
    if (!stmt_res.ok()) {
      return stmt_res.error();
    }
    auto& stmt = stmt_res.value();
    std::map<std::string, int> col_idx;
    std::vector<std::pair<std::string, int>> unmapped_indices;
    build_col_maps(stmt, col_idx, unmapped_indices);

    while (true) {
      auto sr = stmt.step();
      if (!sr.ok()) return sr.error();
      if (!sr.value()) break;
      const std::string rhash = compute_statement_row_hash(stmt);
      RawMessageRow row = parse_stmt_row(stmt, col_idx, unmapped_indices, rhash);
      if (row.local_id > out.next_max_local_id) {
        out.next_max_local_id = row.local_id;
      }
      out.next_window_hashes[row.local_id] = row.row_hash;
      while (out.next_window_hashes.size() > win_limit) {
        out.next_window_hashes.erase(out.next_window_hashes.begin());
      }
      ++out.new_rows_read;
      out.rows_to_upsert.push_back(std::move(row));
    }
    return out;
  }

  // Incremental mode:
  // 1) Check recent window (local_id <= prev_max_local_id ORDER BY local_id DESC LIMIT win_limit)
  out.next_max_local_id = inc_spec.prev_max_local_id;


  {
    const std::string win_sql =
        "SELECT * FROM " + q_tbl + " WHERE " + q_lid + " <= ?1 ORDER BY " + q_lid +
        " DESC LIMIT ?2;";
    auto win_stmt_res = shard_db.prepare(win_sql);
    if (!win_stmt_res.ok()) {
      return win_stmt_res.error();
    }
    auto& stmt = win_stmt_res.value();
    auto b1 = stmt.bind_int64(1, inc_spec.prev_max_local_id);
    if (!b1.ok()) return b1.error();
    auto b2 = stmt.bind_int64(2, static_cast<std::int64_t>(win_limit));
    if (!b2.ok()) return b2.error();

    std::map<std::string, int> col_idx;
    std::vector<std::pair<std::string, int>> unmapped_indices;
    build_col_maps(stmt, col_idx, unmapped_indices);
    const int lid_idx = col_idx.at(ascii_lower(b.bound_columns.at("local_id")));

    std::vector<RawMessageRow> changed_win_rows;
    while (true) {
      auto sr = stmt.step();
      if (!sr.ok()) return sr.error();
      if (!sr.value()) break;
      ++out.window_rows_checked;

      const std::int64_t lid = stmt.column_int64(lid_idx);
      const std::string rhash = compute_statement_row_hash(stmt);
      out.next_window_hashes[lid] = rhash;

      bool unchanged = false;
      if (inc_spec.prev_window_hashes != nullptr) {
        auto pit = inc_spec.prev_window_hashes->find(lid);
        if (pit != inc_spec.prev_window_hashes->end() && pit->second == rhash) {
          unchanged = true;
        }
      }
      if (!unchanged) {
        ++out.window_rows_changed;
        changed_win_rows.push_back(parse_stmt_row(stmt, col_idx, unmapped_indices, rhash));
      }
    }
    // Reverse so changed window rows are ordered ascending by local_id.
    std::reverse(changed_win_rows.begin(), changed_win_rows.end());
    for (auto& r : changed_win_rows) {
      out.rows_to_upsert.push_back(std::move(r));
    }
  }

  // 2) Read newly appended rows (local_id > prev_max_local_id ORDER BY local_id ASC)
  {
    const std::string new_sql =
        "SELECT * FROM " + q_tbl + " WHERE " + q_lid + " > ?1 ORDER BY " + q_lid + " ASC;";
    auto new_stmt_res = shard_db.prepare(new_sql);
    if (!new_stmt_res.ok()) {
      return new_stmt_res.error();
    }
    auto& stmt = new_stmt_res.value();
    auto b1 = stmt.bind_int64(1, inc_spec.prev_max_local_id);
    if (!b1.ok()) return b1.error();

    std::map<std::string, int> col_idx;
    std::vector<std::pair<std::string, int>> unmapped_indices;
    build_col_maps(stmt, col_idx, unmapped_indices);

    while (true) {
      auto sr = stmt.step();
      if (!sr.ok()) return sr.error();
      if (!sr.value()) break;

      const std::string rhash = compute_statement_row_hash(stmt);
      RawMessageRow row = parse_stmt_row(stmt, col_idx, unmapped_indices, rhash);
      if (row.local_id > out.next_max_local_id) {
        out.next_max_local_id = row.local_id;
      }
      out.next_window_hashes[row.local_id] = row.row_hash;
      if (out.next_window_hashes.size() > win_limit) {
        out.next_window_hashes.erase(out.next_window_hashes.begin());
      }
      ++out.new_rows_read;
      out.rows_to_upsert.push_back(std::move(row));
    }
  }

  while (out.next_window_hashes.size() > win_limit) {
    out.next_window_hashes.erase(out.next_window_hashes.begin());
  }
  return out;
}

}  // namespace wxdt
