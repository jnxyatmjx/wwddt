#include <ctime>
#include <charconv>
#include "core/search_index.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace wxdt {
std::optional<std::int64_t> parse_timestamp(std::string_view s) {
  std::int64_t seconds = 0;
  auto end = s.data() + s.size();
  auto num = std::from_chars(s.data(), end, seconds);
  if (num.ec == std::errc{} && num.ptr == end) return seconds;

  // Local wall time, with an exact round trip to reject calendar overflow
  // (including nonexistent local times during a DST transition).
  if (s.size() != 10 && s.size() != 16 && s.size() != 19) return {};
  if (s[4] != '-' || s[7] != '-' ||
      (s.size() > 10 && ((s[10] != 'T' && s[10] != ' ') || s[13] != ':')) ||
      (s.size() == 19 && s[16] != ':')) return {};
  auto digits = [&](std::size_t pos, int length = 2) {
    int value = 0;
    while (length-- > 0) {
      const char c = s[pos++];
      if (c < '0' || c > '9') return -1;
      value = value * 10 + c - '0';
    }
    return value;
  };
  std::tm t{};
  t.tm_year = digits(0, 4) - 1900;
  t.tm_mon = digits(5) - 1;
  t.tm_mday = digits(8);
  t.tm_hour = s.size() > 10 ? digits(11) : 0;
  t.tm_min = s.size() > 10 ? digits(14) : 0;
  t.tm_sec = s.size() == 19 ? digits(17) : 0;
  if (t.tm_year < -1899 || t.tm_mon < 0 || t.tm_mon > 11 || t.tm_mday < 1 || t.tm_mday > 31 ||
      t.tm_hour < 0 || t.tm_hour > 23 || t.tm_min < 0 || t.tm_min > 59 ||
      t.tm_sec < 0 || t.tm_sec > 59) return {};
  t.tm_isdst = -1;
  const auto original = t;
  const auto ts = std::mktime(&t);
  if (ts == static_cast<std::time_t>(-1) || t.tm_year != original.tm_year ||
      t.tm_mon != original.tm_mon || t.tm_mday != original.tm_mday ||
      t.tm_hour != original.tm_hour || t.tm_min != original.tm_min ||
      t.tm_sec != original.tm_sec) return {};
  return static_cast<std::int64_t>(ts);
}



std::string escape_html(std::string_view s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out += c;
    }
  }
  return out;
}

namespace {

// Do not require JSON1 on the user's SQLite build. Reserve two control bytes
// for FTS snippet delimiters, including in contact and conversation names.
void search_text(sqlite3_context* ctx, int argc, sqlite3_value** args) noexcept {
  try {
    auto value = [](sqlite3_value* v) {
      const auto* p = sqlite3_value_text(v);
      return p ? std::string_view(reinterpret_cast<const char*>(p),
                                  static_cast<std::size_t>(sqlite3_value_bytes(v))) : std::string_view{};
    };
    std::string text(value(args[0]));
    if (argc == 2) {
      const auto json = value(args[1]);
      if (json.find("\"title\"") != json.npos || json.find("\"des\"") != json.npos ||
          json.find("\"file_name\"") != json.npos) {
        auto obj = parse_json(json);
        if (obj) {
          auto append = [&](const JsonValue* field) {
            if (field && field->is_string() && !field->as_string().empty() &&
                field->as_string() != value(args[0])) {
              text += "\n" + field->as_string();
            }
          };
          for (const auto* key : {"title", "des", "file_name", "record_text"}) {
            append(obj.value().get(key));
          }
          if (const auto* quote = obj.value().get("quote")) append(quote->get("content"));
        }
      }
    }
    for (char& ch : text) if (ch == 0 || ch == 1 || ch == 2) ch = ' ';
    sqlite3_result_text64(ctx, text.data(), text.size(), SQLITE_TRANSIENT, SQLITE_UTF8);
  } catch (...) {
    sqlite3_result_error_nomem(ctx);
  }
}

// A view keeps external content in the existing P2 tables. FTS5 reads the
// same projection for rebuild, snippet and bm25 as a bounded scan does.
constexpr auto body = "wxdt_text(m.content_text,m.content_json)";
constexpr auto author = "wxdt_text(coalesce(nullif(p.display_name,''),m.sender))";
constexpr auto room = "wxdt_text(coalesce(nullif(c.display_name,''),m.conv_id))";
constexpr auto joins = R"SQL(
 FROM messages m
 LEFT JOIN contacts p ON p.account_id=m.account_id AND p.username=m.sender
 LEFT JOIN conversations c ON c.account_id=m.account_id AND c.conv_id=m.conv_id
)SQL";

std::string projection() {
  return std::string("SELECT m.rowid AS id,m.account_id,m.sender,m.conv_id,"
                     "coalesce(c.hidden,0) AS hidden,") +
         body + " AS body," + author + " AS author," + room + " AS room" + joins;
}

// Rebuild once when the indexed projection changes (v2 adds quotes and histories).
Result<bool> ready(const SqliteDb& db) {
  auto q = db.prepare("SELECT 1 FROM wxdt_meta WHERE key='trigram' AND value='ready_v2' "
                      "AND EXISTS(SELECT 1 FROM sqlite_master WHERE name='message_fts')");
  if (!q) return q.error();
  return q.value().step();
}

// Connection-local triggers never require a missing virtual table module on
// a subsequent writer. BEFORE reads the old external content for FTS delete.
// INSERT of previously absent metadata replaces the fallback sender/room ID.
std::string triggers() {
  std::string sql;
  auto maintain = [&](std::string table, std::string old_where, std::string new_where,
                      std::string changed, std::string fallback) {
    const std::string remove = "INSERT INTO message_fts(message_fts,rowid,body,author,room) "
                               "SELECT 'delete',id,body,author,room FROM search_content WHERE ";
    const std::string add = "INSERT INTO message_fts(rowid,body,author,room) "
                            "SELECT id,body,author,room FROM search_content WHERE ";
    const auto base = "CREATE TEMP TRIGGER fts_" + table;
    sql += base + "_bu BEFORE UPDATE ON " + table + changed +
           " BEGIN " + remove + old_where + "; END;" +
           base + "_au AFTER UPDATE ON " + table + changed +
           " BEGIN " + add + new_where + "; END;" +
           base + "_ai AFTER INSERT ON " + table + " BEGIN " + fallback +
           add + new_where + "; END;" +
           base + "_bd BEFORE DELETE ON " + table + " BEGIN " + remove + old_where + "; END;";
    if (!fallback.empty()) {
      sql += base + "_ad AFTER DELETE ON " + table + " BEGIN " + add + old_where + "; END;";
    }
  };
  maintain("messages", "id=old.rowid", "id=new.rowid", "", "");
  const std::string del = "INSERT INTO message_fts(message_fts,rowid,body,author,room) "
                          "SELECT 'delete',id,body,";
  maintain("contacts", "account_id=old.account_id AND sender=old.username",
           "account_id=new.account_id AND sender=new.username",
           " WHEN old.display_name<>new.display_name",
           del + "wxdt_text(sender),room FROM search_content "
                 "WHERE account_id=new.account_id AND sender=new.username;");
  maintain("conversations", "account_id=old.account_id AND conv_id=old.conv_id",
           "account_id=new.account_id AND conv_id=new.conv_id",
           " WHEN old.display_name<>new.display_name OR old.hidden<>new.hidden",
           del + "author,wxdt_text(conv_id) FROM search_projection "
                 "WHERE account_id=new.account_id AND conv_id=new.conv_id;");
  return sql;
}

}  // namespace

bool SearchIndex::available() {
  if (get_env_utf8("WXDT_DISABLE_FTS") == "1") return false;
  static const bool supported = [] {
    sqlite3* db = nullptr;
    const bool ok = sqlite3_open(":memory:", &db) == SQLITE_OK &&
        sqlite3_exec(db, "CREATE VIRTUAL TABLE probe USING fts5(x,tokenize='trigram')",
                     nullptr, nullptr, nullptr) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
  }();
  return supported;
}

Result<void> SearchIndex::initialize(SqliteDb& db, bool writable) {
  for (int argc : {1, 2}) {
    if (sqlite3_create_function_v2(db.raw(), "wxdt_text", argc,
          SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS, nullptr, search_text,
          nullptr, nullptr, nullptr) != SQLITE_OK) {
      return Error{ErrorLayer::Store, ErrorCode::SqliteError, "Cannot register search projection"};
    }
  }
  if (!writable) return {};
  auto tx = SqliteTransaction::begin(db);
  if (!tx) return tx.error();
  if (auto r = db.exec(
      "CREATE INDEX IF NOT EXISTS idx_messages_time ON messages(sort_key,msg_uid);"
      "CREATE INDEX IF NOT EXISTS idx_messages_ts ON messages(ts);"
      "CREATE INDEX IF NOT EXISTS idx_messages_author ON messages(account_id,sender);"
      "CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conv_id,sort_key,msg_uid);"); !r) return r;

  if (!available()) {
    if (auto r = db.exec("DELETE FROM wxdt_meta WHERE key='trigram'"); !r) return r;
  } else {
    auto active = ready(db);
    if (!active) return active.error();
    if (!active.value()) {
      auto r = db.exec(std::string("CREATE VIEW IF NOT EXISTS search_projection AS ") + projection() +
          "; CREATE VIEW IF NOT EXISTS search_content AS SELECT * FROM search_projection WHERE hidden=0;"
          "CREATE VIRTUAL TABLE IF NOT EXISTS message_fts USING fts5(body,author,room,"
          "content='search_content',content_rowid='id',tokenize='trigram');"
          "INSERT INTO message_fts(message_fts) VALUES('rebuild');"
          "INSERT OR REPLACE INTO wxdt_meta VALUES('trigram','ready_v2');");
      if (!r) return r;
    }
    if (auto r = db.exec(triggers()); !r) return r;
  }
  return tx.value().commit();
}

namespace {

Error usage(std::string message) {
  return {ErrorLayer::Usage, ErrorCode::InvalidArgument, std::move(message)};
}

std::string phrase(std::string_view text) {
  std::string out = "\"";
  for (char c : text) {
    if (c == '"') out += '"';
    out += c;
  }
  return out + '"';
}

std::string highlight(std::string_view s) {
  std::string out;
  while (!s.empty()) {
    const auto pos = s.find_first_of("\1\2");
    out += escape_html(s.substr(0, pos));
    if (pos == s.npos) break;
    out += s[pos] == 1 ? "<mark>" : "</mark>";
    s.remove_prefix(pos + 1);
  }
  return out;
}

std::string scan_snippet(std::string_view field, std::string_view text) {
  auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; };
  const auto it = std::search(field.begin(), field.end(), text.begin(), text.end(),
                              [&](char a, char b) { return lower(a) == lower(b); });
  if (it == field.end()) return {};
  const auto pos = static_cast<std::size_t>(it - field.begin());
  auto first = pos > 72 ? pos - 72 : 0;
  auto last = std::min(field.size(), pos + text.size() + 72);
  auto continuation = [&](std::size_t n) { return (field[n] & 0xc0) == 0x80; };
  while (first && continuation(first)) --first;
  while (last < field.size() && continuation(last)) ++last;
  return (first ? "…" : "") + escape_html(field.substr(first, pos - first)) +
         "<mark>" + escape_html(field.substr(pos, text.size())) + "</mark>" +
         escape_html(field.substr(pos + text.size(), last - pos - text.size())) +
         (last < field.size() ? "…" : "");
}

// Keep the exact binary bm25 key, avoiding ties introduced by decimal rounding.
std::string make_cursor(bool ranked, double score, const Message& m) {
  return std::string(ranked ? "r" : "t") +
      bytes_to_hex({reinterpret_cast<const std::uint8_t*>(&score), sizeof(score)}) + m.cursor();
}

using Visitor = std::function<Result<void>(const SearchHit&)>;

Result<SearchMode> execute(const Store& store, const MessageFilter& f, const Visitor& visit,
                           const SearchQuery* query, SearchPage* page) {
  if (f.from && f.to && *f.from > *f.to) return usage("--from must not exceed --to");
  if (query && (f.text.empty() || !query->limit || query->limit >= static_cast<std::size_t>(INT64_MAX)))
    return usage("Expected nonempty search text and a positive limit");
  if (f.text.find_first_of("\0\1\2", 0, 3) != std::string::npos) return usage("Invalid search text");
  SearchMode mode;
  const auto& db = store.db();
  if (!f.text.empty()) {
    auto active = ready(db);
    if (!active) return active.error();
    mode.degraded = !SearchIndex::available() || !active.value();
    const auto chars = std::count_if(f.text.begin(), f.text.end(),
                                     [](char ch) { return (ch & 0xc0) != 0x80; });
    mode.indexed = !mode.degraded && chars >= 3;
    if (!mode.indexed && f.conv.empty() && !f.from && !f.to)
      return usage(mode.degraded ? "degraded: FTS5 trigram unavailable or index missing. Run sync or narrow with --conv, --from or --to"
                                 : "Short query: narrow with --conv, --from or --to");
  }
  const bool ranked = query && !query->by_time && mode.indexed;
  const std::string score = ranked ? "bm25(message_fts)" : "0.0";
  std::string sql = std::string("SELECT m.*,") + author + "," + room + "," + score;
  if (query) {
    sql += mode.indexed ? ",snippet(message_fts,-1,char(1),char(2),'…',40)" : std::string(",") + body;
  }
  sql += joins;
  if (mode.indexed) sql += " JOIN message_fts ON message_fts.rowid=m.rowid ";
  sql += " WHERE coalesce(c.hidden,0)=0";
  if (!f.account.empty()) sql += " AND m.account_id=?1";
  if (!f.conv.empty()) sql += " AND m.conv_id=?2";
  if (!f.sender.empty()) sql += std::string(" AND (m.sender=?3 OR ") + author + "=?3)";
  if (!f.type.empty()) sql += " AND m.type=?4";
  if (f.from) sql += " AND m.ts>=?5";
  if (f.to) sql += " AND m.ts<=?6";
  if (!f.include_revoked) sql += " AND m.status<>'revoked'";
  if (mode.indexed) sql += " AND message_fts MATCH ?7";
  else if (!f.text.empty()) {
    auto contains = [](const char* column) {
      return std::string("instr(lower(") + column + "),lower(?7))";
    };
    sql += " AND (" + contains(body) + " OR " + contains(author) + " OR " + contains(room) + ")";
  }

  double prior = 0;
  ParsedMessageCursor key;
  if (query && !query->cursor.empty()) {
    const auto& c = query->cursor;
    const auto offset = 1 + 2 * sizeof(prior);
    std::vector<std::uint8_t> bytes;
    if (c.size() <= offset || c.front() != (ranked ? 'r' : 't') ||
        !hex_to_bytes(c.substr(1, offset - 1), bytes)) return usage("Invalid search cursor");
    std::memcpy(&prior, bytes.data(), sizeof(prior));
    auto parsed = decode_message_cursor(c.substr(offset));
    if (!parsed || !std::isfinite(prior)) return usage("Invalid search cursor");
    key = std::move(parsed.value());
    sql += " AND (" + score + ">?8 OR (" + score + "=?8 AND (m.sort_key,m.msg_uid)<(?9,?10)))";
  }
  if (query) {
    sql += ranked ? " ORDER BY bm25(message_fts)," : " ORDER BY ";
    sql += "m.sort_key DESC,m.msg_uid DESC LIMIT ?11";
  } else {
    sql += " ORDER BY m.sort_key,m.msg_uid";
  }
  auto prepared = db.prepare(sql);
  if (!prepared) return prepared.error();
  auto& st = prepared.value();
  const std::string* fields[] = {&f.account, &f.conv, &f.sender, &f.type};
  for (int i = 0; i < 4; ++i) {
    if (!fields[i]->empty()) {
      if (auto r = st.bind_text(i+1, *fields[i]); !r) return r.error();
    }
  }
  if (f.from) {
    if (auto r = st.bind_int64(5, *f.from); !r) return r.error();
  }
  if (f.to) {
    if (auto r = st.bind_int64(6, *f.to); !r) return r.error();
  }
  if (!f.text.empty()) {
    if (auto r = st.bind_text(7, mode.indexed ? phrase(f.text) : f.text); !r) return r.error();
  }
  if (query && !query->cursor.empty()) {
    if (auto r = st.bind_double(8, prior); !r) return r.error();
    if (auto r = st.bind_text(9, key.sort_key); !r) return r.error();
    if (auto r = st.bind_text(10, key.msg_uid); !r) return r.error();
  }
  if (query) {
    if (auto r = st.bind_int64(11, static_cast<std::int64_t>(query->limit)+1); !r) return r.error();
  }
  double last_score = 0;
  const int names = st.column_count() - (query ? 4 : 3);
  for (;;) {
    auto next = st.step();
    if (!next) return next.error();
    if (!next.value()) break;
    if (query && page->hits.size() == query->limit) {
      page->next_cursor = make_cursor(ranked, last_score, page->hits.back().message);
      break;
    }
    SearchHit hit{Store::read_message_row(st), st.column_text(names), st.column_text(names+1), {}};
    if (query) {
      last_score = st.column_double(names+2);
      auto fragment = st.column_text(names+3);
      hit.snippet = mode.indexed ? highlight(fragment) : scan_snippet(fragment, f.text);
      if (hit.snippet.empty()) hit.snippet = scan_snippet(hit.sender_name, f.text);
      if (hit.snippet.empty()) hit.snippet = scan_snippet(hit.conv_name, f.text);
      page->hits.push_back(std::move(hit));
    } else if (auto r = visit(hit); !r) return r.error();
  }
  return mode;
}

}  // namespace

Result<SearchPage> SearchIndex::search(const Store& store, const SearchQuery& query) {
  SearchPage page;
  auto mode = execute(store, query, {}, &query, &page);
  if (!mode) return mode.error();
  static_cast<SearchMode&>(page) = mode.value();
  return page;
}

Result<SearchMode> SearchIndex::stream(const Store& store, const MessageFilter& filter,
                                       const Visitor& visit) {
  return execute(store, filter, visit, nullptr, nullptr);
}

}  // namespace wxdt
