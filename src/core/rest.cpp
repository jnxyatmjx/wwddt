#include "core/rest.h"
#include "core/media.h"
#include "core/search_index.h"
#include <algorithm>
#include <cctype>
#include <charconv>

namespace wxdt {
namespace {
using J = JsonValue;
struct BadRequest {};

template<class T> T checked(Result<T> r) {
  if (!r) throw r.error();
  return std::move(r.value());
}

std::int64_t number(std::string_view text) {
  std::int64_t value = 0;
  auto end = text.data() + text.size();
  auto parsed = std::from_chars(text.data(), end, value);
  if (parsed.ec != std::errc{} || parsed.ptr != end || text.front() == '-') throw BadRequest{};
  return value;
}

std::string decode(std::string_view s, bool query) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    if (c == '%') {
      unsigned value = 0;
      if (i + 2 >= s.size()) throw BadRequest{};
      auto p = s.data() + i + 1;
      auto result = std::from_chars(p, p + 2, value, 16);
      if (result.ec != std::errc{} || result.ptr != p + 2) throw BadRequest{};
      c = static_cast<char>(value);
      i += 2;
    } else if (query && c == '+') c = ' ';
    if (static_cast<unsigned char>(c) < 32 || c == 127) throw BadRequest{};
    out += c;
  }
  if (out.empty() || sanitize_utf8(out) != out) throw BadRequest{};
  return out;
}

struct Params {
  std::map<std::string, std::string> fields;
  explicit Params(std::string_view query) {
    for (;;) {
      auto sep = query.find('&');
      auto part = query.substr(0, sep);
      auto eq = part.find('=');
      if (eq == part.npos || !fields.emplace(decode(part.substr(0,eq),true),
                                             decode(part.substr(eq+1),true)).second) throw BadRequest{};
      if (sep == query.npos) break;
      query.remove_prefix(sep+1);
    }
  }
  Params() = default;
  void allow(std::initializer_list<std::string_view> keys) const {
    for (const auto& entry : fields)
      if (std::find(keys.begin(), keys.end(), entry.first) == keys.end()) throw BadRequest{};
  }
  std::string get(const std::string& key) const {
    auto it = fields.find(key);
    return it == fields.end() ? "" : it->second;
  }
  std::size_t limit() const {
    auto n = fields.count("limit") ? number(get("limit")) : 50;
    if (n < 1 || n > 1000) throw BadRequest{};
    return static_cast<std::size_t>(n);
  }
};

std::string list_cursor(J order, const std::string& id, const std::string& account) {
  auto key = J::make_array();
  key.push(std::move(order));
  key.push(J::make_string(id));
  key.push(J::make_string(account));
  auto str = serialize_json(key);
  return bytes_to_hex({reinterpret_cast<const std::uint8_t*>(str.data()), str.size()});
}

J parse_list_cursor(const std::string& cursor, bool session) {
  std::vector<std::uint8_t> bytes;
  if (!hex_to_bytes(cursor, bytes)) throw BadRequest{};
  auto j = parse_json(std::string(bytes.begin(), bytes.end()));
  if (!j || !j.value().is_array()) throw BadRequest{};
  auto& a = j.value().as_array();
  if (a.size()!=3 || !(session ? a[0].is_int() : a[0].is_string()) ||
      !a[1].is_string() || !a[2].is_string() || a[1].as_string().empty() ||
      a[2].as_string().empty() || cursor != list_cursor(a[0],a[1].as_string(),a[2].as_string()))
    throw BadRequest{};
  return std::move(j.value());
}

std::string ascii_lower_copy(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (std::size_t i = 0; i < sv.size(); ++i) {
    out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
  }
  return out;
}

std::string_view trim_http_ws(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) sv.remove_prefix(1);
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) sv.remove_suffix(1);
  return sv;
}

bool if_none_match_matches(std::string_view inm_header, std::string_view strong_etag) noexcept {
  inm_header = trim_http_ws(inm_header);
  if (inm_header.empty()) return false;
  if (inm_header == "*") return true;

  std::size_t pos = 0;
  while (pos < inm_header.size()) {
    const std::size_t comma = inm_header.find(',', pos);
    std::string_view item = (comma == std::string_view::npos)
                                ? inm_header.substr(pos)
                                : inm_header.substr(pos, comma - pos);
    item = trim_http_ws(item);
    if (item == "*") return true;
    if (item.size() >= 2 && (item[0] == 'W' || item[0] == 'w') && item[1] == '/') {
      item.remove_prefix(2);
    }
    if (item == strong_etag) return true;
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  return false;
}

struct ParsedByteRange {
  bool ok = false;
  std::uint64_t start = 0;
  std::uint64_t end = 0;
};

bool parse_u64_strict(std::string_view sv, std::uint64_t& out) noexcept {
  if (sv.empty()) return false;
  for (char c : sv) {
    if (c < '0' || c > '9') return false;
  }
  std::uint64_t v = 0;
  const char* end = sv.data() + sv.size();
  const auto r = std::from_chars(sv.data(), end, v);
  if (r.ec != std::errc{} || r.ptr != end) return false;
  out = v;
  return true;
}

ParsedByteRange parse_single_byte_range(std::string_view hdr, std::uint64_t total_size) noexcept {
  ParsedByteRange res;
  hdr = trim_http_ws(hdr);
  if (hdr.size() < 7 || ascii_lower_copy(hdr.substr(0, 6)) != "bytes=") {
    return res;
  }
  std::string_view spec = trim_http_ws(hdr.substr(6));
  if (spec.empty() || spec.find(',') != std::string_view::npos) {
    return res;
  }
  const std::size_t dash = spec.find('-');
  if (dash == std::string_view::npos) {
    return res;
  }
  const std::string_view left = trim_http_ws(spec.substr(0, dash));
  const std::string_view right = trim_http_ws(spec.substr(dash + 1));

  if (left.empty()) {
    std::uint64_t suffix = 0;
    if (!parse_u64_strict(right, suffix) || suffix == 0 || total_size == 0) {
      return res;
    }
    const std::uint64_t take = std::min<std::uint64_t>(suffix, total_size);
    res.start = total_size - take;
    res.end = total_size - 1;
    res.ok = true;
    return res;
  }

  std::uint64_t start = 0;
  if (!parse_u64_strict(left, start) || total_size == 0 || start >= total_size) {
    return res;
  }
  std::uint64_t end = total_size - 1;
  if (!right.empty()) {
    std::uint64_t explicit_end = 0;
    if (!parse_u64_strict(right, explicit_end) || explicit_end < start) {
      return res;
    }
    end = std::min<std::uint64_t>(explicit_end, total_size - 1);
  }
  res.start = start;
  res.end = end;
  res.ok = true;
  return res;
}

Response media_state_error(
    int status,
    const MediaRecord& rec,
    std::string_view state,
    std::string_view message,
    std::string_view thumb_media_id = {}) {
  const std::string code = (state == "missing") ? "media_missing" : std::string(state);
  auto err = J::make_object();
  err.set("code", J::make_string(code));
  err.set("message", J::make_string(std::string(message)));

  auto body = J::make_object();
  body.set("error", std::move(err));
  body.set("media_id", J::make_string(rec.media_id));
  body.set("kind", J::make_string(rec.kind));
  body.set("variant", J::make_string(rec.variant));
  body.set("state", J::make_string(std::string(state)));
  if (!thumb_media_id.empty()) {
    body.set("thumbnail_media_id", J::make_string(std::string(thumb_media_id)));
  }
  return {status, serialize_json(body)};
}

Response handle_media_route(
    const Store& store,
    const std::filesystem::path& cache_dir,
    const std::filesystem::path& keystore,
    std::string_view method,
    std::string_view media_id,
    const Params& p,
    const std::map<std::string, std::string>& req_headers) {
  p.allow({"transcode"});
  std::optional<VoiceTranscodeFormat> transcode;
  const std::string tc_arg = p.get("transcode");
  if (!tc_arg.empty()) {
    if (tc_arg == "ogg" || tc_arg == "opus") {
      transcode = VoiceTranscodeFormat::OggOpus;
    } else if (tc_arg == "wav") {
      transcode = VoiceTranscodeFormat::Wav;
    } else {
      throw BadRequest{};
    }
  }

  auto rec_opt = checked(store.get_media_by_id(media_id, /*respect_hidden=*/true));
  if (!rec_opt.has_value()) {
    return http_error(404);
  }
  const MediaRecord& rec = *rec_opt;
  if (transcode.has_value() && rec.kind != "voice") {
    throw BadRequest{};
  }

  std::string thumb_id;
  if (rec.state == "thumbnail_only") {
    auto siblings = checked(store.list_message_media(rec.account_id, rec.msg_uid));
    for (const auto& s : siblings) {
      if (s.variant == "thumbnail" && s.state == "available") {
        thumb_id = s.media_id;
        break;
      }
    }
  }

  auto acct_opt = checked(store.get_account(rec.account_id));
  if (!acct_opt.has_value() || acct_opt->root_path.empty()) {
    return media_state_error(404, rec, "missing", "Account root directory unavailable");
  }

  std::string fail_state;
  auto mat_res = materialize_media_for_read(
      rec, utf8_to_path(acct_opt->root_path), cache_dir, transcode,
      /*allow_raw_unsupported=*/false, &fail_state, keystore);
  if (!mat_res.ok()) {
    const std::string st = fail_state.empty() ? rec.state : fail_state;
    const int code = (st == "missing" || st == "thumbnail_only") ? 404 : 409;
    return media_state_error(code, rec, st, mat_res.error().message, thumb_id);
  }

  MaterializedMedia& mat = mat_res.value();
  const std::string etag = "\"" + mat.etag_token + "\"";

  if (auto inm_it = req_headers.find("if-none-match");
      inm_it != req_headers.end() && if_none_match_matches(inm_it->second, etag)) {
    Response not_mod;
    not_mod.status = 304;
    not_mod.cache_control = "private, no-cache";
    not_mod.suppress_body = true;
    not_mod.omit_content_length = true;
    not_mod.headers.emplace_back("ETag", etag);
    not_mod.headers.emplace_back("Accept-Ranges", "bytes");
    return not_mod;
  }

  std::uint64_t slice_start = 0;
  std::uint64_t slice_len = mat.total_size;
  int status = 200;
  std::string content_range;

  if (auto range_it = req_headers.find("range"); range_it != req_headers.end()) {
    const ParsedByteRange pr = parse_single_byte_range(range_it->second, mat.total_size);
    if (!pr.ok) {
      Response r416 = http_error(416);
      r416.headers.emplace_back("Content-Range", "bytes */" + std::to_string(mat.total_size));
      r416.headers.emplace_back("Accept-Ranges", "bytes");
      r416.headers.emplace_back("ETag", etag);
      if (method == "HEAD") {
        r416.has_content_length_override = true;
        r416.content_length_override = r416.body.size();
        r416.suppress_body = true;
      }
      return r416;
    }
    status = 206;
    slice_start = pr.start;
    slice_len = pr.end - pr.start + 1;
    content_range = "bytes " + std::to_string(pr.start) + "-" + std::to_string(pr.end) + "/" +
                    std::to_string(mat.total_size);
  }

  Response res;
  res.status = status;
  res.content_type = mat.mime.empty() ? "application/octet-stream" : mat.mime;
  res.cache_control = "private, no-cache";
  res.headers.emplace_back("ETag", etag);
  res.headers.emplace_back("Accept-Ranges", "bytes");
  res.headers.emplace_back("Content-Disposition",
                           rec.kind == "file" ? "attachment" : "inline");
  if (!content_range.empty()) {
    res.headers.emplace_back("Content-Range", std::move(content_range));
  }

  if (method == "HEAD") {
    res.suppress_body = true;
    res.has_content_length_override = true;
    res.content_length_override = slice_len;
    return res;
  }

  if (!mat.backing_file.empty()) {
    if (slice_len <= 65536) {
      auto small = read_shared_file_range(
          mat.backing_file, slice_start, static_cast<std::size_t>(slice_len));
      if (!small.ok() || small.value().size() != slice_len) {
        return media_state_error(404, rec, "missing", "Media file became unreadable");
      }
      res.body.assign(reinterpret_cast<const char*>(small.value().data()), small.value().size());
    } else {
      res.stream_file = std::move(mat.backing_file);
      res.stream_offset = slice_start;
      res.stream_length = slice_len;
      res.has_content_length_override = true;
      res.content_length_override = slice_len;
    }
  } else {
    if (slice_start + slice_len > mat.memory_bytes.size()) {
      return http_error(500);
    }
    res.body.assign(reinterpret_cast<const char*>(mat.memory_bytes.data() + slice_start),
                    static_cast<std::size_t>(slice_len));
  }
  return res;
}

Response dispatch(Watcher& watcher,
                  std::string_view method,
                  std::string_view target,
                  const std::map<std::string, std::string>& req_headers,
                  std::atomic<bool>& stopping) {
  auto sep = target.find('?');
  auto path = target.substr(0,sep);
  Params p = sep == target.npos ? Params{} : Params(target.substr(sep+1));
  if (p.fields.count("token") || p.fields.count("access_token")) return http_error(401);
  auto cursor = p.get("cursor");
  if (path == "/api/v1/events") {
    if (method != "GET") throw BadRequest{};
    p.allow({"cursor"});
    Response res;
    res.stream = true;
    if (!cursor.empty()) res.cursor = number(cursor);
    if (auto lid = req_headers.find("last-event-id"); lid != req_headers.end()) {
      auto header = number(lid->second);
      if (res.cursor && *res.cursor != header) throw BadRequest{};
      res.cursor = header;
    }
    return res;
  }
  auto store = checked(Store::open_readonly(watcher.path()));
  sqlite3_progress_handler(store.db().raw(), 1000, [](void* flag) -> int {
    return static_cast<std::atomic<bool>*>(flag)->load() ? 1 : 0;
  }, &stopping);
  constexpr std::string_view media_prefix = "/api/v1/media/";
  if (path.size() > media_prefix.size() && path.substr(0, media_prefix.size()) == media_prefix) {
    const auto seg = path.substr(media_prefix.size());
    if (seg.find('/') != seg.npos) return http_error(404);
    return handle_media_route(
        store, watcher.path().parent_path(), watcher.keystore(), method,
        decode(seg, false), p, req_headers);
  }
  auto obj = J::make_object(), rows = J::make_array();
  auto limit = p.limit();
  std::string next;
  constexpr std::string_view prefix = "/api/v1/conversations/", suffix = "/messages";
  if (path == "/api/v1/accounts") {
    p.allow({});
    for (const auto& a : checked(store.list_accounts())) {
      auto row = J::make_object();
      row.set("account_id", J::make_string(a.account_id));
      row.set("platform", J::make_string(a.platform));
      row.set("status", J::make_string(a.status));
      row.set("updated_at", J::make_string(a.updated_at));
      rows.push(std::move(row));
    }
    obj.set("accounts", std::move(rows));
    return {200,serialize_json(obj)};
  } else if (path == "/api/v1/status") {
    p.allow({});
    auto range = checked(event_range(store.db()));
    obj.set("min_cursor", J::make_int(range.first));
    obj.set("max_cursor", J::make_int(range.last));
    bool degraded = !SearchIndex::available();
    obj.set("search_degraded", J::make_bool(degraded));
    for (const auto& pair : watcher.health()) {
      const auto& h = pair.second;
      auto row = J::make_object();
      row.set("account_id", J::make_string(pair.first));
      row.set("status", J::make_string(h.status));
      row.set("last_sync", J::make_string(h.last_sync));
      row.set("last_error", J::make_string(h.last_error));
      row.set("failures", J::make_int(h.failures));
      row.set("syncs", J::make_int(h.syncs));
      row.set("full_syncs", J::make_int(h.full_syncs));
      row.set("degraded", J::make_bool(h.degraded));
      degraded |= h.degraded;
      rows.push(std::move(row));
    }
    obj.set("degraded", J::make_bool(degraded));
    obj.set("watch", std::move(rows));
    return {200, serialize_json(obj)};
  } else if (path == "/api/v1/sessions") {
    p.allow({"limit","cursor"});
    Conversation key;
    if (!cursor.empty()) {
      auto j = parse_list_cursor(cursor,true);
      const auto& a = j.as_array();
      key.last_activity = a[0].as_int();
      key.conv_id = a[1].as_string();
      key.account_id = a[2].as_string();
    }
    auto list = checked(store.list_conversations({},limit+1,cursor.empty()?nullptr:&key));
    if (list.size() > limit) {
      list.pop_back();
      auto& c = list.back();
      next = list_cursor(J::make_int(c.last_activity), c.conv_id, c.account_id);
    }
    for (const auto& c : list) rows.push(c.to_json());
    obj.set("sessions",std::move(rows));
  } else if (path == "/api/v1/contacts") {
    p.allow({"limit","cursor","search"});
    Contact key;
    if (!cursor.empty()) {
      auto j = parse_list_cursor(cursor,false);
      const auto& a = j.as_array();
      key.display_name = a[0].as_string();
      key.username = a[1].as_string();
      key.account_id = a[2].as_string();
    }
    auto list = checked(store.list_contacts({},p.get("search"),static_cast<std::int64_t>(limit+1),
                                            cursor.empty()?nullptr:&key));
    if (list.size() > limit) {
      list.pop_back();
      auto& c = list.back();
      next = list_cursor(J::make_string(c.display_name), c.username, c.account_id);
    }
    for (const auto& c : list) rows.push(c.to_json());
    obj.set("contacts",std::move(rows));
  } else if (path.size() >= prefix.size()+suffix.size() && path.substr(0,prefix.size()) == prefix &&
             path.substr(path.size()-suffix.size()) == suffix) {
    p.allow({"limit","before","account"});
    auto segment = path.substr(prefix.size(), path.size()-prefix.size()-suffix.size());
    if (segment.find('/') != segment.npos) return http_error(404);
    auto page = checked(store.show_messages(decode(segment,false),limit,p.get("before"),p.get("account")));
    for (const auto& m : page.messages) rows.push(m.to_json());
    obj.set("account_id",J::make_string(page.account_id));
    obj.set("conv_id",J::make_string(page.conv_id));
    obj.set("messages",std::move(rows));
    next = page.next_cursor;
  } else if (path == "/api/v1/search") {
    p.allow({"limit","cursor","q","conv","sender","type","from","to"});
    SearchQuery q;
    q.limit = limit;
    q.cursor = cursor;
    q.text = p.get("q");
    q.conv = p.get("conv");
    q.sender = p.get("sender");
    q.type = p.get("type");
    constexpr std::string_view types[] = {
        "text","image","voice","contact_card","video","emoji","location","call","system",
        "system.other","revoke","unknown","app.music","app.link","app.file","app.chat_history",
        "app.miniprogram","app.quote","app.transfer","app.redpacket","app.other"};
    if (!q.type.empty() && std::find(std::begin(types),std::end(types),q.type) == std::end(types))
      throw BadRequest{};
    if (p.fields.count("from") && !(q.from = parse_timestamp(p.get("from")))) throw BadRequest{};
    if (p.fields.count("to") && !(q.to = parse_timestamp(p.get("to")))) throw BadRequest{};
    auto page = checked(SearchIndex::search(store,q));
    for (const auto& h : page.hits) {
      auto row = h.message.to_json();
      row.set("account_id",J::make_string(h.message.account_id));
      row.set("sender_name",J::make_string(h.sender_name));
      row.set("conv_name",J::make_string(h.conv_name));
      row.set("snippet",J::make_string(h.snippet));
      rows.push(std::move(row));
    }
    obj.set("hits",std::move(rows));
    obj.set("mode",J::make_string(page.indexed?"index":"scan"));
    obj.set("degraded",J::make_bool(page.degraded));
    next = page.next_cursor;
  } else return http_error(404);
  obj.set("has_more",J::make_bool(!next.empty()));
  obj.set("next_cursor",J::make_string(next));
  return {200,serialize_json(obj)};
}
}  // namespace

Response http_error(int status) {
  const char* code = status == 400 ? "bad_request" : status == 401 ? "unauthorized" :
      status == 404 ? "not_found" : status == 409 ? "conflict" :
      status == 416 ? "range_not_satisfiable" : status == 503 ? "unavailable" : "internal_error";
  const char* message = status == 400 ? "Invalid request or parameters" : status == 401 ?
      "Unauthorized" : status == 404 ? "Not found" : status == 409 ? "Media conflict" :
      status == 416 ? "Requested range not satisfiable" : "Service unavailable";
  auto err = JsonValue::make_object(), body = JsonValue::make_object();
  err.set("code",JsonValue::make_string(code));
  err.set("message",JsonValue::make_string(message));
  body.set("error",std::move(err));
  return {status,serialize_json(body)};
}

Response route(Watcher& watcher,
               std::string_view method,
               std::string_view target,
               const std::map<std::string, std::string>& req_headers,
               std::atomic<bool>& stopping) {
  try {
    Response res = dispatch(watcher, method, target, req_headers, stopping);
    if (method == "HEAD" && !res.suppress_body && !res.stream) {
      res.has_content_length_override = true;
      res.content_length_override = res.body.size();
      res.suppress_body = true;
    }
    return res;
  } catch (const BadRequest&) {
    Response err = http_error(400);
    if (method == "HEAD") {
      err.has_content_length_override = true;
      err.content_length_override = err.body.size();
      err.suppress_body = true;
    }
    return err;
  } catch (const Error& err) {
    Response res = http_error(err.exit_code() == ExitCode::Usage ? 400 : 500);
    if (method == "HEAD") {
      res.has_content_length_override = true;
      res.content_length_override = res.body.size();
      res.suppress_body = true;
    }
    return res;
  }
}

Response route(Watcher& watcher, std::string_view target, const std::optional<std::string>& last_id,
               std::atomic<bool>& stopping) {
  std::map<std::string, std::string> hdrs;
  if (last_id) hdrs.emplace("last-event-id", *last_id);
  return route(watcher, "GET", target, hdrs, stopping);
}
}  // namespace wxdt
