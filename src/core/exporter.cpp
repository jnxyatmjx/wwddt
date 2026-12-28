#include "core/exporter.h"

#include <openssl/evp.h>

#include <array>
#include <ctime>
#include <fstream>
#include <map>
#include <memory>
#include <set>

#include "core/discovery.h"
#include "core/media.h"

namespace wxdt {
namespace {
namespace fs = std::filesystem;
using J = JsonValue;

Error io_error(std::string msg) {
  return {ErrorLayer::Service, ErrorCode::IoError, std::move(msg)};
}

struct Staging {
  fs::path dir;
  ~Staging() {
    std::error_code ec;
    fs::remove(dir / "data", ec);
    fs::remove(dir / "manifest", ec);
    fs::remove(dir, ec);
  }
};

std::string timestamp(std::int64_t ts) {
  const auto t = static_cast<std::time_t>(ts);
  std::tm tm{};
#ifdef _WIN32
  const bool ok = localtime_s(&tm, &t) == 0;
#else
  const bool ok = localtime_r(&t, &tm) != nullptr;
#endif
  char buf[64]{};
  if (ok && std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm)) return buf;
  return "Unknown day " + std::to_string(ts);
}

std::string markdown(std::string_view text, bool multiline = false) {
  std::string out;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '\n' || c == '\r') {
      if (c == '\r' && i+1 < text.size() && text[i+1] == '\n') ++i;
      out += multiline ? "  \n> " : " ";
    } else if (c == '<' || c == '>' || c == '&') {
      out += escape_html(text.substr(i, 1));
    } else {
      if (std::string_view("\\\x60*_{}[]()#+-.!|~$").find(c) != text.npos) out += '\\';
      out += c;
    }
  }
  return out;
}

std::string csv_field(std::string_view text) {
  std::string out = "\"";
  const auto pos = text.find_first_not_of(" \t\r\n");
  if (pos != text.npos && std::string_view("=+-@").find(text[pos]) != text.npos) out += '\'';
  for (char ch : text) {
    if (ch == '"') out += '"';
    out += ch;
  }
  return out + '"';
}

bool is_safe_embed_image_mime(std::string_view mime) noexcept {
  return mime == "image/jpeg" || mime == "image/png" || mime == "image/gif" ||
         mime == "image/webp" || mime == "image/bmp";
}

struct ResolvedExportMedia {
  std::string file_name;
  std::vector<MediaRecord> records;

  bool empty() const noexcept { return records.empty(); }

  const MediaRecord& primary() const noexcept {
    const MediaRecord* hd = nullptr;
    for (const auto& r : records) {
      if (r.variant == "original" && r.state == "available") return r;
      if (r.variant == "hd" && r.state == "available") hd = &r;
    }
    return hd ? *hd : records.front();
  }

  std::string label_for(const MediaRecord& r, std::string_view extra = {}) const {
    std::string s = "[" + r.media_id + " " + r.state;
    if (!r.mime.empty()) s += " " + r.mime;
    if (!extra.empty()) s += " " + std::string(extra);
    if (!file_name.empty()) s += " " + file_name;
    s += "]";
    return s;
  }
};

ResolvedExportMedia resolve_export_media(
    const Store& store,
    bool store_has_media,
    const Message& m) {
  ResolvedExportMedia out;
  auto obj = parse_json(m.content_json);
  if (obj) {
    const auto* file = obj.value().get("file_name");
    if (file && file->is_string()) out.file_name = file->as_string();
  }

  if (store_has_media) {
    auto rows = store.list_message_media(m.account_id, m.msg_uid);
    if (rows.ok() && !rows.value().empty()) {
      out.records = std::move(rows.value());
      return out;
    }
  }

  // Fallback for unindexed stores (e.g. direct message insert without sync).
  std::string legacy_kind;
  if (m.type == "app.file") legacy_kind = "file";
  else if (m.type == "image" || m.type == "video" || m.type == "voice" ||
           m.type == "emoji" || m.type == "file") legacy_kind = m.type;
  if (!legacy_kind.empty()) {
    MediaRecord placeholder;
    placeholder.media_id = m.msg_uid + "/" + legacy_kind + "/0";
    placeholder.account_id = m.account_id;
    placeholder.msg_uid = m.msg_uid;
    placeholder.kind = legacy_kind;
    placeholder.variant = "original";
    placeholder.state = "unsupported";
    placeholder.size = 0;
    out.records.push_back(std::move(placeholder));
  }
  return out;
}

std::string ndjson(const SearchHit& hit, const ResolvedExportMedia& media, bool raw) {
  const auto& m = hit.message;
  auto row = m.to_json();
  row.set("account_id", J::make_string(m.account_id));
  row.set("sender_name", J::make_string(hit.sender_name));
  row.set("conv_name", J::make_string(hit.conv_name));
  auto refs = J::make_array();
  auto ids = J::make_array();
  for (const auto& r : media.records) {
    auto ref = J::make_object();
    ref.set("id", J::make_string(r.media_id));
    ref.set("media_id", J::make_string(r.media_id));
    ref.set("kind", J::make_string(r.kind));
    ref.set("variant", J::make_string(r.variant));
    ref.set("state", J::make_string(r.state));
    ref.set("mime", J::make_string(r.mime));
    ref.set("size", J::make_int(r.size));
    ref.set("file_name", J::make_string(media.file_name));
    if (r.width.has_value()) ref.set("width", J::make_int(*r.width));
    if (r.height.has_value()) ref.set("height", J::make_int(*r.height));
    if (r.duration_ms.has_value()) ref.set("duration_ms", J::make_int(*r.duration_ms));
    refs.push(std::move(ref));
    ids.push(J::make_string(r.media_id));
  }
  row.set("media_ids", std::move(ids));
  row.set("media", std::move(refs));
  if (raw) {
    auto obj = parse_json(m.raw_json);
    row.set("raw", obj ? std::move(obj.value()) : J::make_string(m.raw_json));
  }
  return serialize_json(row) + "\n";
}

class Formatter {
 public:
  Formatter(const Store& store,
            const ExportOptions& options,
            bool store_has_media,
            const std::map<std::string, fs::path>& account_roots)
      : store_(store),
        opt(options),
        store_has_media_(store_has_media),
        account_roots_(account_roots) {}

  std::string header() const {
    if (opt.format == "html") return R"HTML(<!doctype html>
<html lang="zh"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>wxdt · 消息记录</title>
<style>
body{margin:2em auto;padding:0 1em;max-width:48em;background:#f4f6f8;color:#172935;font:16px/1.6 system-ui;overflow-wrap:anywhere}
article{background:white;border-radius:12px;margin:1em 0;padding:1em}
header,aside,figcaption{font-size:.88em;color:#466073}b{color:#963510}
figure{margin:.6em 0}figure img{max-width:100%;height:auto;border-radius:8px;display:block}
.system{text-align:center;color:#526070;background:transparent}
p,pre{white-space:pre-wrap;margin:.4em 0}
</style></head><body><main>
)HTML";
    if (opt.format == "csv") {
      std::string h = opt.bom ? "\xef\xbb\xbf" : "";
      h += "account_id,conv_id,msg_uid,revision,status,type,sender,sender_name,ts,content_text,media_id,media_state,file_name";
      return h + (opt.include_raw ? ",raw" : "") + "\r\n";
    }
    return {};
  }

  std::string render_html_media(const Message& m, const ResolvedExportMedia& media) const {
    if (media.empty()) return {};
    const MediaRecord& prim = media.primary();

    if (opt.embed_media && (prim.kind == "image" || prim.kind == "sticker" || prim.kind == "emoji")) {
      const MediaRecord* embed_target = nullptr;
      if (prim.state == "available") {
        embed_target = &prim;
      } else if (prim.state == "thumbnail_only") {
        for (const auto& r : media.records) {
          if (r.variant == "thumbnail" && r.state == "available") {
            embed_target = &r;
            break;
          }
        }
      }

      if (embed_target != nullptr) {
        // A V1/V2 container can shrink by its 15-byte header and up to 16 bytes
        // of padding. Enforce the exact decoded limit after materialization.
        constexpr std::uint64_t max_overhead = 15 + 16;
        if (embed_target->size > 0 &&
            static_cast<std::uint64_t>(embed_target->size) > max_overhead &&
            static_cast<std::uint64_t>(embed_target->size) - max_overhead > opt.max_embed_bytes) {
          const std::string note = "embed_skipped:size_limit(" +
                                   std::to_string(embed_target->size) + ">" +
                                   std::to_string(opt.max_embed_bytes) + ")";
          return "<aside>" + escape_html(media.label_for(prim, note)) + "</aside>";
        }

        auto root_it = account_roots_.find(m.account_id);
        if (root_it != account_roots_.end() && !root_it->second.empty()) {
          auto mat = materialize_media_for_read(
              *embed_target, root_it->second, store_.path().parent_path(),
              std::nullopt, false, nullptr, opt.keystore);
          if (mat.ok() && is_safe_embed_image_mime(mat.value().mime)) {
            if (mat.value().total_size > opt.max_embed_bytes) {
              const std::string note = "embed_skipped:size_limit(" +
                                       std::to_string(mat.value().total_size) + ">" +
                                       std::to_string(opt.max_embed_bytes) + ")";
              return "<aside>" + escape_html(media.label_for(prim, note)) + "</aside>";
            }
            std::vector<std::uint8_t> img_bytes;
            bool read_ok = false;
            if (!mat.value().backing_file.empty()) {
              auto rb = read_shared_file_all(mat.value().backing_file);
              if (rb.ok()) {
                img_bytes = std::move(rb.value());
                read_ok = true;
              }
            } else {
              img_bytes = std::move(mat.value().memory_bytes);
              read_ok = true;
            }
            if (read_ok && !img_bytes.empty() && img_bytes.size() <= opt.max_embed_bytes) {
              const std::string caption = media.label_for(prim);
              const std::string data_uri =
                  "data:" + mat.value().mime + ";base64," + base64_encode(img_bytes);
              return "<figure><img src=\"" + escape_html(data_uri) + "\" alt=\"" +
                     escape_html(caption) + "\"><figcaption>" + escape_html(caption) +
                     "</figcaption></figure>";
            }
          }
        }
      }
    }

    return "<aside>" + escape_html(media.label_for(prim)) + "</aside>";
  }

  std::string row(const SearchHit& hit) {
    const auto& m = hit.message;
    const ResolvedExportMedia media = resolve_export_media(store_, store_has_media_, m);
    if (opt.format == "ndjson") return ndjson(hit, media, opt.include_raw);
    if (opt.format == "csv") {
      const std::string mid = media.empty() ? "" : media.primary().media_id;
      const std::string mst = media.empty() ? "" : media.primary().state;
      std::string line;
      for (const auto& field : {m.account_id, m.conv_id, m.msg_uid, std::to_string(m.revision),
                                m.status, m.type, m.sender, hit.sender_name, std::to_string(m.ts),
                                m.content_text, mid, mst, media.file_name}) {
        if (!line.empty()) line += ',';
        line += csv_field(field);
      }
      if (opt.include_raw) line += "," + csv_field(m.raw_json);
      return line + "\r\n";
    }
    const auto time = timestamp(m.ts);
    const bool recalled = m.status == "revoked";
    if (opt.format == "html") {
      const bool system = m.type == "system" || m.type == "system.other" || m.type == "revoke";
      std::string out = system ? "<article class=\"system\">" : "<article>";
      out += "<header>" + escape_html(hit.conv_name) + " · " + escape_html(hit.sender_name) +
             " · <time>" + escape_html(time) + "</time> · " + escape_html(m.type) + "</header>";
      if (recalled) out += "<b>已撤回</b>";
      out += "<p>" + escape_html(m.content_text) + "</p>";
      if (!media.empty()) out += render_html_media(m, media);
      if (opt.include_raw) out += "<pre>" + escape_html(m.raw_json) + "</pre>";
      return out + "</article>\n";
    }
    std::string out;
    if (day != time.substr(0, 10)) {
      day = time.substr(0, 10);
      out = "## " + day + "\n\n";
    }
    out += "**" + markdown(hit.sender_name) + "** · " + time.substr(11) + " · " +
           markdown(hit.conv_name) + " · " + markdown(m.type);
    if (recalled) out += " **已撤回**";
    out += "\n\n> " + markdown(m.content_text, true);
    if (!media.empty()) out += "\n> " + markdown(media.label_for(media.primary()), true);
    if (opt.include_raw) out += "\n> " + markdown(m.raw_json, true);
    return out + "\n\n";
  }

 private:
  const Store& store_;
  const ExportOptions& opt;
  bool store_has_media_ = false;
  const std::map<std::string, fs::path>& account_roots_;
  std::string day;
};

J manifest(const ExportOptions& opt, const ExportReport& report,
           const std::set<std::string>& accounts) {
  auto doc = J::make_object();
  doc.set("tool_version", J::make_string(WXDT_VERSION));
  doc.set("exported_at", J::make_string(current_utc_iso8601()));
  doc.set("format", J::make_string(opt.format));
  doc.set("count", J::make_int(report.count));
  doc.set("degraded", J::make_bool(report.degraded));
  auto ids = J::make_array();
  for (const auto& account : accounts) ids.push(J::make_string(account));
  doc.set("accounts", std::move(ids));
  auto scope = J::make_object();
  const auto& f = opt.filter;
  scope.set("conv_id", J::make_string(f.conv));
  scope.set("sender", J::make_string(f.sender));
  scope.set("type", J::make_string(f.type));
  scope.set("search", J::make_string(f.text));
  scope.set("from", f.from ? J::make_int(*f.from) : J::make_null());
  scope.set("to", f.to ? J::make_int(*f.to) : J::make_null());
  scope.set("include_revoked", J::make_bool(f.include_revoked));
  scope.set("include_raw", J::make_bool(opt.include_raw));
  scope.set("embed_media", J::make_bool(opt.embed_media));
  doc.set("scope", std::move(scope));
  auto file = J::make_object();
  file.set("name", J::make_string(path_to_utf8(opt.out.filename())));
  file.set("sha256", J::make_string(report.sha256));
  auto files = J::make_array();
  files.push(std::move(file));
  doc.set("files", std::move(files));
  return doc;
}

}  // namespace

Result<ExportReport> Exporter::run(const Store& store, const ExportOptions& opt) {
  if (opt.out.filename().empty() ||
      (opt.format != "ndjson" && opt.format != "html" &&
       opt.format != "md" && opt.format != "csv") ||
      (opt.bom && opt.format != "csv") ||
      (opt.embed_media && opt.format != "html")) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Invalid export path, format, BOM or embed-media option"};
  }

  auto has_media_res = store.has_any_media();
  if (!has_media_res.ok()) return has_media_res.error();
  const bool store_has_media = has_media_res.value();

  std::map<std::string, fs::path> account_roots;
  if (opt.embed_media && store_has_media) {
    auto accts = store.list_accounts();
    if (!accts.ok()) return accts.error();
    for (const auto& a : accts.value()) {
      if (!a.root_path.empty()) {
        account_roots[a.account_id] = utf8_to_path(a.root_path);
      }
    }
  }

  ExportReport result;
  result.manifest = opt.out;
  result.manifest += ".manifest.json";
  for (const auto& path : {opt.out, result.manifest}) {
    std::error_code ec;
    const auto status = fs::symlink_status(path, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) return io_error("Cannot check export path");
    if (!fs::exists(status)) continue;
    if (!opt.force) return io_error("Export or manifest exists. Use --force to replace");
    if (!fs::is_regular_file(status) || fs::equivalent(path, store.path(), ec) || ec)
      return io_error("Unsafe export destination");
  }
  auto dir = private_staging_dir(opt.out.parent_path());
  if (!dir) return dir.error();
  Staging stage{dir.value()};
  const auto data = stage.dir / "data";
  const auto meta = stage.dir / "manifest";
  std::ofstream out(data, std::ios::binary);
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!out || !hash || EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) != 1)
    return io_error("Cannot initialize export");
  auto write = [&](const std::string& s) -> Result<void> {
    if (!(out << s) || EVP_DigestUpdate(hash.get(), s.data(), s.size()) != 1)
      return io_error("Cannot write or hash export");
    return {};
  };
  Formatter fmt(store, opt, store_has_media, account_roots);
  if (auto r = write(fmt.header()); !r) return r.error();
  std::set<std::string> accounts;
  if (!opt.filter.account.empty()) accounts.insert(Discovery::redact_account_id(opt.filter.account));
  auto mode = SearchIndex::stream(store, opt.filter, [&](const SearchHit& hit) {
    accounts.insert(Discovery::redact_account_id(hit.message.account_id));
    ++result.count;
    return write(fmt.row(hit));
  });
  if (!mode) return mode.error();
  result.degraded = mode.value().degraded;
  if (opt.format == "html") {
    if (auto r = write("</main></body></html>\n"); !r) return r.error();
  }
  out.close();
  std::array<std::uint8_t, 32> digest{};
  if (!out || EVP_DigestFinal_ex(hash.get(), digest.data(), nullptr) != 1)
    return io_error("Cannot finalize export");
  result.sha256 = bytes_to_hex(digest);
  std::ofstream sidecar(meta, std::ios::binary);
  sidecar << serialize_json(manifest(opt, result, accounts), true);
  sidecar.close();
  if (!sidecar) return io_error("Cannot write manifest");
  if (auto r = publish_private_file(data, opt.out, opt.force); !r) return r.error();
  if (auto r = publish_private_file(meta, result.manifest, opt.force); !r) return r.error();
  return result;
}

}  // namespace wxdt
