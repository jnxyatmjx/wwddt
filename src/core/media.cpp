#include "core/media.h"
#include "core/keystore.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <csignal>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace wxdt {

namespace {

namespace fs = std::filesystem;

std::string ascii_lower(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (std::size_t i = 0; i < sv.size(); ++i) {
    out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
  }
  return out;
}

std::string_view trim_ws(std::string_view sv) noexcept {
  while (!sv.empty()) {
    const char c = sv.front();
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      sv.remove_prefix(1);
    } else {
      break;
    }
  }
  while (!sv.empty()) {
    const char c = sv.back();
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      sv.remove_suffix(1);
    } else {
      break;
    }
  }
  return sv;
}

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
  return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool ends_with(std::string_view s, std::string_view suffix) noexcept {
  return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

constexpr std::uint16_t read_le16(const std::uint8_t* p) noexcept {
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) |
                                    (static_cast<std::uint16_t>(p[1]) << 8));
}

constexpr std::uint64_t read_be64(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint64_t>(read_be32(p)) << 32) |
         static_cast<std::uint64_t>(read_be32(p + 4));
}

struct MediaSha256 {
  EVP_MD_CTX* ctx = nullptr;

  MediaSha256() : ctx(EVP_MD_CTX_new()) {
    if (ctx != nullptr) {
      (void)EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    }
  }
  ~MediaSha256() {
    if (ctx != nullptr) {
      EVP_MD_CTX_free(ctx);
    }
  }
  MediaSha256(const MediaSha256&) = delete;
  MediaSha256& operator=(const MediaSha256&) = delete;

  void update_bytes(const void* ptr, std::size_t len) {
    if (ctx != nullptr && len > 0) {
      (void)EVP_DigestUpdate(ctx, ptr, len);
    }
  }

  void update_u64(std::uint64_t v) {
    std::uint8_t b[8];
    for (int i = 0; i < 8; ++i) {
      b[i] = static_cast<std::uint8_t>((v >> (i * 8)) & 0xffu);
    }
    update_bytes(b, sizeof(b));
  }

  void update_str(std::string_view sv) {
    update_u64(static_cast<std::uint64_t>(sv.size()));
    update_bytes(sv.data(), sv.size());
  }

  std::string finish_hex(std::size_t take_bytes = 32) {
    std::array<std::uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (ctx != nullptr) {
      (void)EVP_DigestFinal_ex(ctx, digest.data(), &dlen);
    }
    const std::size_t n = std::min<std::size_t>(take_bytes, digest.size());
    return bytes_to_hex(Span<const std::uint8_t>(digest.data(), n));
  }
};

void push_unique_str(std::vector<std::string>& vec, std::string_view sv) {
  sv = trim_ws(sv);
  if (sv.empty()) return;
  // Never store http/https/cdn URLs as local file candidates (strictly offline).
  const std::string low = ascii_lower(sv);
  if (starts_with(low, "http://") || starts_with(low, "https://")) {
    return;
  }
  std::string s(sv);
  if (std::find(vec.begin(), vec.end(), s) == vec.end()) {
    vec.push_back(std::move(s));
  }
}

bool is_windows_reserved_device_stem(std::string_view stem) noexcept {
  const std::string low = ascii_lower(stem);
  if (low == "con" || low == "prn" || low == "aux" || low == "nul") {
    return true;
  }
  if (low.size() == 4 && (starts_with(low, "com") || starts_with(low, "lpt")) &&
      low[3] >= '1' && low[3] <= '9') {
    return true;
  }
  return false;
}

#ifndef _WIN32
bool is_strictly_within_dir(const fs::path& canon_root, const fs::path& canon_target) {
  auto rit = canon_root.begin();
  auto tit = canon_target.begin();
  for (; rit != canon_root.end(); ++rit, ++tit) {
    if (tit == canon_target.end() || *rit != *tit) {
      return false;
    }
  }
  // Must have at least one additional non-empty component inside canon_root.
  return tit != canon_target.end() && !tit->empty();
}
#endif

// Minimal bounded XML attribute & element extractor for media tags
// (<img>, <voicemsg>, <videomsg>, <emoji>, <appmsg>, <appattach>).
struct MediaXmlFields {
  std::map<std::string, std::string> kv;
};

void collect_media_xml_fields(std::string_view xml, MediaXmlFields& out) {
  // Reject DTD / ENTITY expansion attempts just like SafeXmlReader.
  if (xml.size() > 256 * 1024) return;
  const std::string low_xml = ascii_lower(xml);
  if (low_xml.find("<!doctype") != std::string::npos ||
      low_xml.find("<!entity") != std::string::npos) {
    return;
  }

  auto unescape_basic = [](std::string_view raw) {
    std::string res;
    res.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
      if (raw[i] == '&') {
        const std::size_t semi = raw.find(';', i + 1);
        if (semi != std::string_view::npos && semi - i <= 10) {
          const std::string_view ent = raw.substr(i + 1, semi - i - 1);
          if (ent == "amp") { res.push_back('&'); i = semi; continue; }
          if (ent == "lt") { res.push_back('<'); i = semi; continue; }
          if (ent == "gt") { res.push_back('>'); i = semi; continue; }
          if (ent == "quot") { res.push_back('"'); i = semi; continue; }
          if (ent == "apos") { res.push_back('\''); i = semi; continue; }
        }
      }
      res.push_back(raw[i]);
    }
    return sanitize_utf8(res);
  };

  auto is_name_ch = [](char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_' || c == '-' || c == ':' || c == '.';
  };

  std::size_t pos = xml.find('<');
  std::size_t tags_seen = 0;
  while (pos != std::string_view::npos && pos < xml.size() && tags_seen < 512) {
    if (starts_with(xml.substr(pos), "<!--")) {
      const auto end_c = xml.find("-->", pos + 4);
      if (end_c == std::string_view::npos) break;
      pos = xml.find('<', end_c + 3);
      continue;
    }
    if (starts_with(xml.substr(pos), "<?")) {
      const auto end_p = xml.find("?>", pos + 2);
      if (end_p == std::string_view::npos) break;
      pos = xml.find('<', end_p + 2);
      continue;
    }
    if (starts_with(xml.substr(pos), "</") || starts_with(xml.substr(pos), "<![CDATA[")) {
      pos = xml.find('<', pos + 2);
      continue;
    }

    ++tags_seen;
    std::size_t cur = pos + 1;
    const std::size_t name_start = cur;
    while (cur < xml.size() && is_name_ch(xml[cur])) ++cur;
    const std::string tag_name = ascii_lower(xml.substr(name_start, cur - name_start));
    if (tag_name.empty()) {
      pos = xml.find('<', pos + 1);
      continue;
    }

    bool self_closing = false;
    while (cur < xml.size()) {
      while (cur < xml.size() && (xml[cur] == ' ' || xml[cur] == '\t' ||
                                  xml[cur] == '\r' || xml[cur] == '\n')) {
        ++cur;
      }
      if (cur >= xml.size()) break;
      if (xml[cur] == '>') {
        ++cur;
        break;
      }
      if (cur + 1 < xml.size() && xml[cur] == '/' && xml[cur + 1] == '>') {
        self_closing = true;
        cur += 2;
        break;
      }
      const std::size_t attr_start = cur;
      while (cur < xml.size() && is_name_ch(xml[cur])) ++cur;
      const std::string attr_name = ascii_lower(xml.substr(attr_start, cur - attr_start));
      if (attr_name.empty()) {
        ++cur;
        continue;
      }
      while (cur < xml.size() && (xml[cur] == ' ' || xml[cur] == '\t')) ++cur;
      if (cur >= xml.size() || xml[cur] != '=') continue;
      ++cur;
      while (cur < xml.size() && (xml[cur] == ' ' || xml[cur] == '\t')) ++cur;
      if (cur >= xml.size() || (xml[cur] != '"' && xml[cur] != '\'')) continue;
      const char q = xml[cur++];
      const std::size_t val_end = xml.find(q, cur);
      if (val_end == std::string_view::npos) break;
      std::string val = unescape_basic(xml.substr(cur, val_end - cur));
      if (!val.empty() && out.kv.find(attr_name) == out.kv.end()) {
        out.kv[attr_name] = std::move(val);
      }
      cur = val_end + 1;
    }

    // If leaf element `<tag>value</tag>`, capture its text content under `tag_name`.
    if (!self_closing && cur < xml.size()) {
      std::string_view rest = xml.substr(cur);
      if (starts_with(rest, "<![CDATA[")) {
        const auto cend = rest.find("]]>");
        if (cend != std::string_view::npos) {
          std::string val = sanitize_utf8(trim_ws(rest.substr(9, cend - 9)));
          if (!val.empty() && out.kv.find(tag_name) == out.kv.end()) {
            out.kv[tag_name] = std::move(val);
          }
          pos = xml.find('<', cur + cend + 3);
          continue;
        }
      }
      const std::size_t next_lt = xml.find('<', cur);
      if (next_lt != std::string_view::npos && starts_with(xml.substr(next_lt), "</")) {
        std::string val = unescape_basic(trim_ws(xml.substr(cur, next_lt - cur)));
        if (!val.empty() && out.kv.find(tag_name) == out.kv.end()) {
          out.kv[tag_name] = std::move(val);
        }
      }
    }

    pos = xml.find('<', cur);
  }
}

std::optional<std::int64_t> parse_positive_i64(std::string_view sv) noexcept {
  sv = trim_ws(sv);
  if (sv.empty()) return std::nullopt;
  std::int64_t v = 0;
  const char* end = sv.data() + sv.size();
  const auto res = std::from_chars(sv.data(), end, v);
  if (res.ec != std::errc{} || res.ptr != end || v <= 0) {
    return std::nullopt;
  }
  return v;
}

std::string infer_generic_file_mime(std::string_view path_or_name, Span<const std::uint8_t> head) {
  // Check well-known file signatures first, then extension.
  if (head.size() >= 5 && std::memcmp(head.data(), "%PDF-", 5) == 0) {
    return "application/pdf";
  }
  if (head.size() >= 4 && head[0] == 0x50u && head[1] == 0x4Bu &&
      head[2] == 0x03u && head[3] == 0x04u) {
    const std::string low = ascii_lower(path_or_name);
    if (ends_with(low, ".docx")) {
      return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    }
    if (ends_with(low, ".xlsx")) {
      return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
    }
    if (ends_with(low, ".pptx")) {
      return "application/vnd.openxmlformats-officedocument.presentationml.presentation";
    }
    return "application/zip";
  }
  const auto img = inspect_dat_image(head, head, head.size());
  if (img.state == "available" && !img.needs_xor && !img.mime.empty()) {
    return img.mime;
  }
  const auto mp4 = parse_mp4_boxes(head);
  if (mp4.is_mp4 && !mp4.mime.empty()) {
    return mp4.mime;
  }
  const std::string low = ascii_lower(path_or_name);
  if (ends_with(low, ".txt") || ends_with(low, ".log") || ends_with(low, ".md")) {
    return "text/plain; charset=utf-8";
  }
  if (ends_with(low, ".json")) return "application/json";
  if (ends_with(low, ".csv")) return "text/csv; charset=utf-8";
  if (ends_with(low, ".pdf")) return "application/pdf";
  if (ends_with(low, ".zip")) return "application/zip";
  if (ends_with(low, ".mp3")) return "audio/mpeg";
  if (ends_with(low, ".wav")) return "audio/wav";
  if (ends_with(low, ".ogg") || ends_with(low, ".opus")) return "audio/ogg";
  if (ends_with(low, ".mp4")) return "video/mp4";
  return "application/octet-stream";
}

}  // namespace

bool is_valid_media_state(std::string_view state) noexcept {
  return state == "available" || state == "thumbnail_only" || state == "missing" ||
         state == "key_missing" || state == "unsupported" || state == "decode_failed";
}

bool is_valid_media_kind(std::string_view kind) noexcept {
  return kind == "image" || kind == "voice" || kind == "video" ||
         kind == "file" || kind == "sticker";
}

bool is_valid_media_variant(std::string_view variant) noexcept {
  return variant == "original" || variant == "thumbnail" || variant == "hd";
}

std::string message_type_to_media_kind(std::string_view message_type) {
  if (message_type == "image") return "image";
  if (message_type == "voice") return "voice";
  if (message_type == "video") return "video";
  if (message_type == "app.file" || message_type == "file") return "file";
  if (message_type == "emoji" || message_type == "sticker") return "sticker";
  return {};
}

std::string compute_media_id(
    std::string_view account_id,
    std::string_view msg_uid,
    std::string_view kind,
    std::string_view variant) {
  MediaSha256 h;
  h.update_str("wxdt.media_id.v1");
  h.update_str(account_id);
  h.update_str(msg_uid);
  h.update_str(kind);
  h.update_str(variant);
  return h.finish_hex(16);
}

const MediaProfile& MediaProfile::wechat4_default() {
  static const MediaProfile kProfile = []() {
    MediaProfile p;
    p.name = "wechat4_media_default_v1";

    // 【需探查】 微信 4.x 账号目录下各媒体类型的候选子目录（按优先级排列，待 Windows/Linux 实机核实）
    p.candidate_dirs_by_kind = {
        {"image",
         {p.image_root, "FileStorage/MsgAttach", "FileStorage/Image",
          "msg/image", "image", "business"}},
        {"video",
         {"msg/video", "FileStorage/Video", "msg/attach", "video", "business"}},
        {"file",
         {"msg/file", "FileStorage/File", "msg/attach", "attach", "file", "business"}},
        {"voice",
         {"msg/voice", "FileStorage/Voice", "msg/audio", "voice", "msg/attach", "business"}},
        {"sticker",
         {"msg/emoji", "FileStorage/CustomEmotion", "msg/sticker",
          "emoji", "msg/attach", "business"}},
    };

    // 【需探查】 仅给裸文件名/MD5 时的原件扩展名候选
    p.original_exts_by_kind = {
        {"image", {p.image_suffix, ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}},
        {"video", {".mp4", ".mov"}},
        {"voice", {".silk", ".aud", ".amr", ".slk"}},
        {"sticker", {".gif", ".png", ".webp", ".dat", ""}},
        {"file", {""}},
    };

    // 【需探查】 本地缩略图命名后缀与前缀候选（如 <stem>_t.dat、<stem>_thumb.jpg、th_<stem>）
    p.thumbnail_suffixes = {
        p.image_thumb_suffix, "_thumb.dat", ".t.dat", "_s.dat", "_t.jpg", "_thumb.jpg", "_thumb.png"};
    p.thumbnail_prefixes = {"th_"};

    // 【需探查】 微信 4.x 新版 AES 加密 .dat 头部魔数特征（07 08 "V1" 08 07 / 07 08 "V2" 08 07 等）
    p.v4_aes_dat_magics = {
        {0x07u, 0x08u, 0x56u, 0x31u, 0x08u, 0x07u},  // \x07\x08V1\x08\x07
        {0x07u, 0x08u, 0x56u, 0x32u, 0x08u, 0x07u},  // \x07\x08V2\x08\x07
        {0x07u, 0x08u, 0x56u, 0x33u, 0x08u, 0x07u},  // \x07\x08V3\x08\x07
        {0x07u, 0x08u, 0x56u, 0x34u, 0x08u, 0x07u},  // \x07\x08V4\x08\x07
    };

    // 【需探查】 微信语音 SILK 与 AMR 头部特征（含微信常见的 0x02 前导字节变体）
    p.silk_magics = {
        "#!SILK_V3",
        std::string("\x02#!SILK_V3", 10),
    };
    p.amr_magics = {
        "#!AMR\n",
        "#!AMR-WB\n",
        std::string("\x02#!AMR\n", 7),
        std::string("\x02#!AMR-WB\n", 10),
    };

    // 【需探查】 消息 XML / 扩展字段中的路径、缩略图、MD5、文件名与时长字段候选
    p.xml_orig_path_keys = {
        "path", "localpath", "local_path", "filepath", "file_path",
        "attachpath", "src", "origpath", "hdpath", "img_path", "media_path"};
    p.xml_thumb_path_keys = {
        "thumbpath", "thumb_path", "thumb", "thumblocalpath"};
    p.local_hash_columns = {"md5", "filemd5", "rawmd5"};
    p.xml_filename_keys = {
        "filename", "file_name", "name"};
    p.xml_duration_ms_keys = {
        "voicelength", "duration_ms"};
    p.xml_duration_sec_keys = {
        "playlength", "duration", "duration_sec", "voice_time"};

    return p;
  }();
  return kProfile;
}

JsonValue MediaRecord::to_json(bool include_conv) const {
  JsonValue o = JsonValue::make_object();
  o.set("media_id", JsonValue::make_string(media_id));
  o.set("account_id", JsonValue::make_string(account_id));
  if (include_conv && !conv_id.empty()) {
    o.set("conv_id", JsonValue::make_string(conv_id));
  }
  o.set("msg_uid", JsonValue::make_string(msg_uid));
  o.set("kind", JsonValue::make_string(kind));
  o.set("variant", JsonValue::make_string(variant));
  o.set("local_path", JsonValue::make_string(local_path));
  o.set("state", JsonValue::make_string(state));
  o.set("size", JsonValue::make_int(size));
  o.set("mime", JsonValue::make_string(mime));
  o.set("width", width.has_value() ? JsonValue::make_int(*width) : JsonValue::make_null());
  o.set("height", height.has_value() ? JsonValue::make_int(*height) : JsonValue::make_null());
  o.set("duration_ms",
        duration_ms.has_value() ? JsonValue::make_int(*duration_ms) : JsonValue::make_null());
  o.set("content_hash", JsonValue::make_string(content_hash));
  o.set("updated_at", JsonValue::make_string(updated_at));
  return o;
}

JsonValue ExtractedMediaRef::to_json() const {
  JsonValue o = JsonValue::make_object();
  o.set("kind", JsonValue::make_string(kind));
  // Invalidate old key_missing probes once, including video thumbnails.
  if (kind == "image" || kind == "sticker" || kind == "video") {
    o.set("image_probe_version", JsonValue::make_int(1));
  }
  auto to_arr = [](const std::vector<std::string>& v) {
    JsonValue a = JsonValue::make_array();
    for (const auto& s : v) a.push(JsonValue::make_string(s));
    return a;
  };
  if (!orig_paths.empty()) o.set("orig_paths", to_arr(orig_paths));
  if (!thumb_paths.empty()) o.set("thumb_paths", to_arr(thumb_paths));
  if (!packed_hashes.empty()) o.set("packed_hashes", to_arr(packed_hashes));
  if (!local_hashes.empty()) o.set("local_hashes", to_arr(local_hashes));
  if (!image_month.empty()) o.set("image_month", JsonValue::make_string(image_month));
  if (!file_name.empty()) o.set("file_name", JsonValue::make_string(file_name));
  if (duration_ms.has_value()) o.set("duration_ms", JsonValue::make_int(*duration_ms));
  return o;
}

ExtractedMediaRef ExtractedMediaRef::from_json(
    const JsonValue& obj,
    std::string_view fallback_kind) {
  ExtractedMediaRef ref;
  ref.kind = std::string(fallback_kind);
  if (!obj.is_object()) return ref;
  if (const auto* k = obj.get("kind"); k && k->is_string() && !k->as_string().empty()) {
    ref.kind = k->as_string();
  }
  auto read_arr = [&](const char* key, std::vector<std::string>& dst) {
    if (const auto* a = obj.get(key); a && a->is_array()) {
      for (const auto& elem : a->as_array()) {
        if (elem.is_string() && !elem.as_string().empty()) {
          dst.push_back(elem.as_string());
        }
      }
    }
  };
  read_arr("orig_paths", ref.orig_paths);
  read_arr("thumb_paths", ref.thumb_paths);
  // Do not reuse legacy md5_list/thumbnail digests sourced from CDN XML.
  read_arr("packed_hashes", ref.packed_hashes);
  read_arr("local_hashes", ref.local_hashes);
  if (const auto* month = obj.get("image_month"); month && month->is_string()) {
    ref.image_month = month->as_string();
  }
  if (const auto* fn = obj.get("file_name"); fn && fn->is_string()) {
    ref.file_name = fn->as_string();
  }
  if (const auto* d = obj.get("duration_ms"); d && d->is_int() && d->as_int() > 0) {
    ref.duration_ms = d->as_int();
  }
  return ref;
}

std::optional<ExtractedMediaRef> extract_media_ref_from_message(
    const Message& msg,
    const RawMessageRow* raw,
    const MediaProfile& profile) {
  const std::string kind = message_type_to_media_kind(msg.type);
  if (kind.empty()) {
    return std::nullopt;
  }

  ExtractedMediaRef ref;
  ref.kind = kind;
  if (kind == "image" && raw && !raw->packed_info_bytes.empty()) {
    // 【需探查】The binary structure is unknown. Match whole ASCII hex runs only,
    // including data after NUL, and bound the number of filesystem probes.
    const auto& data = raw->packed_info_bytes;
    const std::string_view bytes(reinterpret_cast<const char*>(data.data()), data.size());
    constexpr auto hex = "0123456789abcdefABCDEF";
    std::size_t pos = 0;
    while (pos < bytes.size() && ref.packed_hashes.size() < profile.max_packed_hashes) {
      const auto start = bytes.find_first_of(hex, pos);
      if (start == std::string_view::npos) break;
      pos = std::min(bytes.find_first_not_of(hex, start), bytes.size());
      if (pos - start == 32) push_unique_str(ref.packed_hashes, ascii_lower(bytes.substr(start, 32)));
    }
    if (!ref.packed_hashes.empty() && msg.ts > 0) {
      const auto time = static_cast<std::time_t>(msg.ts);
      std::tm local{};
#ifdef _WIN32
      const bool ok = localtime_s(&local, &time) == 0;
#else
      const bool ok = localtime_r(&time, &local) != nullptr;
#endif
      char month[8]{};
      if (ok && std::strftime(month, sizeof(month), "%Y-%m", &local) == 7) {
        ref.image_month = month;
      }
    }
  }

  // 1) Inspect already-parsed content_json (e.g. app.file file_name/title).
  if (!msg.content_json.empty() && msg.content_json != "{}") {
    auto cj = parse_json(msg.content_json);
    if (cj.ok() && cj.value().is_object()) {
      const auto& o = cj.value();
      if (const auto* fn = o.get("file_name"); fn && fn->is_string() && !fn->as_string().empty()) {
        ref.file_name = fn->as_string();
      } else if (kind == "file") {
        if (const auto* t = o.get("title"); t && t->is_string() && !t->as_string().empty()) {
          ref.file_name = t->as_string();
        }
      }
    }
  }

  // 2) Inspect XML payload if present (either in raw->content_bytes for type 49 or msg.content_text).
  std::string raw_xml_buf;
  std::string_view xml_candidate = msg.content_text;
  if (raw != nullptr && !msg.was_compressed && !raw->content_bytes.empty()) {
    std::string_view rv(reinterpret_cast<const char*>(raw->content_bytes.data()),
                        raw->content_bytes.size());
    while (!rv.empty() && rv.back() == '\0') rv.remove_suffix(1);
    if (rv.find('<') != std::string_view::npos) {
      raw_xml_buf = sanitize_utf8(rv);
      xml_candidate = raw_xml_buf;
    }
  }

  if (xml_candidate.find('<') != std::string_view::npos) {
    MediaXmlFields xf;
    collect_media_xml_fields(xml_candidate, xf);

    for (const auto& k : profile.xml_orig_path_keys) {
      auto it = xf.kv.find(ascii_lower(k));
      if (it != xf.kv.end()) push_unique_str(ref.orig_paths, it->second);
    }
    for (const auto& k : profile.xml_thumb_path_keys) {
      auto it = xf.kv.find(ascii_lower(k));
      if (it != xf.kv.end()) push_unique_str(ref.thumb_paths, it->second);
    }
    // 消息 XML 的 md5（含缩略图摘要）是 CDN 内容摘要，不用于定位本地文件。
    if (ref.file_name.empty()) {
      for (const auto& k : profile.xml_filename_keys) {
        auto it = xf.kv.find(ascii_lower(k));
        if (it != xf.kv.end() && !it->second.empty()) {
          ref.file_name = it->second;
          break;
        }
      }
    }
    for (const auto& k : profile.xml_duration_ms_keys) {
      auto it = xf.kv.find(ascii_lower(k));
      if (it != xf.kv.end()) {
        if (auto d = parse_positive_i64(it->second)) {
          ref.duration_ms = *d;
          break;
        }
      }
    }
    if (!ref.duration_ms.has_value()) {
      for (const auto& k : profile.xml_duration_sec_keys) {
        auto it = xf.kv.find(ascii_lower(k));
        if (it != xf.kv.end()) {
          if (auto d = parse_positive_i64(it->second); d && *d <= (INT64_MAX / 1000)) {
            ref.duration_ms = (*d) * 1000;
            break;
          }
        }
      }
    }
  } else {
    // Plain single-line path / filename / md5 reference in content_text.
    const std::string_view plain = trim_ws(msg.content_text);
    if (!plain.empty() && plain.size() <= 512 &&
        plain.find('\n') == std::string_view::npos &&
        plain.find('\r') == std::string_view::npos) {
      if (plain.find('/') != std::string_view::npos ||
          plain.find('\\') != std::string_view::npos ||
          plain.find("..") != std::string_view::npos) {
        push_unique_str(ref.orig_paths, plain);
      } else {
        push_unique_str(ref.orig_paths, plain);
        if (ref.file_name.empty() && plain.find('.') != std::string_view::npos) {
          ref.file_name = std::string(plain);
        } else if (plain.size() == 32) {
          push_unique_str(ref.local_hashes, plain);
        }
      }
    }
  }

  // 3) Inspect unmapped columns in raw_json (if source DB had dedicated media columns).
  if (!msg.raw_json.empty() && msg.raw_json != "{}") {
    auto rj = parse_json(msg.raw_json);
    if (rj.ok() && rj.value().is_object()) {
      if (const auto* um = rj.value().get("unmapped_columns"); um && um->is_object()) {
        for (const auto& [col, val] : um->as_object()) {
          const std::string cl = ascii_lower(col);
          if (val.is_string() && !val.as_string().empty()) {
            if (std::find(profile.xml_thumb_path_keys.begin(), profile.xml_thumb_path_keys.end(), cl) !=
                profile.xml_thumb_path_keys.end()) {
              push_unique_str(ref.thumb_paths, val.as_string());
            } else if (std::find(profile.xml_orig_path_keys.begin(), profile.xml_orig_path_keys.end(), cl) !=
                       profile.xml_orig_path_keys.end()) {
              push_unique_str(ref.orig_paths, val.as_string());
            } else if (std::find(profile.local_hash_columns.begin(), profile.local_hash_columns.end(), cl) !=
                       profile.local_hash_columns.end()) {
              push_unique_str(ref.local_hashes, val.as_string());
            } else if (ref.file_name.empty() &&
                       std::find(profile.xml_filename_keys.begin(), profile.xml_filename_keys.end(), cl) !=
                           profile.xml_filename_keys.end()) {
              ref.file_name = val.as_string();
            }
          } else if (val.is_int() && val.as_int() > 0 && !ref.duration_ms.has_value()) {
            if (std::find(profile.xml_duration_ms_keys.begin(), profile.xml_duration_ms_keys.end(), cl) !=
                profile.xml_duration_ms_keys.end()) {
              ref.duration_ms = val.as_int();
            } else if (val.as_int() <= INT64_MAX / 1000 &&
                       std::find(profile.xml_duration_sec_keys.begin(),
                                 profile.xml_duration_sec_keys.end(), cl) !=
                           profile.xml_duration_sec_keys.end()) {
              ref.duration_ms = val.as_int() * 1000;
            }
          }
        }
      }
    }
  }

  if (!ref.file_name.empty()) {
    push_unique_str(ref.orig_paths, ref.file_name);
  }

  return ref;
}

Result<std::string> normalize_relative_media_path(std::string_view raw_rel_path) {
  if (raw_rel_path.empty()) {
    return Error{ErrorLayer::Service, ErrorCode::InvalidArgument, "Empty media relative path"};
  }
  for (unsigned char c : raw_rel_path) {
    if (c < 32 || c == 127 || c == ':') {
      return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                   "Forbidden control character or drive/stream ':' in media path"};
    }
  }
  if (raw_rel_path.front() == '/' || raw_rel_path.front() == '\\' || raw_rel_path.front() == '~') {
    return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                 "Absolute or root-anchored media path rejected"};
  }

  std::vector<std::string> segments;
  std::size_t i = 0;
  while (i < raw_rel_path.size()) {
    while (i < raw_rel_path.size() && (raw_rel_path[i] == '/' || raw_rel_path[i] == '\\')) {
      ++i;
    }
    if (i >= raw_rel_path.size()) break;
    std::size_t j = i;
    while (j < raw_rel_path.size() && raw_rel_path[j] != '/' && raw_rel_path[j] != '\\') {
      ++j;
    }
    const std::string_view seg = raw_rel_path.substr(i, j - i);
    i = j;

    if (seg == ".") {
      continue;
    }
    if (seg == "..") {
      return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                   "Directory traversal '..' escaping account root rejected"};
    }
    const std::size_t dot = seg.find('.');
    const std::string_view stem = (dot == std::string_view::npos) ? seg : seg.substr(0, dot);
    if (is_windows_reserved_device_stem(stem)) {
      return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                   "Reserved device name rejected in media path"};
    }
    segments.emplace_back(seg);
  }

  if (segments.empty()) {
    return Error{ErrorLayer::Service, ErrorCode::InvalidArgument,
                 "Media path resolved to empty relative path"};
  }

  std::string out;
  for (std::size_t idx = 0; idx < segments.size(); ++idx) {
    if (idx > 0) out.push_back('/');
    out.append(segments[idx]);
  }
  return out;
}

Result<ResolvedMediaFile> resolve_account_media_path(
    const fs::path& account_root,
    std::string_view raw_rel_path) {
  auto norm_res = normalize_relative_media_path(raw_rel_path);
  if (!norm_res.ok()) {
    return norm_res.error();
  }
  const std::string& norm_rel = norm_res.value();

#ifdef _WIN32
  auto get_final_win_path = [](HANDLE h, std::wstring& out) -> bool {
    DWORD needed = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0) return false;
    std::wstring buf(static_cast<std::size_t>(needed) + 1, L'\0');
    DWORD got = GetFinalPathNameByHandleW(
        h, buf.data(), needed + 1, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (got == 0 || got > needed) return false;
    buf.resize(got);
    out = std::move(buf);
    return true;
  };

  HANDLE hRoot = CreateFileW(
      account_root.wstring().c_str(),
      FILE_LIST_DIRECTORY,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr,
      OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS,
      nullptr);
  if (hRoot == INVALID_HANDLE_VALUE) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "Cannot open account root directory"};
  }
  std::wstring root_final;
  const bool root_ok = get_final_win_path(hRoot, root_final);
  CloseHandle(hRoot);
  if (!root_ok || root_final.empty()) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "Cannot canonicalize account root"};
  }
  if (root_final.back() != L'\\' && root_final.back() != L'/') {
    root_final.push_back(L'\\');
  }

  fs::path cur = account_root;
  std::size_t pos = 0;
  bool saw_reparse = false;
  while (pos < norm_rel.size()) {
    const std::size_t slash = norm_rel.find('/', pos);
    const std::string_view seg = (slash == std::string::npos)
                                     ? std::string_view(norm_rel).substr(pos)
                                     : std::string_view(norm_rel).substr(pos, slash - pos);
    cur /= utf8_to_path(seg);
    const DWORD attrs = GetFileAttributesW(cur.wstring().c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
      const DWORD err = GetLastError();
      if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
        return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Media file not found"};
      }
      return Error{ErrorLayer::Service, ErrorCode::PermissionDenied, "Cannot access media path"};
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      saw_reparse = true;
    }
    if (slash == std::string::npos) break;
    pos = slash + 1;
  }

  HANDLE hFile = CreateFileW(
      cur.wstring().c_str(),
      GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr,
      OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL,
      nullptr);
  if (hFile == INVALID_HANDLE_VALUE) {
    const DWORD err = GetLastError();
    if (saw_reparse) {
      return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                   "Dangling or inaccessible reparse point rejected"};
    }
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
      return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Media file not found"};
    }
    return Error{ErrorLayer::Service, ErrorCode::PermissionDenied, "Cannot open media file"};
  }

  BY_HANDLE_FILE_INFORMATION finfo{};
  std::wstring target_final;
  const bool info_ok = GetFileInformationByHandle(hFile, &finfo) != 0;
  const bool final_ok = get_final_win_path(hFile, target_final);
  CloseHandle(hFile);

  if (!info_ok || (finfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Media target is not a regular file"};
  }
  if (!final_ok || target_final.size() <= root_final.size() ||
      _wcsnicmp(target_final.c_str(), root_final.c_str(), root_final.size()) != 0) {
    return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                 "Symlink/reparse escape outside account root rejected"};
  }

  return ResolvedMediaFile{norm_rel, utf8_to_path(path_to_utf8(fs::path(target_final)))};
#else
  std::error_code ec;
  const fs::path canon_root = fs::canonical(account_root, ec);
  if (ec || canon_root.empty() || !fs::is_directory(canon_root, ec)) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "Cannot canonicalize account root"};
  }

  fs::path cur = canon_root;
  std::size_t pos = 0;
  while (pos < norm_rel.size()) {
    const std::size_t slash = norm_rel.find('/', pos);
    const std::string_view seg = (slash == std::string::npos)
                                     ? std::string_view(norm_rel).substr(pos)
                                     : std::string_view(norm_rel).substr(pos, slash - pos);
    cur /= utf8_to_path(seg);

    struct stat lst {};
    if (::lstat(cur.c_str(), &lst) != 0) {
      if (errno == ENOENT || errno == ENOTDIR) {
        return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Media file not found"};
      }
      return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                   "Cannot lstat media path component"};
    }

    if (S_ISLNK(lst.st_mode)) {
      std::error_code cec;
      const fs::path resolved = fs::canonical(cur, cec);
      if (cec) {
        // Check where a dangling symlink points: if outside canon_root, reject as escape!
        std::error_code lec;
        const fs::path link_dst = fs::read_symlink(cur, lec);
        if (!lec) {
          const fs::path weak_dst =
              fs::weakly_canonical(link_dst.is_absolute() ? link_dst : (cur.parent_path() / link_dst), lec);
          if (lec || !is_strictly_within_dir(canon_root, weak_dst)) {
            return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                         "Symlink escape outside account root rejected"};
          }
        }
        return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Dangling internal media link"};
      }
      if (!is_strictly_within_dir(canon_root, resolved)) {
        return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                     "Symlink escape outside account root rejected"};
      }
      cur = resolved;
    }

    if (slash == std::string::npos) break;
    pos = slash + 1;
  }

  const fs::path canon_target = fs::canonical(cur, ec);
  if (ec || !is_strictly_within_dir(canon_root, canon_target)) {
    return Error{ErrorLayer::Service, ErrorCode::PermissionDenied,
                 "Resolved media path escapes account root"};
  }

  struct stat fst {};
  if (::stat(canon_target.c_str(), &fst) != 0 || !S_ISREG(fst.st_mode)) {
    return Error{ErrorLayer::Platform, ErrorCode::FileNotFound,
                 "Media path is not a regular file"};
  }

  return ResolvedMediaFile{norm_rel, canon_target};
#endif
}

// --- Image / .dat Handwritten Minimal Inspection & Decoding ---

namespace {

enum class ImageFormat {
  None,
  Jpeg,
  Png,
  Gif,
  Webp,
  Bmp,
};

const char* image_format_mime(ImageFormat fmt) noexcept {
  switch (fmt) {
    case ImageFormat::Jpeg: return "image/jpeg";
    case ImageFormat::Png:  return "image/png";
    case ImageFormat::Gif:  return "image/gif";
    case ImageFormat::Webp: return "image/webp";
    case ImageFormat::Bmp:  return "image/bmp";
    case ImageFormat::None: break;
  }
  return "";
}

bool is_v4_aes_dat_header(Span<const std::uint8_t> head, const MediaProfile& profile) noexcept {
  for (const auto& magic : profile.v4_aes_dat_magics) {
    if (!magic.empty() && head.size() >= magic.size() &&
        std::memcmp(head.data(), magic.data(), magic.size()) == 0) {
      return true;
    }
  }
  // General \x07\x08 'V' <digit> \x08\x07 pattern (【需探查】).
  if (head.size() >= 6 && head[0] == 0x07u && head[1] == 0x08u && head[2] == 'V' &&
      head[3] >= '0' && head[3] <= '9' && head[4] == 0x08u && head[5] == 0x07u) {
    return true;
  }
  return false;
}

bool valid_initial_jpeg_marker(std::uint8_t m) noexcept {
  return m >= 0xC0u && m <= 0xFEu && m != 0xD8u && m != 0xD9u && !(m >= 0xD0u && m <= 0xD7u);
}

bool detect_xor_image_magic(
    Span<const std::uint8_t> head,
    ImageFormat& out_fmt,
    std::uint8_t& out_xor) noexcept {
  out_fmt = ImageFormat::None;
  out_xor = 0;
  if (head.size() < 4) return false;

  // 1) PNG: 89 50 4E 47 0D 0A 1A 0A (or truncated 4..7 byte PNG header)
  {
    static constexpr std::uint8_t kPngSig[8] = {
        0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    const std::uint8_t k = static_cast<std::uint8_t>(head[0] ^ kPngSig[0]);
    const std::size_t check_n = std::min<std::size_t>(head.size(), 8);
    if (check_n >= 4) {
      bool match = true;
      for (std::size_t i = 0; i < check_n; ++i) {
        if (static_cast<std::uint8_t>(head[i] ^ k) != kPngSig[i]) {
          match = false;
          break;
        }
      }
      if (match && (check_n == 8 || head.size() < 8)) {
        out_fmt = ImageFormat::Png;
        out_xor = k;
        return true;
      }
    }
  }

  // 2) GIF: "GIF87a" or "GIF89a" (6 bytes)
  if (head.size() >= 6) {
    const std::uint8_t k = static_cast<std::uint8_t>(head[0] ^ static_cast<std::uint8_t>('G'));
    if (static_cast<std::uint8_t>(head[1] ^ k) == 'I' &&
        static_cast<std::uint8_t>(head[2] ^ k) == 'F' &&
        static_cast<std::uint8_t>(head[3] ^ k) == '8' &&
        (static_cast<std::uint8_t>(head[4] ^ k) == '7' ||
         static_cast<std::uint8_t>(head[4] ^ k) == '9') &&
        static_cast<std::uint8_t>(head[5] ^ k) == 'a') {
      out_fmt = ImageFormat::Gif;
      out_xor = k;
      return true;
    }
  }

  // 3) WebP: "RIFF" at 0..3 and "WEBP" at 8..11
  if (head.size() >= 12) {
    const std::uint8_t k = static_cast<std::uint8_t>(head[0] ^ static_cast<std::uint8_t>('R'));
    if (static_cast<std::uint8_t>(head[1] ^ k) == 'I' &&
        static_cast<std::uint8_t>(head[2] ^ k) == 'F' &&
        static_cast<std::uint8_t>(head[3] ^ k) == 'F' &&
        static_cast<std::uint8_t>(head[8] ^ k) == 'W' &&
        static_cast<std::uint8_t>(head[9] ^ k) == 'E' &&
        static_cast<std::uint8_t>(head[10] ^ k) == 'B' &&
        static_cast<std::uint8_t>(head[11] ^ k) == 'P') {
      out_fmt = ImageFormat::Webp;
      out_xor = k;
      return true;
    }
  }

  // 4) BMP: "BM" at 0..1 and reserved 4 zero bytes at 6..9
  //    (plus DIB header size upper zero bytes at 15..17 when >= 18 bytes)
  if (head.size() >= 10) {
    const std::uint8_t k = static_cast<std::uint8_t>(head[0] ^ static_cast<std::uint8_t>('B'));
    if (static_cast<std::uint8_t>(head[1] ^ k) == 'M' &&
        static_cast<std::uint8_t>(head[6] ^ k) == 0u &&
        static_cast<std::uint8_t>(head[7] ^ k) == 0u &&
        static_cast<std::uint8_t>(head[8] ^ k) == 0u &&
        static_cast<std::uint8_t>(head[9] ^ k) == 0u) {
      bool dib_plausible = true;
      if (head.size() >= 18) {
        std::uint8_t d[4];
        for (int i = 0; i < 4; ++i) d[i] = static_cast<std::uint8_t>(head[14 + i] ^ k);
        const std::uint32_t bi_size = read_le32(d);
        dib_plausible = (bi_size == 12u || bi_size == 40u || bi_size == 52u ||
                         bi_size == 56u || bi_size == 108u || bi_size == 124u);
      }
      if (dib_plausible) {
        out_fmt = ImageFormat::Bmp;
        out_xor = k;
        return true;
      }
    }
  }

  // 5) JPEG: FF D8 FF <valid initial marker>
  {
    const std::uint8_t k = static_cast<std::uint8_t>(head[0] ^ 0xFFu);
    if (static_cast<std::uint8_t>(head[1] ^ k) == 0xD8u &&
        static_cast<std::uint8_t>(head[2] ^ k) == 0xFFu &&
        valid_initial_jpeg_marker(static_cast<std::uint8_t>(head[3] ^ k))) {
      out_fmt = ImageFormat::Jpeg;
      out_xor = k;
      return true;
    }
  }

  return false;
}

bool validate_decoded_image_structure(
    ImageFormat fmt,
    Span<const std::uint8_t> dec_head,
    Span<const std::uint8_t> dec_tail,
    std::uint64_t total_size,
    std::optional<std::int64_t>& out_w,
    std::optional<std::int64_t>& out_h,
    std::string& out_err) noexcept {
  out_w.reset();
  out_h.reset();
  const bool full_in_head = (total_size == dec_head.size());

  switch (fmt) {
    case ImageFormat::Png: {
      static constexpr std::uint8_t kPngSig[8] = {
          0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au};
      if (total_size < 45 || dec_head.size() < 33 || dec_tail.size() < 12 ||
          std::memcmp(dec_head.data(), kPngSig, 8) != 0) {
        out_err = "Truncated PNG signature or file";
        return false;
      }
      // First chunk must be IHDR of length 13.
      const std::uint32_t ihdr_len = read_be32(dec_head.data() + 8);
      if (ihdr_len != 13u || std::memcmp(dec_head.data() + 12, "IHDR", 4) != 0) {
        out_err = "Missing or invalid PNG IHDR chunk";
        return false;
      }
      const std::uint32_t w = read_be32(dec_head.data() + 16);
      const std::uint32_t h = read_be32(dec_head.data() + 20);
      const std::uint8_t bit_depth = dec_head[24];
      const std::uint8_t color_type = dec_head[25];
      const std::uint8_t comp = dec_head[26];
      const std::uint8_t filt = dec_head[27];
      const std::uint8_t interlace = dec_head[28];
      if (w == 0 || h == 0 || w > 0x7fffffffu || h > 0x7fffffffu ||
          comp != 0 || filt != 0 || interlace > 1) {
        out_err = "Invalid PNG IHDR parameters";
        return false;
      }
      bool bd_ok = false;
      switch (color_type) {
        case 0: bd_ok = (bit_depth == 1 || bit_depth == 2 || bit_depth == 4 || bit_depth == 8 || bit_depth == 16); break;
        case 2: bd_ok = (bit_depth == 8 || bit_depth == 16); break;
        case 3: bd_ok = (bit_depth == 1 || bit_depth == 2 || bit_depth == 4 || bit_depth == 8); break;
        case 4: bd_ok = (bit_depth == 8 || bit_depth == 16); break;
        case 6: bd_ok = (bit_depth == 8 || bit_depth == 16); break;
        default: bd_ok = false; break;
      }
      if (!bd_ok) {
        out_err = "Invalid PNG bit_depth / color_type";
        return false;
      }

      if (full_in_head) {
        std::size_t pos = 8;
        bool saw_iend = false;
        while (pos < dec_head.size()) {
          if (dec_head.size() - pos < 12) {
            out_err = "Truncated PNG chunk header";
            return false;
          }
          const std::uint32_t clen = read_be32(dec_head.data() + pos);
          for (int i = 0; i < 4; ++i) {
            const unsigned char tc = dec_head[pos + 4 + static_cast<std::size_t>(i)];
            if (!((tc >= 'A' && tc <= 'Z') || (tc >= 'a' && tc <= 'z'))) {
              out_err = "Invalid PNG chunk type";
              return false;
            }
          }
          if (clen > dec_head.size() - pos - 12) {
            out_err = "PNG chunk length exceeds file size";
            return false;
          }
          const bool is_iend = std::memcmp(dec_head.data() + pos + 4, "IEND", 4) == 0;
          pos += 12 + static_cast<std::size_t>(clen);
          if (is_iend) {
            if (clen != 0 || pos != dec_head.size()) {
              out_err = "Invalid PNG IEND chunk";
              return false;
            }
            saw_iend = true;
            break;
          }
        }
        if (!saw_iend) {
          out_err = "Missing PNG IEND chunk";
          return false;
        }
      } else {
        // Large PNG (> head window): verify trailing 12 bytes are IEND chunk (len 0 + "IEND" + 4-byte CRC).
        const std::uint8_t* end12 = dec_tail.data() + (dec_tail.size() - 12);
        if (read_be32(end12) != 0u || std::memcmp(end12 + 4, "IEND", 4) != 0) {
          out_err = "Missing PNG IEND trailer";
          return false;
        }
      }
      out_w = static_cast<std::int64_t>(w);
      out_h = static_cast<std::int64_t>(h);
      return true;
    }

    case ImageFormat::Jpeg: {
      if (total_size < 6 || dec_head.size() < 4 || dec_tail.size() < 2 ||
          dec_head[0] != 0xFFu || dec_head[1] != 0xD8u || dec_head[2] != 0xFFu) {
        out_err = "Invalid or truncated JPEG SOI";
        return false;
      }
      // Check trailing EOI FF D9.
      if (dec_tail[dec_tail.size() - 2] != 0xFFu || dec_tail[dec_tail.size() - 1] != 0xD9u) {
        out_err = "Missing JPEG EOI (0xFFD9)";
        return false;
      }

      std::size_t pos = 2;
      std::size_t segments = 0;
      while (pos < dec_head.size()) {
        if (dec_head[pos] != 0xFFu) {
          out_err = "Expected 0xFF marker byte in JPEG header";
          return false;
        }
        while (pos < dec_head.size() && dec_head[pos] == 0xFFu) {
          ++pos;
        }
        if (pos >= dec_head.size()) {
          if (full_in_head) {
            out_err = "Truncated JPEG marker";
            return false;
          }
          break;
        }
        const std::uint8_t marker = dec_head[pos++];
        if (marker == 0x00u || marker < 0xC0u) {
          out_err = "Invalid JPEG marker code";
          return false;
        }
        if (marker == 0xD9u) {
          // Reached EOI cleanly.
          if (segments == 0 || (full_in_head && pos != dec_head.size())) {
            out_err = "Premature or empty JPEG EOI";
            return false;
          }
          return true;
        }
        if ((marker >= 0xD0u && marker <= 0xD7u) || marker == 0x01u) {
          continue;
        }
        if (dec_head.size() - pos < 2) {
          if (full_in_head) {
            out_err = "Truncated JPEG segment length";
            return false;
          }
          break;
        }
        const std::uint16_t seg_len = read_be16(dec_head.data() + pos);
        if (seg_len < 2 || static_cast<std::uint64_t>(pos) + seg_len + 2 > total_size) {
          out_err = "JPEG segment length out of bounds";
          return false;
        }
        ++segments;

        // SOF markers: C0..CF except C4 (DHT), C8 (JPG), CC (DAC).
        if (marker >= 0xC0u && marker <= 0xCFu &&
            marker != 0xC4u && marker != 0xC8u && marker != 0xCCu) {
          if (seg_len < 8) {
            out_err = "Truncated JPEG SOF segment";
            return false;
          }
          if (dec_head.size() - pos >= 7) {
            const std::uint16_t h = read_be16(dec_head.data() + pos + 3);
            const std::uint16_t w = read_be16(dec_head.data() + pos + 5);
            if (w == 0 || h == 0) {
              out_err = "Zero dimension in JPEG SOF";
              return false;
            }
            out_w = static_cast<std::int64_t>(w);
            out_h = static_cast<std::int64_t>(h);
          }
        }

        if (marker == 0xDAu) {
          // Start of Scan: entropy-coded stream runs to EOI (already verified at dec_tail end).
          return true;
        }

        if (seg_len > dec_head.size() - pos) {
          // Segment crosses head read window on a >64 KiB file, and we already verified
          // pos + seg_len + 2 <= total_size and trailing EOI.
          return true;
        }
        pos += seg_len;
      }

      if (full_in_head) {
        out_err = "JPEG ended without SOS or EOI marker";
        return false;
      }
      return segments > 0;
    }

    case ImageFormat::Gif: {
      if (total_size < 14 || dec_head.size() < 13 || dec_tail.empty()) {
        out_err = "Truncated GIF header";
        return false;
      }
      if (std::memcmp(dec_head.data(), "GIF87a", 6) != 0 &&
          std::memcmp(dec_head.data(), "GIF89a", 6) != 0) {
        out_err = "Invalid GIF magic";
        return false;
      }
      const std::uint16_t w = read_le16(dec_head.data() + 6);
      const std::uint16_t h = read_le16(dec_head.data() + 8);
      if (w == 0 || h == 0) {
        out_err = "Zero dimension in GIF LSD";
        return false;
      }
      const std::uint8_t packed = dec_head[10];
      std::uint64_t min_len = 14;
      if ((packed & 0x80u) != 0) {
        const std::uint64_t gct = 3ULL * (1ULL << ((packed & 0x07u) + 1u));
        min_len += gct;
      }
      if (total_size < min_len || dec_tail[dec_tail.size() - 1] != 0x3Bu) {
        out_err = "Truncated GIF or missing ';' trailer";
        return false;
      }
      out_w = static_cast<std::int64_t>(w);
      out_h = static_cast<std::int64_t>(h);
      return true;
    }

    case ImageFormat::Webp: {
      if (total_size < 20 || dec_head.size() < 20) {
        out_err = "Truncated WebP header";
        return false;
      }
      if (std::memcmp(dec_head.data(), "RIFF", 4) != 0 ||
          std::memcmp(dec_head.data() + 8, "WEBP", 4) != 0) {
        out_err = "Invalid WebP RIFF/WEBP header";
        return false;
      }
      const std::uint32_t riff_size = read_le32(dec_head.data() + 4);
      if (static_cast<std::uint64_t>(riff_size) + 8ULL != total_size) {
        out_err = "WebP RIFF size mismatch / truncated file";
        return false;
      }
      const std::uint8_t* fcc = dec_head.data() + 12;
      const std::uint32_t chunk_size = read_le32(dec_head.data() + 16);
      if (20ULL + static_cast<std::uint64_t>(chunk_size) > total_size) {
        out_err = "WebP VP8 chunk size exceeds RIFF container";
        return false;
      }
      if (std::memcmp(fcc, "VP8 ", 4) == 0) {
        if (dec_head.size() >= 30 && dec_head[23] == 0x9Du &&
            dec_head[24] == 0x01u && dec_head[25] == 0x2Au) {
          const std::uint16_t w = static_cast<std::uint16_t>(read_le16(dec_head.data() + 26) & 0x3FFFu);
          const std::uint16_t h = static_cast<std::uint16_t>(read_le16(dec_head.data() + 28) & 0x3FFFu);
          if (w == 0 || h == 0) { out_err = "Zero WebP VP8 dimension"; return false; }
          out_w = w;
          out_h = h;
        }
        return true;
      }
      if (std::memcmp(fcc, "VP8L", 4) == 0) {
        if (dec_head.size() >= 25) {
          if (dec_head[20] != 0x2Fu) {
            out_err = "Invalid WebP VP8L signature byte";
            return false;
          }
          const std::uint32_t bits = read_le32(dec_head.data() + 21);
          out_w = static_cast<std::int64_t>((bits & 0x3FFFu) + 1u);
          out_h = static_cast<std::int64_t>(((bits >> 14) & 0x3FFFu) + 1u);
        }
        return true;
      }
      if (std::memcmp(fcc, "VP8X", 4) == 0) {
        if (chunk_size < 10 || total_size < 30 || dec_head.size() < 30) {
          out_err = "Truncated WebP VP8X chunk";
          return false;
        }
        const std::uint32_t wm1 = static_cast<std::uint32_t>(dec_head[24]) |
                                  (static_cast<std::uint32_t>(dec_head[25]) << 8) |
                                  (static_cast<std::uint32_t>(dec_head[26]) << 16);
        const std::uint32_t hm1 = static_cast<std::uint32_t>(dec_head[27]) |
                                  (static_cast<std::uint32_t>(dec_head[28]) << 8) |
                                  (static_cast<std::uint32_t>(dec_head[29]) << 16);
        out_w = static_cast<std::int64_t>(wm1) + 1;
        out_h = static_cast<std::int64_t>(hm1) + 1;
        return true;
      }
      out_err = "Unrecognized WebP primary chunk FourCC";
      return false;
    }

    case ImageFormat::Bmp: {
      if (total_size < 26 || dec_head.size() < 26) {
        out_err = "Truncated BMP header";
        return false;
      }
      if (dec_head[0] != 'B' || dec_head[1] != 'M' ||
          dec_head[6] != 0 || dec_head[7] != 0 || dec_head[8] != 0 || dec_head[9] != 0) {
        out_err = "Invalid BMP file header";
        return false;
      }
      const std::uint32_t bf_size = read_le32(dec_head.data() + 2);
      const std::uint32_t bf_off = read_le32(dec_head.data() + 10);
      const std::uint32_t bi_size = read_le32(dec_head.data() + 14);
      if (static_cast<std::uint64_t>(bf_size) != total_size ||
          bf_off < 14u + bi_size || static_cast<std::uint64_t>(bf_off) > total_size) {
        out_err = "BMP size or pixel offset mismatch / truncated";
        return false;
      }
      if (bi_size == 12u) {
        const std::uint16_t w = read_le16(dec_head.data() + 18);
        const std::uint16_t h = read_le16(dec_head.data() + 20);
        if (w == 0 || h == 0) { out_err = "Zero BMP CORE dimension"; return false; }
        out_w = w;
        out_h = h;
        return true;
      }
      if (bi_size == 40u || bi_size == 52u || bi_size == 56u ||
          bi_size == 108u || bi_size == 124u) {
        if (total_size < 14ULL + bi_size || dec_head.size() < 54) {
          out_err = "Truncated BMP DIB header";
          return false;
        }
        // BITMAPINFOHEADER and its extensions share these fields. biSizeImage
        // may be zero for uncompressed data, but cannot extend past EOF.
        const auto image_size = read_le32(dec_head.data() + 34);
        const auto colors_used = read_le32(dec_head.data() + 46);
        if (read_le16(dec_head.data() + 26) != 1 ||
            image_size > total_size - bf_off ||
            14ULL + bi_size + 4ULL * colors_used > bf_off) {
          out_err = "Invalid BMP planes, pixel data size or color table bounds";
          return false;
        }
        const auto w = static_cast<std::int32_t>(read_le32(dec_head.data() + 18));
        const auto h = static_cast<std::int32_t>(read_le32(dec_head.data() + 22));
        if (w <= 0 || h == 0 || h == INT32_MIN) {
          out_err = "Invalid BMP DIB dimension";
          return false;
        }
        out_w = static_cast<std::int64_t>(w);
        out_h = static_cast<std::int64_t>(h < 0 ? -h : h);
        return true;
      }
      out_err = "Unsupported BMP DIB header size";
      return false;
    }

    case ImageFormat::None:
      break;
  }
  out_err = "Unrecognized image format";
  return false;
}

constexpr std::size_t kDatHeader = 15;
constexpr std::size_t kDatMaxPrefix = 1024 * 1024;
constexpr std::size_t kDatMaxFile = 64 * 1024 * 1024;

bool is_v1_dat(Span<const std::uint8_t> head) noexcept {
  constexpr std::uint8_t magic[] = {7, 8, 'V', '1', 8, 7};
  return head.size() >= sizeof(magic) && std::memcmp(head.data(), magic, sizeof(magic)) == 0;
}

bool is_v2_dat(Span<const std::uint8_t> head) noexcept {
  constexpr std::uint8_t magic[] = {7, 8, 'V', '2', 8, 7};
  return head.size() >= sizeof(magic) && std::memcmp(head.data(), magic, sizeof(magic)) == 0;
}

// Include an optional full padding block and at least one plaintext block.
// If the trailer would overlap the encrypted region this reads through EOF.
std::size_t dat_probe_size(Span<const std::uint8_t> head, std::uint64_t size) {
  if (head.size() < kDatHeader || head.size() > size || size > kDatMaxFile ||
      (is_v1_dat(head) && read_le32(head.data() + 10) != 0)) return 0;
  const auto prefix = read_le32(head.data() + 6);
  if (prefix == 0 || prefix > kDatMaxPrefix || prefix > size - kDatHeader) return 0;
  return std::min<std::size_t>(static_cast<std::size_t>(size), kDatHeader + prefix + 32);
}

DatDecodeResult decode_aes_dat(Span<const std::uint8_t> head,
                               Span<const std::uint8_t> tail, std::uint64_t size,
                               const ImageKey* key) {
  DatDecodeResult result;
  auto& probe = result.probe;
  probe.state = "decode_failed";
  probe.detail = "Invalid or oversized AES image";
  if (head.size() < kDatHeader || head.size() > size || size > kDatMaxFile) return result;
  const std::size_t prefix = read_le32(head.data() + 6);
  const std::size_t suffix = read_le32(head.data() + 10);
  if (prefix == 0 || prefix > kDatMaxPrefix || suffix > size - kDatHeader) return result;
  const std::size_t aligned = (prefix + 15) / 16 * 16;
  if (aligned > size - kDatHeader - suffix) return result;
  if (suffix != 0 && (!key || !key->has_xor)) {
    probe.state = "key_missing";
    probe.detail = "Image requires an XOR tail key";
    return result;
  }
  const auto required = dat_probe_size(head, size);
  if (required == 0 || head.size() < required) return result;

  // For block-aligned inputs the next block may instead be plaintext.
  // Decrypt it for the padding check only, retaining the original on mismatch.
  const auto payload = head.subspan(kDatHeader);
  const bool optional_block = prefix == aligned && payload.size() - aligned >= 16 &&
                              size - kDatHeader - suffix - aligned >= 16;
  if (key) {
    probe.state = "key_missing";
    probe.detail = "Image key did not match";
  }
  const std::size_t count = aligned + (optional_block ? 16 : 0);
  static constexpr unsigned char fixed_key[] = "cfcd208495d565ef";
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
      EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
  std::vector<std::uint8_t> plain(payload.size() + 16);
  int written = 0;
  int final_len = 0;
  if (!ctx || EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_ecb(), nullptr,
                                 key ? key->aes.data() : fixed_key, nullptr) != 1 ||
      EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1 ||
      EVP_DecryptUpdate(ctx.get(), plain.data(), &written, payload.data(), static_cast<int>(count)) != 1 ||
      written != static_cast<int>(count) ||
      EVP_DecryptFinal_ex(ctx.get(), plain.data() + written, &final_len) != 1 || final_len != 0) {
    return result;
  }
  std::size_t consumed = aligned;
  if (count > prefix) {
    const auto pad = static_cast<std::uint8_t>(count - prefix);
    const bool padded = std::all_of(plain.data() + prefix, plain.data() + count,
                                    [pad](std::uint8_t b) { return b == pad; });
    if (padded) consumed = count;
    else if (!optional_block) return result;
  }
  std::copy(payload.begin() + consumed, payload.end(), plain.data() + prefix);
  plain.resize(prefix + (payload.size() - consumed));

  // The bounded head and tail can overlap. Apply the suffix only to the
  // intersecting bytes of each independent sample, never to the source bytes.
  std::vector<std::uint8_t> decoded_tail;
  if (suffix != 0) {
    const auto start = size - suffix;
    if (head.size() > start) {
      const auto overlap = static_cast<std::size_t>(head.size() - start);
      for (std::size_t i = plain.size() - overlap; i < plain.size(); ++i)
        plain[i] ^= key->xor_byte;
    }
    if (head.size() != size) {
      decoded_tail.assign(tail.begin(), tail.end());
      for (std::size_t i = tail.size() - std::min(tail.size(), suffix); i < tail.size(); ++i)
        decoded_tail[i] ^= key->xor_byte;
      tail = decoded_tail;
    }
  }
  ImageFormat fmt = ImageFormat::None;
  std::uint8_t mask = 0;
  if (!detect_xor_image_magic(plain, fmt, mask) || mask != 0) return result;
  if (head.size() == size) tail = plain;
  probe.detail.clear();
  if (!validate_decoded_image_structure(fmt, plain, tail, size - kDatHeader - consumed + prefix,
                                        probe.width, probe.height, probe.detail)) {
    if (!suffix) probe.state = "decode_failed";
    return result;
  }
  probe.mime = image_format_mime(fmt);
  probe.state = "available";
  result.bytes = std::move(plain);
  return result;
}

}  // namespace

DatImageProbe inspect_dat_image(
    Span<const std::uint8_t> head,
    Span<const std::uint8_t> tail,
    std::uint64_t total_size,
    const MediaProfile& profile, const ImageKey* image_key) {
  DatImageProbe res;
  if (total_size == 0 || head.empty()) {
    res.state = "decode_failed";
    res.detail = "Empty image or .dat file";
    return res;
  }

  // Check encrypted containers before the legacy single-byte format.
  if (is_v1_dat(head)) return decode_aes_dat(head, tail, total_size, nullptr).probe;
  if (image_key && is_v2_dat(head)) return decode_aes_dat(head, tail, total_size, image_key).probe;
  if (is_v4_aes_dat_header(head, profile)) {
    res.state = "key_missing";
    res.detail = "Encrypted .dat header requires an independent image key";
    return res;
  }

  // 2) Detect plaintext (xor_key == 0) or single-byte XOR image magic.
  ImageFormat fmt = ImageFormat::None;
  std::uint8_t xor_key = 0;
  if (!detect_xor_image_magic(head, fmt, xor_key)) {
    res.state = "unsupported";
    res.detail = "Unrecognized image or .dat header";
    return res;
  }

  res.mime = image_format_mime(fmt);
  res.xor_key = xor_key;
  res.needs_xor = (xor_key != 0);

  std::vector<std::uint8_t> dec_head(head.begin(), head.end());
  std::vector<std::uint8_t> dec_tail;
  if (xor_key != 0) {
    for (auto& b : dec_head) b ^= xor_key;
  }
  Span<const std::uint8_t> tail_span;
  if (total_size == head.size()) {
    tail_span = Span<const std::uint8_t>(dec_head);
  } else {
    dec_tail.assign(tail.begin(), tail.end());
    if (xor_key != 0) {
      for (auto& b : dec_tail) b ^= xor_key;
    }
    tail_span = Span<const std::uint8_t>(dec_tail);
  }

  if (!validate_decoded_image_structure(
          fmt, dec_head, tail_span, total_size, res.width, res.height, res.detail)) {
    res.state = "decode_failed";
    return res;
  }

  res.state = "available";
  return res;
}

DatDecodeResult decode_dat_image(
    Span<const std::uint8_t> raw_bytes,
    const MediaProfile& profile, const ImageKey* image_key) {
  if (is_v1_dat(raw_bytes) || (image_key && is_v2_dat(raw_bytes)))
    return decode_aes_dat(raw_bytes, raw_bytes, raw_bytes.size(),
                          is_v2_dat(raw_bytes) ? image_key : nullptr);
  DatDecodeResult out;
  out.probe = inspect_dat_image(raw_bytes, raw_bytes, raw_bytes.size(), profile);
  if (out.probe.state != "available") {
    return out;
  }
  out.bytes.assign(raw_bytes.begin(), raw_bytes.end());
  if (out.probe.needs_xor) {
    const std::uint8_t k = out.probe.xor_key;
    for (auto& b : out.bytes) {
      b ^= k;
    }
  }
  return out;
}

DatDecodeResult decode_dat_image_with_xor(
    Span<const std::uint8_t> raw_bytes,
    std::uint8_t xor_key) {
  DatDecodeResult out;
  if (raw_bytes.empty()) {
    out.probe.state = "decode_failed";
    out.probe.detail = "Empty .dat buffer";
    return out;
  }
  out.bytes.resize(raw_bytes.size());
  for (std::size_t i = 0; i < raw_bytes.size(); ++i) {
    out.bytes[i] = static_cast<std::uint8_t>(raw_bytes[i] ^ xor_key);
  }
  ImageFormat fmt = ImageFormat::None;
  std::uint8_t second_xor = 0;
  if (!detect_xor_image_magic(out.bytes, fmt, second_xor) || second_xor != 0) {
    out.bytes.clear();
    out.probe.state = "decode_failed";
    out.probe.detail = "Decoded header does not match any supported image magic";
    return out;
  }
  out.probe.mime = image_format_mime(fmt);
  out.probe.xor_key = xor_key;
  out.probe.needs_xor = (xor_key != 0);
  if (!validate_decoded_image_structure(
          fmt, out.bytes, out.bytes, out.bytes.size(),
          out.probe.width, out.probe.height, out.probe.detail)) {
    out.bytes.clear();
    out.probe.state = "decode_failed";
    return out;
  }
  out.probe.state = "available";
  return out;
}

// --- Voice SILK / AMR Header Detection & Optional ffmpeg Subprocess Transcoding ---

VoiceProbeResult probe_voice_header(
    Span<const std::uint8_t> head,
    const MediaProfile& profile) {
  VoiceProbeResult out;
  if (head.empty()) return out;

  for (const auto& m : profile.silk_magics) {
    if (!m.empty() && head.size() >= m.size() &&
        std::memcmp(head.data(), m.data(), m.size()) == 0) {
      out.recognized = true;
      out.is_silk = true;
      out.has_wechat_stx_prefix = (head[0] == 0x02u);
      out.mime = "audio/silk";
      return out;
    }
  }
  for (const auto& m : profile.amr_magics) {
    if (!m.empty() && head.size() >= m.size() &&
        std::memcmp(head.data(), m.data(), m.size()) == 0) {
      out.recognized = true;
      out.is_amr = true;
      out.has_wechat_stx_prefix = (head[0] == 0x02u);
      out.mime = "audio/amr";
      return out;
    }
  }
  if (head.size() >= 4 && std::memcmp(head.data(), "OggS", 4) == 0) {
    out.recognized = true;
    out.mime = "audio/ogg";
    return out;
  }
  if (head.size() >= 12 && std::memcmp(head.data(), "RIFF", 4) == 0 &&
      std::memcmp(head.data() + 8, "WAVE", 4) == 0) {
    out.recognized = true;
    out.mime = "audio/wav";
    return out;
  }
  if ((head.size() >= 3 && std::memcmp(head.data(), "ID3", 3) == 0) ||
      (head.size() >= 2 && head[0] == 0xFFu && (head[1] & 0xE0u) == 0xE0u)) {
    out.recognized = true;
    out.mime = "audio/mpeg";
    return out;
  }
  return out;
}

namespace {

std::string resolve_ffmpeg_program() {
  if (get_env_utf8("WXDT_DISABLE_FFMPEG") == "1") {
    return {};
  }
  const std::string custom = get_env_utf8("WXDT_FFMPEG_PATH");
  if (!custom.empty()) {
    return custom;
  }
  return "ffmpeg";
}

Result<int> run_subprocess_with_timeout(
    const std::string& program,
    const std::vector<std::string>& args,
    std::chrono::milliseconds timeout) {
  if (program.empty()) {
    return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Program disabled or empty"};
  }
#ifdef _WIN32
  auto quote_win_arg = [](std::wstring_view arg) -> std::wstring {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring_view::npos) {
      return std::wstring(arg);
    }
    std::wstring out = L"\"";
    for (std::size_t i = 0; i < arg.size(); ++i) {
      std::size_t bs = 0;
      while (i < arg.size() && arg[i] == L'\\') {
        ++bs;
        ++i;
      }
      if (i == arg.size()) {
        out.append(bs * 2, L'\\');
        break;
      } else if (arg[i] == L'"') {
        out.append(bs * 2 + 1, L'\\');
        out.push_back(L'"');
      } else {
        out.append(bs, L'\\');
        out.push_back(arg[i]);
      }
    }
    out.push_back(L'"');
    return out;
  };

  std::wstring cmdline = quote_win_arg(utf8_to_path(program).wstring());
  for (const auto& a : args) {
    cmdline.push_back(L' ');
    cmdline.append(quote_win_arg(utf8_to_path(a).wstring()));
  }
  std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
  mutable_cmd.push_back(L'\0');

  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  if (hNul != INVALID_HANDLE_VALUE) {
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hNul;
    si.hStdOutput = hNul;
    si.hStdError = hNul;
  }
  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(
      nullptr,
      mutable_cmd.data(),
      nullptr,
      nullptr,
      hNul != INVALID_HANDLE_VALUE ? TRUE : FALSE,
      CREATE_NO_WINDOW,
      nullptr,
      nullptr,
      &si,
      &pi);
  if (hNul != INVALID_HANDLE_VALUE) {
    CloseHandle(hNul);
  }
  if (!ok) {
    return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "CreateProcessW failed for ffmpeg"};
  }

  const DWORD wait_ms = timeout.count() <= 0
                            ? 1u
                            : static_cast<DWORD>(std::min<long long>(timeout.count(), 300000LL));
  const DWORD wr = WaitForSingleObject(pi.hProcess, wait_ms);
  if (wr == WAIT_TIMEOUT) {
    (void)TerminateProcess(pi.hProcess, 1);
    (void)WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return Error{ErrorLayer::Service, ErrorCode::IoError, "ffmpeg subprocess timed out"};
  }
  DWORD exit_code = 1;
  (void)GetExitCodeProcess(pi.hProcess, &exit_code);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return static_cast<int>(exit_code);
#else
  int pipefd[2]{-1, -1};
  if (::pipe(pipefd) != 0) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "pipe failed"};
  }
  (void)::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
  (void)::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

  const pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "fork failed"};
  }
  if (pid == 0) {
    ::close(pipefd[0]);
    const int devnull = ::open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      (void)::dup2(devnull, STDIN_FILENO);
      (void)::dup2(devnull, STDOUT_FILENO);
      (void)::dup2(devnull, STDERR_FILENO);
      if (devnull > 2) ::close(devnull);
    }
    std::vector<std::string> argv_storage;
    argv_storage.reserve(args.size() + 1);
    argv_storage.push_back(program);
    for (const auto& a : args) argv_storage.push_back(a);
    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size() + 1);
    for (auto& s : argv_storage) argv_ptrs.push_back(s.data());
    argv_ptrs.push_back(nullptr);

    ::execvp(program.c_str(), argv_ptrs.data());
    const int err = errno;
    while (::write(pipefd[1], &err, sizeof(err)) < 0 && errno == EINTR) {}
    ::_exit(127);
  }

  ::close(pipefd[1]);
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  bool exec_failed = false;
  int exec_errno = 0;

  // Wait for pipefd[0] EOF (either exec succeeded via CLOEXEC, or child exited/wrote errno).
  while (true) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;
    const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    pollfd pfd{pipefd[0], POLLIN, 0};
    const int pr = ::poll(&pfd, 1, static_cast<int>(std::min<long long>(rem_ms, 100LL)));
    if (pr > 0) {
      const ssize_t n = ::read(pipefd[0], &exec_errno, sizeof(exec_errno));
      if (n == static_cast<ssize_t>(sizeof(exec_errno))) {
        exec_failed = true;
      }
      break;
    }
  }
  ::close(pipefd[0]);

  int status = 0;
  while (true) {
    const pid_t wr = ::waitpid(pid, &status, WNOHANG);
    if (wr == pid) break;
    if (wr < 0 && errno != EINTR) {
      return Error{ErrorLayer::Platform, ErrorCode::IoError, "waitpid failed"};
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      (void)::kill(pid, SIGKILL);
      (void)::waitpid(pid, &status, 0);
      return Error{ErrorLayer::Service, ErrorCode::IoError, "ffmpeg subprocess timed out"};
    }
    pollfd dummy{-1, 0, 0};
    (void)::poll(&dummy, 0, 10);
  }

  if (exec_failed) {
    return Error{ErrorLayer::Platform, ErrorCode::FileNotFound,
                 "Cannot execute ffmpeg (" + std::string(std::strerror(exec_errno)) + ")"};
  }
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  return Error{ErrorLayer::Service, ErrorCode::IoError, "ffmpeg terminated abnormally"};
#endif
}

}  // namespace

bool is_ffmpeg_available() {
  const std::string prog = resolve_ffmpeg_program();
  if (prog.empty()) return false;
  auto rc = run_subprocess_with_timeout(prog, {"-version"}, std::chrono::milliseconds(3000));
  return rc.ok() && rc.value() == 0;
}

Result<std::vector<std::uint8_t>> transcode_voice_ffmpeg(
    const fs::path& input_file,
    VoiceTranscodeFormat target_format,
    const fs::path& private_temp_parent,
    std::chrono::milliseconds timeout) {
  const std::string prog = resolve_ffmpeg_program();
  if (prog.empty()) {
    return Error{ErrorLayer::Service, ErrorCode::UnsupportedFormat,
                 "ffmpeg is disabled or unavailable"};
  }

  auto raw_res = read_shared_file_all(input_file);
  if (!raw_res.ok()) return raw_res.error();
  const auto& raw = raw_res.value();
  if (raw.empty()) {
    return Error{ErrorLayer::Service, ErrorCode::UnsupportedFormat, "Empty voice file"};
  }

  const VoiceProbeResult vp = probe_voice_header(raw);
  if (!vp.recognized) {
    return Error{ErrorLayer::Service, ErrorCode::UnsupportedFormat, "Unrecognized voice header"};
  }
  Span<const std::uint8_t> staged_input(raw);
  if (vp.has_wechat_stx_prefix && raw.size() > 1) {
    staged_input = staged_input.subspan(1);
  }

  auto stage_res = private_staging_dir(private_temp_parent);
  if (!stage_res.ok()) return stage_res.error();
  struct TempCleaner {
    fs::path dir;
    ~TempCleaner() {
      std::error_code ec;
      if (!dir.empty()) fs::remove_all(dir, ec);
    }
  } cleaner{stage_res.value()};

  const fs::path in_tmp = cleaner.dir / "in.audio";
  const fs::path out_tmp =
      cleaner.dir / (target_format == VoiceTranscodeFormat::OggOpus ? "out.ogg" : "out.wav");

  if (auto w = write_private_file_atomic(in_tmp, staged_input); !w.ok()) {
    return w.error();
  }

  // Do not let the input select a playlist demuxer or open network protocols.
  const std::vector<std::string> input_args = {
      "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
      "-protocol_whitelist", "file", "-format_whitelist", "silk,amr,amrnb,amrwb,ogg,wav,mp3",
      "-i", path_to_utf8(in_tmp)};
  auto args = input_args;
  if (target_format == VoiceTranscodeFormat::OggOpus) {
    args.insert(args.end(), {"-vn", "-c:a", "libopus", "-b:a", "24k", "-f", "ogg",
                             path_to_utf8(out_tmp)});
  } else {
    args.insert(args.end(), {"-vn", "-c:a", "pcm_s16le", "-ar", "24000", "-ac", "1", "-f", "wav",
                             path_to_utf8(out_tmp)});
  }

  auto rc = run_subprocess_with_timeout(prog, args, timeout);
  if (target_format == VoiceTranscodeFormat::OggOpus && (!rc.ok() || rc.value() != 0)) {
    // Fallback if ffmpeg was built with native `opus` encoder instead of `libopus`.
    if (rc.ok()) {
      auto fallback_args = input_args;
      fallback_args.insert(fallback_args.end(), {
          "-vn", "-c:a", "opus", "-strict", "-2", "-f", "ogg", path_to_utf8(out_tmp)});
      rc = run_subprocess_with_timeout(prog, fallback_args, timeout);
    }
  }

  if (!rc.ok() || rc.value() != 0) {
    return Error{ErrorLayer::Service, ErrorCode::UnsupportedFormat,
                 "ffmpeg voice transcoding unavailable or codec unsupported"};
  }

  if (auto p = ensure_private_file_permissions(out_tmp); !p.ok()) {
    return p.error();
  }
  auto out_bytes = read_shared_file_all(out_tmp);
  if (!out_bytes.ok() || out_bytes.value().empty()) {
    return Error{ErrorLayer::Service, ErrorCode::UnsupportedFormat,
                 "ffmpeg produced empty transcoded output"};
  }
  return out_bytes.value();
}

// --- Minimal Bounds-Checked ISOBMFF / MP4 Box Parser ---

namespace {

struct BoxHeader {
  bool valid = false;
  std::uint32_t type = 0;
  std::size_t header_len = 0;
  std::uint64_t box_size = 0;
};

constexpr std::uint32_t fourcc(char a, char b, char c, char d) noexcept {
  return (static_cast<std::uint32_t>(static_cast<unsigned char>(a)) << 24) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(b)) << 16) |
         (static_cast<std::uint32_t>(static_cast<unsigned char>(c)) << 8) |
         static_cast<std::uint32_t>(static_cast<unsigned char>(d));
}

BoxHeader decode_box_header(Span<const std::uint8_t> rem, std::uint64_t remaining_total) noexcept {
  BoxHeader h;
  if (rem.size() < 8 || remaining_total < 8) return h;
  const std::uint32_t sz32 = read_be32(rem.data());
  h.type = read_be32(rem.data() + 4);
  if (sz32 == 1) {
    if (rem.size() < 16 || remaining_total < 16) return h;
    const std::uint64_t sz64 = read_be64(rem.data() + 8);
    if (sz64 < 16 || sz64 > remaining_total) return h;
    h.header_len = 16;
    h.box_size = sz64;
    h.valid = true;
    return h;
  }
  if (sz32 == 0) {
    h.header_len = 8;
    h.box_size = remaining_total;
    h.valid = true;
    return h;
  }
  if (sz32 < 8 || static_cast<std::uint64_t>(sz32) > remaining_total) {
    return h;
  }
  h.header_len = 8;
  h.box_size = sz32;
  h.valid = true;
  return h;
}

void parse_mvhd_payload(Span<const std::uint8_t> payload, Mp4ProbeResult& out) noexcept {
  if (payload.size() < 20) return;
  const std::uint8_t version = payload[0];
  std::uint32_t timescale = 0;
  std::uint64_t duration = 0;
  if (version == 0) {
    timescale = read_be32(payload.data() + 12);
    duration = read_be32(payload.data() + 16);
    if (duration == 0xFFFFFFFFULL) return;
  } else if (version == 1) {
    if (payload.size() < 32) return;
    timescale = read_be32(payload.data() + 20);
    duration = read_be64(payload.data() + 24);
    if (duration == 0xFFFFFFFFFFFFFFFFULL) return;
  } else {
    return;
  }
  if (timescale == 0) return;
  const std::uint64_t whole_sec = duration / timescale;
  const std::uint64_t rem = duration % timescale;
  if (whole_sec > static_cast<std::uint64_t>(INT64_MAX / 1000)) return;
  const std::uint64_t ms = whole_sec * 1000ULL + (rem * 1000ULL) / timescale;
  out.duration_ms = static_cast<std::int64_t>(ms);
}

void parse_tkhd_payload(Span<const std::uint8_t> payload, Mp4ProbeResult& out) noexcept {
  if (payload.size() < 84) return;
  const std::uint8_t version = payload[0];
  std::size_t matrix_off = 0;
  std::size_t dim_off = 0;
  if (version == 0) {
    matrix_off = 40;
    dim_off = 76;
  } else if (version == 1) {
    if (payload.size() < 96) return;
    matrix_off = 52;
    dim_off = 88;
  } else {
    return;
  }
  const std::uint32_t w_fp = read_be32(payload.data() + dim_off);
  const std::uint32_t h_fp = read_be32(payload.data() + dim_off + 4);
  std::uint32_t w = w_fp >> 16;
  std::uint32_t h = h_fp >> 16;
  if (w == 0 || h == 0) return;

  // Check 2x2 rotation matrix [a b; c d] for 90 / 270 degree rotation.
  const std::uint32_t mat_a = read_be32(payload.data() + matrix_off);
  const std::uint32_t mat_b = read_be32(payload.data() + matrix_off + 4);
  const std::uint32_t mat_c = read_be32(payload.data() + matrix_off + 12);
  const std::uint32_t mat_d = read_be32(payload.data() + matrix_off + 16);
  if (mat_a == 0 && mat_d == 0 && mat_b != 0 && mat_c != 0) {
    std::swap(w, h);
  }

  if (!out.width.has_value() ||
      (static_cast<std::int64_t>(w) * static_cast<std::int64_t>(h) >
       (*out.width) * (*out.height))) {
    out.width = static_cast<std::int64_t>(w);
    out.height = static_cast<std::int64_t>(h);
  }
}

void walk_mp4_container(
    Span<const std::uint8_t> buf,
    int depth,
    std::size_t& boxes_visited,
    Mp4ProbeResult& out) noexcept {
  if (depth > 6) return;
  std::size_t offset = 0;
  while (offset + 8 <= buf.size() && boxes_visited < 2048) {
    ++boxes_visited;
    const std::size_t rem_len = buf.size() - offset;
    const Span<const std::uint8_t> rem = buf.subspan(offset);
    // Peek raw size before full bounds check so truncated trailing mdat doesn't reject earlier ftyp/moov,
    // while malformed sizes (<8) terminate cleanly without OOB.
    const std::uint32_t sz32 = read_be32(rem.data());
    const std::uint32_t type = read_be32(rem.data() + 4);

    std::size_t hdr_len = 8;
    std::uint64_t box_sz = sz32;
    if (sz32 == 1) {
      if (rem_len < 16) break;
      hdr_len = 16;
      box_sz = read_be64(rem.data() + 8);
      if (box_sz < 16) break;
    } else if (sz32 == 0) {
      box_sz = rem_len;
    } else if (sz32 < 8) {
      break;
    }

    if (depth == 0 && (type == fourcc('f', 't', 'y', 'p') ||
                       type == fourcc('m', 'o', 'o', 'v') ||
                       type == fourcc('s', 't', 'y', 'p'))) {
      out.is_mp4 = true;
      if (out.mime.empty()) {
        out.mime = "video/mp4";
      }
    }

    if (box_sz > rem_len) {
      // Box extends beyond available buffer: if it's a container (`moov`/`trak`),
      // we can still safely inspect the truncated slice that IS within `rem`, else stop!
      if (type == fourcc('m', 'o', 'o', 'v') || type == fourcc('t', 'r', 'a', 'k')) {
        if (rem_len > hdr_len) {
          walk_mp4_container(rem.subspan(hdr_len), depth + 1, boxes_visited, out);
        }
      }
      break;
    }

    const auto cur_sz = static_cast<std::size_t>(box_sz);
    const Span<const std::uint8_t> payload = rem.subspan(hdr_len, cur_sz - hdr_len);
    if (type == fourcc('m', 'o', 'o', 'v') || type == fourcc('t', 'r', 'a', 'k')) {
      walk_mp4_container(payload, depth + 1, boxes_visited, out);
    } else if (type == fourcc('m', 'v', 'h', 'd')) {
      out.is_mp4 = true;
      if (out.mime.empty()) out.mime = "video/mp4";
      parse_mvhd_payload(payload, out);
    } else if (type == fourcc('t', 'k', 'h', 'd')) {
      parse_tkhd_payload(payload, out);
    }

    offset += cur_sz;
  }
}

}  // namespace

Mp4ProbeResult parse_mp4_boxes(Span<const std::uint8_t> data) noexcept {
  Mp4ProbeResult out;
  std::size_t visited = 0;
  walk_mp4_container(data, 0, visited, out);
  return out;
}

Mp4ProbeResult probe_mp4_file(
    const fs::path& safe_file_path,
    std::uint64_t file_size) {
  Mp4ProbeResult out;
  if (file_size < 8) return out;

  constexpr std::size_t kMaxMoovRead = 512 * 1024;
  std::uint64_t offset = 0;
  for (int hop = 0; hop < 64 && offset + 8 <= file_size; ++hop) {
    auto hdr_res = read_shared_file_range(safe_file_path, offset, 16);
    if (!hdr_res.ok() || hdr_res.value().size() < 8) break;
    const std::uint64_t rem_file = file_size - offset;
    const BoxHeader bh = decode_box_header(hdr_res.value(), rem_file);
    if (!bh.valid) break;

    if (bh.type == fourcc('f', 't', 'y', 'p') || bh.type == fourcc('s', 't', 'y', 'p')) {
      out.is_mp4 = true;
      if (out.mime.empty()) out.mime = "video/mp4";
    } else if (bh.type == fourcc('m', 'o', 'o', 'v')) {
      out.is_mp4 = true;
      if (out.mime.empty()) out.mime = "video/mp4";
      const auto read_len =
          static_cast<std::size_t>(std::min<std::uint64_t>(bh.box_size, kMaxMoovRead));
      auto moov_bytes = read_shared_file_range(safe_file_path, offset, read_len);
      if (moov_bytes.ok() && !moov_bytes.value().empty()) {
        std::size_t visited = 0;
        walk_mp4_container(moov_bytes.value(), 0, visited, out);
      }
      break;
    }

    offset += bh.box_size;
  }
  return out;
}

std::string compute_media_content_hash(
    std::uint64_t total_size,
    Span<const std::uint8_t> head,
    Span<const std::uint8_t> tail) {
  MediaSha256 h;
  if (total_size <= head.size()) {
    h.update_str("wxdt.media_hash.v1:full");
    h.update_u64(total_size);
    h.update_bytes(head.data(), head.size());
  } else {
    h.update_str("wxdt.media_hash.v1:fast");
    h.update_u64(total_size);
    h.update_u64(head.size());
    h.update_bytes(head.data(), head.size());
    h.update_u64(tail.size());
    h.update_bytes(tail.data(), tail.size());
  }
  return h.finish_hex(32);
}

std::string base64_encode(Span<const std::uint8_t> data) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= data.size()) {
    const std::uint32_t n = (static_cast<std::uint32_t>(data[i]) << 16) |
                            (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                            static_cast<std::uint32_t>(data[i + 2]);
    out.push_back(kTable[(n >> 18) & 0x3Fu]);
    out.push_back(kTable[(n >> 12) & 0x3Fu]);
    out.push_back(kTable[(n >> 6) & 0x3Fu]);
    out.push_back(kTable[n & 0x3Fu]);
    i += 3;
  }
  const std::size_t rem = data.size() - i;
  if (rem == 1) {
    const std::uint32_t n = static_cast<std::uint32_t>(data[i]) << 16;
    out.push_back(kTable[(n >> 18) & 0x3Fu]);
    out.push_back(kTable[(n >> 12) & 0x3Fu]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    const std::uint32_t n = (static_cast<std::uint32_t>(data[i]) << 16) |
                            (static_cast<std::uint32_t>(data[i + 1]) << 8);
    out.push_back(kTable[(n >> 18) & 0x3Fu]);
    out.push_back(kTable[(n >> 12) & 0x3Fu]);
    out.push_back(kTable[(n >> 6) & 0x3Fu]);
    out.push_back('=');
  }
  return out;
}

// --- AccountMediaResolver ---

AccountMediaResolver::AccountMediaResolver(
    fs::path account_root,
    const MediaProfile& profile, std::optional<ImageKey> image_key)
    : account_root_(std::move(account_root)), profile_(profile), image_key_(std::move(image_key)) {}

void AccountMediaResolver::ensure_dir_index_built() {
  if (dir_index_built_) return;
  dir_index_built_ = true;

  std::set<std::string> unique_roots;
  for (const auto& [kind, dirs] : profile_.candidate_dirs_by_kind) {
    (void)kind;
    for (const auto& d : dirs) unique_roots.insert(d);
  }

  std::size_t entries_seen = 0;
  std::error_code ec;
  const fs::path canon_acct = fs::canonical(account_root_, ec);
  if (ec) return;

  auto safe_directory = [](const fs::path& path) {
#ifdef _WIN32
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
#else
    std::error_code err;
    return fs::is_directory(fs::symlink_status(path, err));
#endif
  };
  for (const auto& rel_root : unique_roots) {
    if (entries_seen >= profile_.max_dir_scan_entries) break;
    // The iterator's no-follow policy does not cover ancestors of its start path.
    auto norm_root = normalize_relative_media_path(rel_root);
    if (!norm_root) continue;
    fs::path root_dir = canon_acct;
    for (const auto& part : utf8_to_path(norm_root.value())) {
      root_dir /= part;
      if (!safe_directory(root_dir)) {
        root_dir.clear();
        break;
      }
    }
    if (root_dir.empty()) continue;

    // Non-symlink-following bounded recursive scan.
    std::error_code dec;
    const auto opts = fs::directory_options::skip_permission_denied;
    for (fs::recursive_directory_iterator it(root_dir, opts, dec), end;
         !dec && it != end && entries_seen < profile_.max_dir_scan_entries;
         it.increment(dec)) {
      ++entries_seen;
      std::error_code st_ec;
      const fs::file_status st = it->symlink_status(st_ec);
      if (st_ec || fs::is_symlink(st)) {
        if (it.depth() >= 0) it.disable_recursion_pending();
        continue;
      }
      if (fs::is_directory(st)) {
        if (static_cast<std::size_t>(it.depth()) + 1 >= profile_.max_dir_scan_depth ||
            !safe_directory(it->path())) {
          it.disable_recursion_pending();
        }
        continue;
      }
      if (!fs::is_regular_file(st)) continue;

      const fs::path rel = it->path().lexically_relative(canon_acct);
      std::string rel_utf8 = path_to_utf8(rel);
      std::replace(rel_utf8.begin(), rel_utf8.end(), '\\', '/');
      auto norm = normalize_relative_media_path(rel_utf8);
      if (!norm.ok()) continue;

      const std::string fname_low = ascii_lower(path_to_utf8(it->path().filename()));
      filename_index_[fname_low].push_back(norm.value());
    }
  }

  for (auto& [k, vec] : filename_index_) {
    (void)k;
    std::sort(vec.begin(), vec.end());
  }
}

namespace {

std::string strip_known_ext(std::string_view name) {
  const std::size_t slash = name.find_last_of("/\\");
  std::string_view base = (slash == std::string_view::npos) ? name : name.substr(slash + 1);
  const std::string low = ascii_lower(base);
  for (std::string_view sfx : {"_h.dat", "_t.dat", "_thumb.dat", ".t.dat", "_s.dat"}) {
    if (ends_with(low, sfx) && base.size() > sfx.size()) {
      return std::string(base.substr(0, base.size() - sfx.size()));
    }
  }
  const std::size_t dot = base.rfind('.');
  if (dot != std::string_view::npos && dot > 0) {
    return std::string(base.substr(0, dot));
  }
  return std::string(base);
}

bool looks_like_thumbnail_name(std::string_view path_or_name, const MediaProfile& profile) {
  const std::size_t slash = path_or_name.find_last_of("/\\");
  const std::string base_low = ascii_lower(
      (slash == std::string_view::npos) ? path_or_name : path_or_name.substr(slash + 1));
  for (const auto& sfx : profile.thumbnail_suffixes) {
    if (ends_with(base_low, ascii_lower(sfx))) return true;
  }
  for (const auto& pfx : profile.thumbnail_prefixes) {
    if (starts_with(base_low, ascii_lower(pfx))) return true;
  }
  return false;
}

}  // namespace

std::optional<ResolvedMediaFile> AccountMediaResolver::find_candidate_file(
    const ExtractedMediaRef& ref,
    const std::vector<std::string>& tokens,
    std::string_view variant) {
  const bool is_thumbnail = variant == "thumbnail";
  const bool is_hd = variant == "hd";
  const auto& explicit_paths = is_thumbnail ? ref.thumb_paths : ref.orig_paths;
  const bool want_original = variant == "original" &&
      (ref.kind == "image" || ref.kind == "video" || ref.kind == "sticker");
  const auto dirs_it = profile_.candidate_dirs_by_kind.find(ref.kind);
  const std::vector<std::string> empty_dirs;
  const auto& cand_dirs =
      (dirs_it != profile_.candidate_dirs_by_kind.end()) ? dirs_it->second : empty_dirs;

  auto try_rel = [&](std::string_view rel) -> std::optional<ResolvedMediaFile> {
    auto r = resolve_account_media_path(account_root_, rel);
    if (r.ok()) return std::move(r.value());
    return std::nullopt;
  };
  auto try_path = [&](const std::string& rel) -> std::optional<ResolvedMediaFile> {
    if (auto hit = try_rel(rel)) return hit;
    for (const auto& dir : cand_dirs) {
      if (auto hit = try_rel(dir + "/" + rel)) return hit;
    }
    return std::nullopt;
  };

  auto wrong_variant = [&](std::string_view name) {
    return want_original && (looks_like_thumbnail_name(name, profile_) ||
           (ref.kind == "image" && ends_with(ascii_lower(name), profile_.image_hd_suffix)));
  };

  // 1) Explicit relative paths (first directly under account_root, then under candidate dirs).
  for (const auto& raw_p : explicit_paths) {
    auto norm = normalize_relative_media_path(raw_p);
    if (!norm.ok()) {
      // Traversal / forbidden syntax: never attempt under subdirectories!
      continue;
    }
    if (is_hd) {
      const auto slash = norm.value().rfind('/');
      const auto sibling = norm.value().substr(0, slash == std::string::npos ? 0 : slash + 1) +
                           strip_known_ext(norm.value()) + profile_.image_hd_suffix;
      if (auto hit = try_path(sibling)) return hit;
      continue;
    }
    if (wrong_variant(norm.value())) continue;
    if (auto hit = try_path(norm.value())) return hit;
  }

  // 2) Construct candidate basenames for tokens / stems / md5s.
  std::vector<std::string> candidate_names;
  auto add_name = [&](std::string s) {
    if (s.empty() || s.find('/') != std::string::npos || s.find('\\') != std::string::npos ||
        s == "." || s == "..") {
      return;
    }
    if (wrong_variant(s)) return;
    if (std::find(candidate_names.begin(), candidate_names.end(), s) == candidate_names.end()) {
      candidate_names.push_back(std::move(s));
    }
  };

  // Use original paths to derive siblings, never as a direct thumbnail fallback.
  if (is_thumbnail) {
    for (const auto& raw_p : ref.orig_paths) {
      auto norm = normalize_relative_media_path(raw_p);
      if (!norm.ok()) continue;
      if (looks_like_thumbnail_name(norm.value(), profile_)) {
        if (auto hit = try_path(norm.value())) return hit;
      }
      const std::size_t slash = norm.value().rfind('/');
      const std::string parent =
          (slash == std::string::npos) ? "" : norm.value().substr(0, slash + 1);
      const std::string stem = strip_known_ext(norm.value());
      if (stem.empty()) continue;
      for (const auto& sfx : profile_.thumbnail_suffixes) {
        if (auto hit = try_rel(parent + stem + sfx)) return hit;
        for (const auto& dir : cand_dirs) {
          if (auto hit = try_rel(dir + "/" + stem + sfx)) return hit;
        }
      }
      for (const auto& pfx : profile_.thumbnail_prefixes) {
        if (auto hit = try_rel(parent + pfx + stem)) return hit;
      }
    }
  }

  for (const auto& tok : tokens) {
    auto norm = normalize_relative_media_path(tok);
    if (!norm.ok()) continue;
    const std::string stem = strip_known_ext(norm.value());
    if (is_hd) {
      add_name(stem + profile_.image_hd_suffix);
    } else if (is_thumbnail) {
      for (const auto& sfx : profile_.thumbnail_suffixes) {
        add_name(stem + sfx);
      }
      for (const auto& pfx : profile_.thumbnail_prefixes) {
        add_name(pfx + norm.value());
        if (stem != norm.value()) add_name(pfx + stem);
      }
    } else {
      add_name(norm.value());
      const auto ext_it = profile_.original_exts_by_kind.find(ref.kind);
      if (ext_it != profile_.original_exts_by_kind.end()) {
        for (const auto& ext : ext_it->second) {
          add_name(stem + ext);
        }
      }
    }
  }

  // Try direct `<account_root>/<cand_dir>/<cand_name>` first (O(1) stat).
  for (const auto& dir : cand_dirs) {
    for (const auto& cname : candidate_names) {
      if (auto hit = try_rel(dir + "/" + cname)) return hit;
    }
  }

  // Try bounded subdirectory index (e.g. msg/attach/<conv_md5>/2026-12/Img/<md5>.dat).
  if (!candidate_names.empty()) {
    ensure_dir_index_built();
    for (const auto& cname : candidate_names) {
      auto it = filename_index_.find(ascii_lower(cname));
      if (it == filename_index_.end()) continue;
      for (const auto& rel_hit : it->second) {
        if (auto hit = try_rel(rel_hit)) return hit;
      }
    }
  }

  return std::nullopt;
}

MediaRecord AccountMediaResolver::probe_resolved_file(
    std::string_view account_id,
    std::string_view msg_uid,
    std::string_view conv_id,
    std::string_view kind,
    std::string_view variant,
    const ExtractedMediaRef& ref,
    const ResolvedMediaFile& file,
    const MediaRecord* prev_same_variant) {
  MediaRecord rec;
  rec.media_id = compute_media_id(account_id, msg_uid, kind, variant);
  rec.account_id = std::string(account_id);
  rec.msg_uid = std::string(msg_uid);
  rec.conv_id = std::string(conv_id);
  rec.kind = std::string(kind);
  rec.variant = std::string(variant);
  rec.local_path = file.normalized_rel_path;
  rec.ref_json = serialize_json(ref.to_json(), false);

  // Fast incremental stat shortcut: if path, size, and mtime_ns match previous record,
  // skip reading file header bytes altogether!
  auto st_res = stat_shared_file(file.full_path);
  if (!st_res.ok()) {
    rec.local_path.clear();
    rec.state = "missing";
    return rec;
  }
  const SharedFileStat fst = st_res.value();

  if (prev_same_variant != nullptr &&
      prev_same_variant->local_path == file.normalized_rel_path &&
      prev_same_variant->size == static_cast<std::int64_t>(fst.size) &&
      prev_same_variant->mtime_ns != 0 &&
      prev_same_variant->mtime_ns == fst.mtime_ns &&
      !prev_same_variant->content_hash.empty() &&
      (prev_same_variant->state != "key_missing" ||
       (!image_key_ && prev_same_variant->ref_json == rec.ref_json)) &&
      prev_same_variant->state != "missing" &&
      prev_same_variant->state != "thumbnail_only") {
    // Note: for voice, re-evaluate ffmpeg availability in case environment changed!
    if (kind != "voice") {
      MediaRecord cached = *prev_same_variant;
      cached.conv_id = std::string(conv_id);
      cached.ref_json = rec.ref_json;
      return cached;
    }
  }

  SharedFileStat head_stat{};
  auto head_res = read_shared_file_prefix(file.full_path, profile_.probe_head_bytes, &head_stat);
  if (!head_res.ok()) {
    rec.local_path.clear();
    rec.state = "missing";
    return rec;
  }
  const auto& head = head_res.value();
  std::vector<std::uint8_t> tail;
  if (head_stat.size > head.size()) {
    const std::size_t tail_want =
        static_cast<std::size_t>(std::min<std::uint64_t>(profile_.probe_tail_bytes, head_stat.size));
    auto tail_res =
        read_shared_file_range(file.full_path, head_stat.size - tail_want, tail_want);
    if (tail_res.ok()) {
      tail = std::move(tail_res.value());
    }
  }
  const Span<const std::uint8_t> tail_span =
      (head_stat.size <= head.size()) ? Span<const std::uint8_t>(head)
                                      : Span<const std::uint8_t>(tail);

  rec.size = static_cast<std::int64_t>(head_stat.size);
  rec.mtime_ns = head_stat.mtime_ns;
  rec.content_hash = compute_media_content_hash(head_stat.size, head, tail_span);
  if (head_stat.size > head.size()) {
    // A bounded sample alone aliases files with identical ends, including same-size
    // edits to the middle. Scope cache keys and ETags to this local file version.
    MediaSha256 version;
    version.update_str(rec.content_hash);
    version.update_str(account_id);
    version.update_str(rec.local_path);
    version.update_u64(rec.mtime_ns);
    rec.content_hash = version.finish_hex();
  }

  if (kind == "image" || kind == "sticker" || variant == "thumbnail") {
    const bool keyed_v2 = image_key_ && is_v2_dat(head);
    // Recheck V2 on key rotation/removal without persisting a key fingerprint.
    if (keyed_v2) rec.mtime_ns = 0;
    const auto want = is_v1_dat(head) || keyed_v2 ? dat_probe_size(head, head_stat.size) : 0;
    std::vector<std::uint8_t> extended;
    if (want > head.size()) {
      SharedFileStat current{};
      auto data = read_shared_file_prefix(file.full_path, want, &current);
      if (!data || data.value().size() != want || current.size != head_stat.size ||
          current.mtime_ns != head_stat.mtime_ns) {
        rec.state = "decode_failed";
        rec.mtime_ns = 0;  // Retry a transient short read on the next sync.
        return rec;
      }
      extended = std::move(data.value());
    }
    const auto ip = inspect_dat_image(extended.empty() ? head : extended, tail_span,
                                      head_stat.size, profile_, keyed_v2 ? &*image_key_ : nullptr);
    rec.state = ip.state;
    rec.mime = ip.mime;
    rec.width = ip.width;
    rec.height = ip.height;
    return rec;
  }

  if (kind == "voice") {
    rec.duration_ms = ref.duration_ms;
    const VoiceProbeResult vp = probe_voice_header(head, profile_);
    if (!vp.recognized) {
      rec.state = "unsupported";
      rec.mime = "application/octet-stream";
      return rec;
    }
    rec.mime = vp.mime;
    if (vp.mime == "audio/ogg" || vp.mime == "audio/wav" || vp.mime == "audio/mpeg") {
      rec.state = "available";
      return rec;
    }
    if (!ffmpeg_checked_) {
      ffmpeg_checked_ = true;
      ffmpeg_ok_ = is_ffmpeg_available();
    }
    // When system ffmpeg is unavailable, mark unsupported while keeping local_path extractable!
    rec.state = ffmpeg_ok_ ? "available" : "unsupported";
    return rec;
  }

  if (kind == "video") {
    rec.duration_ms = ref.duration_ms;
    const Mp4ProbeResult mp4 = (head_stat.size <= head.size())
                                   ? parse_mp4_boxes(head)
                                   : probe_mp4_file(file.full_path, head_stat.size);
    if (mp4.is_mp4) {
      rec.state = "available";
      rec.mime = mp4.mime.empty() ? "video/mp4" : mp4.mime;
      if (mp4.width.has_value()) rec.width = mp4.width;
      if (mp4.height.has_value()) rec.height = mp4.height;
      if (mp4.duration_ms.has_value()) rec.duration_ms = mp4.duration_ms;
      return rec;
    }
    const std::string low_p = ascii_lower(file.normalized_rel_path);
    if (ends_with(low_p, ".webm")) {
      rec.state = "available";
      rec.mime = "video/webm";
      return rec;
    }
    rec.state = "unsupported";
    rec.mime = "application/octet-stream";
    return rec;
  }

  // kind == "file"
  rec.state = "available";
  rec.mime = infer_generic_file_mime(
      !ref.file_name.empty() ? std::string_view(ref.file_name)
                             : std::string_view(file.normalized_rel_path),
      head);
  return rec;
}

std::vector<MediaRecord> AccountMediaResolver::resolve_for_message(
    std::string_view account_id,
    std::string_view msg_uid,
    std::string_view conv_id,
    const ExtractedMediaRef& ref,
    const std::vector<MediaRecord>& previous) {
  if (ref.kind.empty()) return {};
  using File = std::optional<ResolvedMediaFile>;
  File original, thumb, hd;
  const bool image = ref.kind == "image";

  // Match a single packed candidate and directory for all three siblings.
  // Direct probes also work when the account exceeds the fallback scan budget.
  if (image && !ref.packed_hashes.empty() && !ref.image_month.empty()) {
    auto conversation = compute_md5_hex(conv_id);
    if (conversation) {
      const auto dir = profile_.image_root + "/" + conversation.value() + "/" +
                       ref.image_month + "/" + profile_.image_subdir + "/";
      for (const auto& hash : ref.packed_hashes) {
        auto find = [&](const std::string& suffix) -> File {
          auto path = resolve_account_media_path(account_root_, dir + hash + suffix);
          if (path) return std::move(path.value());
          return std::nullopt;
        };
        original = find(profile_.image_suffix);
        thumb = find(profile_.image_thumb_suffix);
        hd = find(profile_.image_hd_suffix);
        if (original || thumb || hd) break;
      }
    }
  }

  if (!original && !thumb && !hd) {
    // Revalidate cached fallback paths before scanning again, but only if
    // the reference is unchanged. Older XML-derived digests cannot qualify.
    if (!previous.empty()) {
      const auto json = serialize_json(ref.to_json(), false);
      for (const auto& row : previous) {
        if (row.local_path.empty() || row.ref_json != json || row.conv_id != conv_id) continue;
        auto cached = resolve_account_media_path(account_root_, row.local_path);
        if (!cached) continue;
        if (row.variant == "original") original = std::move(cached.value());
        else if (row.variant == "thumbnail") thumb = std::move(cached.value());
        else if (row.variant == "hd") hd = std::move(cached.value());
      }
    }
    auto tokens = ref.packed_hashes;
    for (const auto& hash : ref.local_hashes) push_unique_str(tokens, hash);
    if (!ref.file_name.empty()) push_unique_str(tokens, ref.file_name);
    for (const auto& path : ref.orig_paths) {
      if (path.find_last_of("/\\") == std::string::npos) push_unique_str(tokens, path);
    }
    if (!original) original = find_candidate_file(ref, tokens, "original");
    if (image || ref.kind == "video" || ref.kind == "sticker") {
      if (!thumb) thumb = find_candidate_file(ref, tokens, "thumbnail");
      if (thumb && original && thumb->normalized_rel_path == original->normalized_rel_path) {
        thumb.reset();
      }
    }
    if (image && !hd) hd = find_candidate_file(ref, tokens, "hd");
  }

  std::vector<MediaRecord> out;
  auto add = [&](const std::string& variant, const File& file) {
    const MediaRecord* prev = nullptr;
    for (const auto& row : previous) {
      if (row.variant == variant && row.kind == ref.kind) prev = &row;
    }
    if (file) {
      out.push_back(probe_resolved_file(account_id, msg_uid, conv_id, ref.kind,
                                        variant, ref, *file, prev));
    } else if (variant == "original" || prev) {
      // Retain missing variants to signal removal and keep stable media IDs.
      MediaRecord missing;
      missing.media_id = compute_media_id(account_id, msg_uid, ref.kind, variant);
      missing.account_id = std::string(account_id);
      missing.msg_uid = std::string(msg_uid);
      missing.conv_id = std::string(conv_id);
      missing.kind = ref.kind;
      missing.variant = variant;
      if (variant == "original") missing.duration_ms = ref.duration_ms;
      missing.ref_json = serialize_json(ref.to_json(), false);
      out.push_back(std::move(missing));
    }
  };
  add("original", original);
  add("thumbnail", thumb);
  add("hd", hd);
  if (!original && !hd && thumb && out[1].state == "available") {
    out.front().state = "thumbnail_only";
  }
  return out;
}

std::vector<MediaRecord> AccountMediaResolver::refresh_for_message(
    std::string_view account_id,
    std::string_view msg_uid,
    std::string_view conv_id,
    const std::vector<MediaRecord>& existing_rows) {
  if (existing_rows.empty()) return {};
  const auto& primary = existing_rows.front();
  auto parsed = parse_json(primary.ref_json);
  ExtractedMediaRef ref;
  ref.kind = primary.kind;
  if (parsed) ref = ExtractedMediaRef::from_json(parsed.value(), primary.kind);
  return resolve_for_message(account_id, msg_uid, conv_id, ref, existing_rows);
}

namespace {

bool is_safe_hex_token(std::string_view s) noexcept {
  if (s.size() < 16 || s.size() > 128) return false;
  for (char c : s) {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

}  // namespace

Result<MaterializedMedia> materialize_media_for_read(
    const MediaRecord& record,
    const fs::path& account_root,
    const fs::path& cache_dir,
    std::optional<VoiceTranscodeFormat> voice_transcode,
    bool allow_raw_unsupported,
    std::string* out_failure_state,
    const fs::path& keystore) {
  auto set_fail = [&](const char* st) {
    if (out_failure_state != nullptr) *out_failure_state = st;
  };

  if (record.state == "missing" || record.local_path.empty()) {
    set_fail(record.state == "thumbnail_only" ? "thumbnail_only" : "missing");
    return Error{ErrorLayer::Service, ErrorCode::FileNotFound,
                 record.state == "thumbnail_only"
                     ? "Original media file is missing locally (thumbnail_only)"
                     : "Local media file is missing"};
  }
  if (record.state == "thumbnail_only") {
    set_fail("thumbnail_only");
    return Error{ErrorLayer::Service, ErrorCode::FileNotFound,
                 "Original media file is missing locally (thumbnail_only)"};
  }
  if (record.state == "key_missing") {
    set_fail("key_missing");
    return Error{ErrorLayer::KeyStore, ErrorCode::KeyNotFound,
                 "Media decryption key is missing for encrypted .dat variant"};
  }
  if (record.state == "decode_failed") {
    set_fail("decode_failed");
    return Error{ErrorLayer::Engine, ErrorCode::IntegrityCheckFailed,
                 "Media decoding or structural validation failed"};
  }
  if (record.state == "unsupported" && !allow_raw_unsupported && !voice_transcode.has_value()) {
    set_fail("unsupported");
    return Error{ErrorLayer::Service, ErrorCode::UnsupportedFormat,
                 "Media format or transcoding is unsupported"};
  }

  // Re-validate path against account_root at read time (prevents post-sync symlink swap).
  auto safe_res = resolve_account_media_path(account_root, record.local_path);
  if (!safe_res.ok()) {
    set_fail("missing");
    return safe_res.error();
  }
  const fs::path& src_path = safe_res.value().full_path;

  // Voice transcoding via optional ffmpeg subprocess.
  if (voice_transcode.has_value()) {
    const std::string ext =
        (*voice_transcode == VoiceTranscodeFormat::OggOpus) ? ".ogg" : ".wav";
    const std::string mime =
        (*voice_transcode == VoiceTranscodeFormat::OggOpus) ? "audio/ogg" : "audio/wav";
    const std::string cache_key = record.content_hash + ext;

    if (!cache_dir.empty() && is_safe_hex_token(record.content_hash)) {
      const fs::path mc_dir = cache_dir / "media_cache";
      if (ensure_private_dir(mc_dir, true).ok()) {
        const fs::path cached_file = mc_dir / utf8_to_path(cache_key);
        SharedFileStat cst{};
        if (verify_private_permissions(cached_file, false).ok() &&
            stat_shared_file(cached_file).ok()) {
          cst = stat_shared_file(cached_file).value();
          return MaterializedMedia{mime, cst.size, cache_key, cached_file, {}};
        }
        auto tc = transcode_voice_ffmpeg(src_path, *voice_transcode, mc_dir);
        if (!tc.ok()) {
          set_fail("unsupported");
          return tc.error();
        }
        if (write_private_file_atomic(cached_file, tc.value()).ok()) {
          return MaterializedMedia{mime, tc.value().size(), cache_key, cached_file, {}};
        }
        return MaterializedMedia{mime, tc.value().size(), cache_key, {}, std::move(tc.value())};
      }
    }

    const fs::path tmp_base =
        !cache_dir.empty() ? cache_dir : std::filesystem::temp_directory_path();
    auto tc = transcode_voice_ffmpeg(src_path, *voice_transcode, tmp_base);
    if (!tc.ok()) {
      set_fail("unsupported");
      return tc.error();
    }
    return MaterializedMedia{mime, tc.value().size(), cache_key, {}, std::move(tc.value())};
  }

  // Image / sticker / thumbnail: decode and validate, cache by content_hash.
  if (record.kind == "image" || record.kind == "sticker" || record.variant == "thumbnail") {
    // Check private decoded media cache first if content_hash is valid hex!
    if (record.mtime_ns && !cache_dir.empty() && is_safe_hex_token(record.content_hash) &&
        !record.mime.empty()) {
      const fs::path mc_dir = cache_dir / "media_cache";
      const fs::path cached_file = mc_dir / utf8_to_path(record.content_hash);
      if (verify_private_permissions(mc_dir, true).ok() &&
          verify_private_permissions(cached_file, false).ok()) {
        auto cst = stat_shared_file(cached_file);
        if (cst.ok()) {
          return MaterializedMedia{
              record.mime, cst.value().size, record.content_hash, cached_file, {}};
        }
      }
    }

    SharedFileStat raw_st{};
    // An indexed file can grow between sync and extraction. Never allocate
    // based on its new size or the untrusted lengths in a container header.
    const auto read_limit = record.size > 0
                                ? static_cast<std::size_t>(record.size)
                                : kDatMaxFile;
    auto raw_bytes = read_shared_file_prefix(src_path, read_limit, &raw_st);
    if (!raw_bytes.ok()) {
      set_fail("missing");
      return raw_bytes.error();
    }
    if (raw_bytes.value().size() != raw_st.size ||
        (record.size > 0 && raw_st.size != static_cast<std::uint64_t>(record.size))) {
      set_fail("decode_failed");
      return Error{ErrorLayer::Engine, ErrorCode::IntegrityCheckFailed, "Image size changed during read"};
    }
    const bool v2 = is_v2_dat(raw_bytes.value());
    std::optional<ImageKey> image_key;
    if (v2) {
      auto resolved = KeyStore(keystore).resolve_image_key(record.account_id);
      if (!resolved) {
        set_fail("key_missing");
        return resolved.error();
      }
      image_key = std::move(resolved.value());
    }
    auto dec = decode_dat_image(raw_bytes.value(), MediaProfile::wechat4_default(),
                                image_key ? &*image_key : nullptr);
    if (dec.probe.state != "available") {
      set_fail(dec.probe.state.c_str());
      if (dec.probe.state == "key_missing") {
        return Error{ErrorLayer::KeyStore, ErrorCode::KeyNotFound, dec.probe.detail};
      }
      if (dec.probe.state == "unsupported") {
        return Error{ErrorLayer::Service, ErrorCode::UnsupportedFormat, dec.probe.detail};
      }
      return Error{ErrorLayer::Engine, ErrorCode::IntegrityCheckFailed, dec.probe.detail};
    }

    const std::string actual_hash =
        is_safe_hex_token(record.content_hash)
            ? record.content_hash
            : compute_media_content_hash(raw_bytes.value().size(), raw_bytes.value(),
                                         raw_bytes.value());

    // A decoded V2 cache entry would survive key removal or replacement.
    if (v2) return MaterializedMedia{dec.probe.mime, dec.bytes.size(), actual_hash,
                                     {}, std::move(dec.bytes)};

    // A renamed encrypted image must never be served from the original file.
    if (!ends_with(ascii_lower(record.local_path), ".dat") && !dec.probe.needs_xor &&
        !is_v1_dat(raw_bytes.value())) {
      return MaterializedMedia{
          dec.probe.mime, dec.bytes.size(), actual_hash, src_path, {}};
    }

    if (!cache_dir.empty() && is_safe_hex_token(actual_hash)) {
      const fs::path mc_dir = cache_dir / "media_cache";
      if (ensure_private_dir(mc_dir, true).ok()) {
        const fs::path cached_file = mc_dir / utf8_to_path(actual_hash);
        if (write_private_file_atomic(cached_file, dec.bytes).ok()) {
          return MaterializedMedia{
              dec.probe.mime, dec.bytes.size(), actual_hash, cached_file, {}};
        }
      }
    }

    const std::uint64_t sz = dec.bytes.size();
    return MaterializedMedia{dec.probe.mime, sz, actual_hash, {}, std::move(dec.bytes)};
  }

  // Video / File / Raw Voice: stream directly from verified source file without full-reading!
  auto st = stat_shared_file(src_path);
  if (!st.ok()) {
    set_fail("missing");
    return st.error();
  }
  const std::string mime =
      !record.mime.empty() ? record.mime : std::string("application/octet-stream");
  const std::string etag = !record.content_hash.empty()
                               ? record.content_hash
                               : std::to_string(st.value().size) + "-" +
                                     std::to_string(st.value().mtime_ns);
  return MaterializedMedia{mime, st.value().size, etag, src_path, {}};
}

}  // namespace wxdt
