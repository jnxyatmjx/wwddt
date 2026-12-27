#include "core/domain.h"
#include "core/zstd_api.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>

namespace wxdt {

namespace {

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

bool ends_with(std::string_view s, std::string_view suffix) noexcept {
  return !suffix.empty() && s.size() >= suffix.size() &&
         s.substr(s.size() - suffix.size()) == suffix;
}

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
  return !prefix.empty() && s.size() >= prefix.size() &&
         s.substr(0, prefix.size()) == prefix;
}

}  // namespace

// Ensures output string is strictly valid UTF-8 (replaces invalid sequences with U+FFFD
// and strips trailing NUL padding).
std::string sanitize_utf8(std::string_view input) {
  while (!input.empty() && input.back() == '\0') {
    input.remove_suffix(1);
  }
  std::string out;
  out.reserve(input.size());
  std::size_t i = 0;
  while (i < input.size()) {
    const auto b0 = static_cast<unsigned char>(input[i]);
    if (b0 == 0) {
      ++i;
      continue;
    }
    if (b0 < 0x80u) {
      out.push_back(static_cast<char>(b0));
      ++i;
      continue;
    }
    std::size_t seq_len = 0;
    std::uint32_t cp = 0;
    std::uint32_t min_cp = 0;
    if ((b0 & 0xe0u) == 0xc0u) {
      seq_len = 2;
      cp = b0 & 0x1fu;
      min_cp = 0x80u;
    } else if ((b0 & 0xf0u) == 0xe0u) {
      seq_len = 3;
      cp = b0 & 0x0fu;
      min_cp = 0x800u;
    } else if ((b0 & 0xf8u) == 0xf0u) {
      seq_len = 4;
      cp = b0 & 0x07u;
      min_cp = 0x10000u;
    } else {
      out.append("\xEF\xBF\xBD");
      ++i;
      continue;
    }
    if (i + seq_len > input.size()) {
      out.append("\xEF\xBF\xBD");
      break;
    }
    bool valid = true;
    for (std::size_t k = 1; k < seq_len; ++k) {
      const auto bk = static_cast<unsigned char>(input[i + k]);
      if ((bk & 0xc0u) != 0x80u) {
        valid = false;
        break;
      }
      cp = (cp << 6) | (bk & 0x3fu);
    }
    if (!valid || cp < min_cp || cp > 0x10ffffu || (cp >= 0xd800u && cp <= 0xdfffu)) {
      out.append("\xEF\xBF\xBD");
      ++i;
      continue;
    }
    out.append(input.data() + i, seq_len);
    i += seq_len;
  }
  return out;
}

namespace {
void append_utf8_codepoint(std::string& out, std::uint32_t cp) {
  if (cp <= 0x7fu) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7ffu) {
    out.push_back(static_cast<char>(0xc0u | ((cp >> 6) & 0x1fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
  } else if (cp <= 0xffffu) {
    out.push_back(static_cast<char>(0xe0u | ((cp >> 12) & 0x0fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
  } else {
    out.push_back(static_cast<char>(0xf0u | ((cp >> 18) & 0x07u)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
  }
}

struct DomainSha256 {
  EVP_MD_CTX* ctx = nullptr;

  DomainSha256() : ctx(EVP_MD_CTX_new()) {
    if (ctx != nullptr) {
      (void)EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    }
  }
  ~DomainSha256() {
    if (ctx != nullptr) {
      EVP_MD_CTX_free(ctx);
    }
  }
  DomainSha256(const DomainSha256&) = delete;
  DomainSha256& operator=(const DomainSha256&) = delete;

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

  void update_i64(std::int64_t v) {
    update_u64(static_cast<std::uint64_t>(v));
  }

  void update_str(std::string_view sv) {
    update_u64(static_cast<std::uint64_t>(sv.size()));
    update_bytes(sv.data(), sv.size());
  }

  std::string finish_hex128() {
    std::array<std::uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (ctx != nullptr) {
      (void)EVP_DigestFinal_ex(ctx, digest.data(), &dlen);
    }
    return bytes_to_hex(Span<const std::uint8_t>(digest.data(), 16));
  }
};

std::string encode_biased_i64_hex(std::int64_t v) {
  const std::uint64_t biased =
      static_cast<std::uint64_t>(v) ^ 0x8000000000000000ULL;
  std::array<std::uint8_t, 8> be{};
  for (int i = 0; i < 8; ++i) {
    be[static_cast<std::size_t>(7 - i)] =
        static_cast<std::uint8_t>((biased >> (i * 8)) & 0xffu);
  }
  return bytes_to_hex(be);
}

bool decode_biased_i64_hex(std::string_view hex16, std::int64_t& out) {
  if (hex16.size() != 16) return false;
  std::vector<std::uint8_t> bytes;
  if (!hex_to_bytes(hex16, bytes) || bytes.size() != 8) return false;
  std::uint64_t biased = 0;
  for (std::uint8_t b : bytes) {
    biased = (biased << 8) | static_cast<std::uint64_t>(b);
  }
  out = static_cast<std::int64_t>(biased ^ 0x8000000000000000ULL);
  return true;
}

std::string encode_u32_hex(std::uint32_t v) {
  std::array<std::uint8_t, 4> be{};
  write_be32(be.data(), v);
  return bytes_to_hex(be);
}

bool decode_u32_hex(std::string_view hex8, std::uint32_t& out) {
  if (hex8.size() != 8) return false;
  std::vector<std::uint8_t> bytes;
  if (!hex_to_bytes(hex8, bytes) || bytes.size() != 4) return false;
  out = read_be32(bytes.data());
  return true;
}

JsonValue unmapped_to_json_object(const std::vector<UnmappedField>& unmapped) {
  JsonValue obj = JsonValue::make_object();
  for (const auto& f : unmapped) {
    obj.set(f.column_name, f.value);
  }
  return obj;
}

bool is_plausible_wx_sender_token(std::string_view token) noexcept {
  if (token.size() < 2 || token.size() > 64) {
    return false;
  }
  for (char c : token) {
    const bool ok = (c >= 'a' && c <= 'z') ||
                    (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') ||
                    c == '_' || c == '-' || c == '@';
    if (!ok) {
      return false;
    }
  }
  return true;
}

// Attempts to split "<sender_wxid>:\n<body...>" or "<sender_wxid>:\r\n<body...>".
bool try_split_group_sender_prefix(
    const SchemaProfile& profile,
    std::string_view content,
    std::string& out_sender,
    std::string_view& out_remaining) noexcept {
  for (const auto& sep : profile.sender_separators) {
    const auto pos = content.find(sep);
    if (pos == std::string_view::npos || !is_plausible_wx_sender_token(content.substr(0, pos))) {
      continue;
    }
    out_sender = std::string(content.substr(0, pos));
    out_remaining = content.substr(pos + sep.size());
    return true;
  }
  return false;
}

Result<std::string> decompress_zstd(Span<const std::uint8_t> data, std::size_t limit) {
  const auto declared = ZSTD_getFrameContentSize(data.data(), data.size());
  if (declared == ZSTD_CONTENTSIZE_ERROR) {
    return Error{ErrorLayer::Domain, ErrorCode::UnsupportedFormat, "Invalid zstd frame header"};
  }
  if (declared != ZSTD_CONTENTSIZE_UNKNOWN && declared > limit) {
    return Error{ErrorLayer::Domain, ErrorCode::UnsupportedFormat, "zstd output exceeds limit"};
  }

  // The one-shot API never writes past capacity. In particular, an unknown
  // size cannot bypass the limit. Discard any partial output on error.
  const auto capacity = declared == ZSTD_CONTENTSIZE_UNKNOWN
      ? limit : static_cast<std::size_t>(declared);
  std::string output(capacity, '\0');
  const auto written = ZSTD_decompress(output.data(), capacity, data.data(), data.size());
  if (ZSTD_isError(written)) {
    return Error{ErrorLayer::Domain, ErrorCode::UnsupportedFormat, ZSTD_getErrorName(written)};
  }
  output.resize(written);
  return output;
}

std::string_view strip_nul_padding(std::string_view text) {
  while (!text.empty() && text.back() == '\0') text.remove_suffix(1);
  return text;
}

// --- Minimal Safe XML DOM/Path Walker ---

struct XmlNode {
  std::string name;
  std::map<std::string, std::string> attrs;
  std::string text;
  std::vector<XmlNode> children;

  const XmlNode* child(std::string_view child_name) const noexcept {
    const std::string needle = ascii_lower(child_name);
    for (const auto& c : children) {
      if (ascii_lower(c.name) == needle) {
        return &c;
      }
    }
    return nullptr;
  }

  std::string child_text(std::string_view child_name) const {
    const XmlNode* c = child(child_name);
    return c != nullptr ? std::string(trim_ws(c->text)) : std::string();
  }
};

class SafeXmlReader {
 public:
  SafeXmlReader(std::string_view src, const XmlParseLimits& limits)
      : src_(src), limits_(limits) {}

  XmlParseStatus parse(XmlNode& out_root, std::string& out_err) {
    // Strip UTF-8 BOM and trailing NULs.
    if (src_.size() >= 3 &&
        static_cast<unsigned char>(src_[0]) == 0xefu &&
        static_cast<unsigned char>(src_[1]) == 0xbbu &&
        static_cast<unsigned char>(src_[2]) == 0xbfu) {
      src_.remove_prefix(3);
    }
    while (!src_.empty() && src_.back() == '\0') {
      src_.remove_suffix(1);
    }

    if (src_.size() > limits_.max_bytes) {
      out_err = "XML exceeds maximum allowed byte size";
      return XmlParseStatus::SecurityRejected;
    }

    // Skip leading text/noise before first '<' (some WeChat XML rows have prefix whitespace).
    const std::size_t first_lt = src_.find('<');
    if (first_lt == std::string_view::npos) {
      out_err = "No XML root element found";
      return XmlParseStatus::Malformed;
    }
    pos_ = first_lt;

    bool parsed_root = false;
    while (pos_ < src_.size()) {
      skip_ws();
      if (pos_ >= src_.size()) break;
      if (src_[pos_] != '<') {
        if (!parsed_root) {
          ++pos_;
          continue;
        }
        out_err = "Unexpected trailing text outside root element";
        return XmlParseStatus::Malformed;
      }

      if (starts_with_at("<!--")) {
        if (!skip_comment()) {
          out_err = "Unterminated XML comment";
          return XmlParseStatus::Malformed;
        }
        continue;
      }
      if (starts_with_at("<?")) {
        if (!skip_pi()) {
          out_err = "Unterminated XML processing instruction";
          return XmlParseStatus::Malformed;
        }
        continue;
      }
      if (starts_with_at("<!")) {
        // Any <!DOCTYPE, <!ENTITY, <!ELEMENT, <!ATTLIST outside root is strictly forbidden!
        out_err = "DOCTYPE / DTD / ENTITY declarations are forbidden";
        return XmlParseStatus::SecurityRejected;
      }

      if (parsed_root) {
        out_err = "Multiple XML roots";
        return XmlParseStatus::Malformed;
      }

      const XmlParseStatus st = parse_element(1, out_root, out_err);
      if (st != XmlParseStatus::Ok) {
        return st;
      }
      parsed_root = true;
    }

    if (!parsed_root) {
      out_err = "Empty XML document";
      return XmlParseStatus::Malformed;
    }
    return XmlParseStatus::Ok;
  }

 private:
  bool starts_with_at(std::string_view prefix) const noexcept {
    return pos_ + prefix.size() <= src_.size() &&
           src_.substr(pos_, prefix.size()) == prefix;
  }

  void skip_ws() noexcept {
    while (pos_ < src_.size()) {
      const char c = src_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static bool is_name_char(char c) noexcept {
    const auto uc = static_cast<unsigned char>(c);
    return std::isalnum(uc) != 0 || c == '_' || c == '-' || c == ':' || c == '.' || uc >= 0x80u;
  }

  bool skip_comment() noexcept {
    pos_ += 4;  // "<!--"
    const std::size_t end = src_.find("-->", pos_);
    if (end == std::string_view::npos) {
      return false;
    }
    pos_ = end + 3;
    return true;
  }

  bool skip_pi() noexcept {
    pos_ += 2;  // "<?"
    const std::size_t end = src_.find("?>", pos_);
    if (end == std::string_view::npos) {
      return false;
    }
    pos_ = end + 2;
    return true;
  }

  std::string read_name() {
    const std::size_t start = pos_;
    while (pos_ < src_.size() && is_name_char(src_[pos_])) {
      ++pos_;
    }
    return std::string(src_.substr(start, pos_ - start));
  }

  XmlParseStatus unescape_entities(
      std::string_view raw,
      std::string& out_unescaped,
      std::string& out_err) {
    out_unescaped.clear();
    out_unescaped.reserve(raw.size());
    std::size_t i = 0;
    while (i < raw.size()) {
      if (raw[i] != '&') {
        out_unescaped.push_back(raw[i]);
        ++i;
        continue;
      }
      const std::size_t semi = raw.find(';', i + 1);
      if (semi == std::string_view::npos || semi == i + 1 || (semi - i) > 16) {
        out_err = "Malformed XML entity reference";
        return XmlParseStatus::Malformed;
      }
      const std::string_view ent = raw.substr(i + 1, semi - i - 1);
      if (ent == "lt") {
        out_unescaped.push_back('<');
      } else if (ent == "gt") {
        out_unescaped.push_back('>');
      } else if (ent == "amp") {
        out_unescaped.push_back('&');
      } else if (ent == "quot") {
        out_unescaped.push_back('"');
      } else if (ent == "apos") {
        out_unescaped.push_back('\'');
      } else if (ent[0] == '#') {
        std::uint32_t cp = 0;
        if (ent.size() >= 3 && (ent[1] == 'x' || ent[1] == 'X')) {
          for (std::size_t k = 2; k < ent.size(); ++k) {
            const int nib = hex_nibble(ent[k]);
            if (nib < 0) {
              out_err = "Invalid hex numeric character reference";
              return XmlParseStatus::Malformed;
            }
            cp = (cp << 4) | static_cast<std::uint32_t>(nib);
            if (cp > 0x10ffffu) break;
          }
        } else if (ent.size() >= 2) {
          for (std::size_t k = 1; k < ent.size(); ++k) {
            if (ent[k] < '0' || ent[k] > '9') {
              out_err = "Invalid decimal numeric character reference";
              return XmlParseStatus::Malformed;
            }
            cp = cp * 10u + static_cast<std::uint32_t>(ent[k] - '0');
            if (cp > 0x10ffffu) break;
          }
        } else {
          out_err = "Empty numeric character reference";
          return XmlParseStatus::Malformed;
        }
        if (cp == 0 || cp > 0x10ffffu || (cp >= 0xd800u && cp <= 0xdfffu)) {
          out_err = "Out-of-range numeric character reference";
          return XmlParseStatus::Malformed;
        }
        append_utf8_codepoint(out_unescaped, cp);
      } else {
        // Custom / external named entity expansion is strictly rejected!
        out_err = "Custom or external XML entity expansion rejected: &" + std::string(ent) + ";";
        return XmlParseStatus::SecurityRejected;
      }
      i = semi + 1;
    }
    return XmlParseStatus::Ok;
  }

  XmlParseStatus parse_element(std::size_t depth, XmlNode& node, std::string& out_err) {
    if (depth > limits_.max_depth) {
      out_err = "XML nesting depth limit exceeded";
      return XmlParseStatus::SecurityRejected;
    }
    ++node_count_;
    if (node_count_ > limits_.max_nodes) {
      out_err = "XML node count limit exceeded";
      return XmlParseStatus::SecurityRejected;
    }

    if (pos_ >= src_.size() || src_[pos_] != '<') {
      out_err = "Expected '<' at start of element";
      return XmlParseStatus::Malformed;
    }
    ++pos_;  // '<'

    node.name = read_name();
    if (node.name.empty()) {
      out_err = "Empty XML tag name";
      return XmlParseStatus::Malformed;
    }

    // Parse attributes up to '>' or '/>'
    bool self_closing = false;
    while (pos_ < src_.size()) {
      skip_ws();
      if (pos_ >= src_.size()) {
        out_err = "Unterminated opening tag";
        return XmlParseStatus::Malformed;
      }
      if (src_[pos_] == '>') {
        ++pos_;
        break;
      }
      if (starts_with_at("/>")) {
        pos_ += 2;
        self_closing = true;
        break;
      }

      std::string attr_name = read_name();
      if (attr_name.empty()) {
        out_err = "Invalid attribute syntax in tag <" + node.name + ">";
        return XmlParseStatus::Malformed;
      }
      skip_ws();
      if (pos_ >= src_.size() || src_[pos_] != '=') {
        out_err = "Expected '=' after attribute name";
        return XmlParseStatus::Malformed;
      }
      ++pos_;
      skip_ws();
      if (pos_ >= src_.size() || (src_[pos_] != '"' && src_[pos_] != '\'')) {
        out_err = "Expected quoted attribute value";
        return XmlParseStatus::Malformed;
      }
      const char quote = src_[pos_++];
      const std::size_t val_start = pos_;
      const std::size_t val_end = src_.find(quote, val_start);
      if (val_end == std::string_view::npos) {
        out_err = "Unterminated attribute value";
        return XmlParseStatus::Malformed;
      }
      std::string unescaped_val;
      const XmlParseStatus est =
          unescape_entities(src_.substr(val_start, val_end - val_start), unescaped_val, out_err);
      if (est != XmlParseStatus::Ok) {
        return est;
      }
      node.attrs[ascii_lower(attr_name)] = sanitize_utf8(unescaped_val);
      pos_ = val_end + 1;
    }

    if (self_closing) {
      return XmlParseStatus::Ok;
    }

    // Parse children & text content until matching </node.name>
    while (pos_ < src_.size()) {
      if (src_[pos_] != '<') {
        const std::size_t next_lt = src_.find('<', pos_);
        const std::size_t chunk_end = (next_lt == std::string_view::npos) ? src_.size() : next_lt;
        std::string unescaped_txt;
        const XmlParseStatus est =
            unescape_entities(src_.substr(pos_, chunk_end - pos_), unescaped_txt, out_err);
        if (est != XmlParseStatus::Ok) {
          return est;
        }
        node.text.append(sanitize_utf8(unescaped_txt));
        pos_ = chunk_end;
        continue;
      }

      if (starts_with_at("<![CDATA[")) {
        pos_ += 9;
        const std::size_t cdata_end = src_.find("]]>", pos_);
        if (cdata_end == std::string_view::npos) {
          out_err = "Unterminated CDATA section";
          return XmlParseStatus::Malformed;
        }
        node.text.append(sanitize_utf8(src_.substr(pos_, cdata_end - pos_)));
        pos_ = cdata_end + 3;
        continue;
      }
      if (starts_with_at("<!--")) {
        if (!skip_comment()) {
          out_err = "Unterminated XML comment";
          return XmlParseStatus::Malformed;
        }
        continue;
      }
      if (starts_with_at("<?")) {
        if (!skip_pi()) {
          out_err = "Unterminated XML processing instruction";
          return XmlParseStatus::Malformed;
        }
        continue;
      }
      if (starts_with_at("<!")) {
        out_err = "DOCTYPE / DTD / ENTITY declarations inside element are forbidden";
        return XmlParseStatus::SecurityRejected;
      }
      if (starts_with_at("</")) {
        pos_ += 2;
        const std::string close_name = read_name();
        skip_ws();
        if (pos_ >= src_.size() || src_[pos_] != '>') {
          out_err = "Malformed closing tag";
          return XmlParseStatus::Malformed;
        }
        ++pos_;
        if (close_name != node.name) {
          out_err = "Mismatched closing tag </" + close_name + "> for <" + node.name + ">";
          return XmlParseStatus::Malformed;
        }
        return XmlParseStatus::Ok;
      }

      XmlNode child;
      const XmlParseStatus cst = parse_element(depth + 1, child, out_err);
      if (cst != XmlParseStatus::Ok) {
        return cst;
      }
      node.children.push_back(std::move(child));
    }

    out_err = "Unclosed XML element <" + node.name + ">";
    return XmlParseStatus::Malformed;
  }

  std::string_view src_;
  XmlParseLimits limits_;
  std::size_t pos_ = 0;
  std::size_t node_count_ = 0;
};

std::int64_t parse_i64_or_zero(std::string_view sv) noexcept {
  sv = trim_ws(sv);
  if (sv.empty()) return 0;
  std::string tmp(sv);
  char* endp = nullptr;
  errno = 0;
  const long long v = std::strtoll(tmp.c_str(), &endp, 10);
  if (endp != tmp.c_str() + tmp.size() || errno == ERANGE) return 0;
  return static_cast<std::int64_t>(v);
}

std::vector<std::string> split_by_delimiters(
    std::string_view raw,
    const std::vector<char>& delimiters) {
  std::vector<std::string> parts;
  if (raw.empty()) return parts;

  // Choose the active delimiter (first delimiter present in raw, default ';').
  char chosen = ';';
  for (char d : delimiters) {
    if (raw.find(d) != std::string_view::npos) {
      chosen = d;
      break;
    }
  }

  std::size_t start = 0;
  while (start <= raw.size()) {
    const std::size_t sep = raw.find(chosen, start);
    const std::size_t end = (sep == std::string_view::npos) ? raw.size() : sep;
    parts.emplace_back(trim_ws(raw.substr(start, end - start)));
    if (sep == std::string_view::npos) break;
    start = sep + 1;
  }
  return parts;
}

}  // namespace

const char* xml_parse_status_name(XmlParseStatus status) noexcept {
  switch (status) {
    case XmlParseStatus::Ok:
      return "ok";
    case XmlParseStatus::Malformed:
      return "xml_malformed";
    case XmlParseStatus::SecurityRejected:
      return "xml_security_rejected";
  }
  return "xml_malformed";
}

AppMsgXmlResult parse_appmsg_xml_safe(
    std::string_view xml_input,
    const XmlParseLimits& limits) {
  AppMsgXmlResult res;
  XmlNode root;
  SafeXmlReader reader(xml_input, limits);
  res.status = reader.parse(root, res.error_detail);
  if (res.status != XmlParseStatus::Ok) {
    return res;
  }

  const XmlNode* appmsg = nullptr;
  if (ascii_lower(root.name) == "appmsg") {
    appmsg = &root;
  } else {
    appmsg = root.child("appmsg");
  }
  if (appmsg == nullptr) {
    res.status = XmlParseStatus::Malformed;
    res.error_detail = "XML does not contain <appmsg> element";
    return res;
  }

  res.info.appmsg_type = static_cast<int>(parse_i64_or_zero(appmsg->child_text("type")));
  res.info.title = appmsg->child_text("title");
  res.info.des = appmsg->child_text("des");
  res.info.url = appmsg->child_text("url");

  // A merged history can embed one recordinfo document as escaped XML
  // or CDATA. Apply the same safe reader, without recursively expanding items.
  if (res.info.appmsg_type == 19) {
    const auto* item = appmsg->child("recorditem");
    const auto* record = item ? item->child("recordinfo") : nullptr;
    XmlNode embedded;
    if (item && !record && !trim_ws(item->text).empty()) {
      SafeXmlReader inner(item->text, limits);
      std::string error;
      if (inner.parse(embedded, error) == XmlParseStatus::Ok) record = &embedded;
    }
    if (const auto* list = record ? record->child("datalist") : nullptr) {
      for (const auto& entry : list->children) {
        if (ascii_lower(entry.name) != "dataitem") continue;
        for (const auto* key : {"datatitle", "datadesc"}) {
          const auto text = entry.child_text(key);
          if (text.empty()) continue;
          if (!res.info.record_text.empty()) res.info.record_text += '\n';
          res.info.record_text += text;
        }
      }
    }
  }

  std::string explicit_filename = appmsg->child_text("filename");
  if (const XmlNode* attach = appmsg->child("appattach")) {
    res.info.file_ext = attach->child_text("fileext");
    res.info.file_size = parse_i64_or_zero(attach->child_text("totallen"));
    if (explicit_filename.empty()) {
      explicit_filename = attach->child_text("filename");
    }
  }
  if (!explicit_filename.empty()) {
    res.info.file_name = std::move(explicit_filename);
  } else if (res.info.appmsg_type == 6 || !res.info.file_ext.empty()) {
    res.info.file_name = res.info.title;
  }

  if (const XmlNode* ref = appmsg->child("refermsg")) {
    res.info.has_quote = true;
    res.info.quote_type = parse_i64_or_zero(ref->child_text("type"));
    res.info.quote_server_id = parse_i64_or_zero(ref->child_text("svrid"));
    res.info.quote_sender = ref->child_text("fromusr");
    if (res.info.quote_sender.empty()) {
      res.info.quote_sender = ref->child_text("chatusr");
    }
    res.info.quote_display_name = ref->child_text("displayname");
    res.info.quote_content = ref->child_text("content");
  }

  return res;
}

RevokeSysMsgInfo parse_sysmsg_xml_safe(
    std::string_view xml_input,
    const XmlParseLimits& limits) {
  RevokeSysMsgInfo out;
  XmlNode root;
  std::string err;
  SafeXmlReader reader(xml_input, limits);
  if (reader.parse(root, err) != XmlParseStatus::Ok) {
    return out;
  }
  const XmlNode* sys = (ascii_lower(root.name) == "sysmsg") ? &root : root.child("sysmsg");
  if (sys == nullptr) {
    return out;
  }
  auto it = sys->attrs.find("type");
  if (it != sys->attrs.end()) {
    out.sysmsg_type = it->second;
  }
  if (ascii_lower(out.sysmsg_type) == "revokemsg" || sys->child("revokemsg") != nullptr) {
    out.is_revoke_sysmsg = true;
    if (const XmlNode* rev = sys->child("revokemsg")) {
      out.target_server_id = parse_i64_or_zero(rev->child_text("newmsgid"));
      out.replace_msg = rev->child_text("replacemsg");
    }
  }
  return out;
}

CompressionProbe detect_compression_magic(Span<const std::uint8_t> data) noexcept {
  CompressionProbe probe;
  if (data.size() >= 4) {
    // Zstandard frame magic: 28 B5 2F FD
    if (data[0] == 0x28u && data[1] == 0xb5u && data[2] == 0x2fu && data[3] == 0xfdu) {
      probe.compressed = true;
      probe.algorithm = "zstd";
      probe.magic_hex = "28b52ffd";
      return probe;
    }
    // Zstandard skippable frame magic: 50..5F 2A 4D 18
    if ((data[0] & 0xf0u) == 0x50u && data[1] == 0x2au && data[2] == 0x4du && data[3] == 0x18u) {
      probe.compressed = true;
      probe.algorithm = "zstd_skippable";
      probe.magic_hex = bytes_to_hex(data.subspan(0, 4));
      return probe;
    }
    // LZ4 frame magic: 04 22 4D 18
    if (data[0] == 0x04u && data[1] == 0x22u && data[2] == 0x4du && data[3] == 0x18u) {
      probe.compressed = true;
      probe.algorithm = "lz4";
      probe.magic_hex = "04224d18";
      return probe;
    }
  }
  if (data.size() >= 2 && data[0] == 0x1fu && data[1] == 0x8bu) {
    probe.compressed = true;
    probe.algorithm = "gzip";
    probe.magic_hex = "1f8b";
    return probe;
  }
  return probe;
}

std::string derive_contact_display_name(
    std::string_view remark,
    std::string_view nickname,
    std::string_view username) {
  const std::string_view r = trim_ws(remark);
  if (!r.empty()) {
    return sanitize_utf8(r);
  }
  const std::string_view n = trim_ws(nickname);
  if (!n.empty()) {
    return sanitize_utf8(n);
  }
  return sanitize_utf8(trim_ws(username));
}

std::string compute_msg_uid_by_server_id(
    std::string_view account_id,
    std::string_view conv_id,
    std::int64_t server_id) {
  DomainSha256 h;
  h.update_str("wxdt.msg_uid.v1:server_id");
  h.update_str(account_id);
  h.update_str(conv_id);
  h.update_i64(server_id);
  return h.finish_hex128();
}

std::string compute_msg_uid_fallback(
    std::string_view account_id,
    std::string_view conv_id,
    std::string_view shard_id,
    std::int64_t local_id,
    std::int64_t create_time) {
  DomainSha256 h;
  h.update_str("wxdt.msg_uid.v1:local_fallback");
  h.update_str(account_id);
  h.update_str(conv_id);
  h.update_str(shard_id);
  h.update_i64(local_id);
  h.update_i64(create_time);
  return h.finish_hex128();
}

std::string encode_sort_key(
    std::int64_t ts,
    std::int64_t sort_seq,
    std::uint32_t shard_order,
    std::int64_t local_id) {
  std::string out;
  out.reserve(59);
  out.append(encode_biased_i64_hex(ts));
  out.push_back('.');
  out.append(encode_biased_i64_hex(sort_seq));
  out.push_back('.');
  out.append(encode_u32_hex(shard_order));
  out.push_back('.');
  out.append(encode_biased_i64_hex(local_id));
  return out;
}

std::string encode_message_cursor(std::string_view sort_key, std::string_view msg_uid) {
  std::string out;
  out.reserve(3 + sort_key.size() + 1 + msg_uid.size());
  out.append("c1.");
  out.append(sort_key);
  out.push_back('.');
  out.append(msg_uid);
  return out;
}

Result<ParsedMessageCursor> decode_message_cursor(std::string_view cursor) {
  // Expected format: c1.<16hex_ts>.<16hex_seq>.<8hex_shard>.<16hex_lid>.<32hex_uid>
  // Total length: 3 + 59 + 1 + 32 = 95 chars.
  if (cursor.size() != 95 || cursor.substr(0, 3) != "c1." ||
      cursor[19] != '.' || cursor[36] != '.' || cursor[45] != '.' || cursor[62] != '.') {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Invalid pagination cursor format"};
  }

  ParsedMessageCursor out;
  if (!decode_biased_i64_hex(cursor.substr(3, 16), out.ts) ||
      !decode_biased_i64_hex(cursor.substr(20, 16), out.sort_seq) ||
      !decode_u32_hex(cursor.substr(37, 8), out.shard_order) ||
      !decode_biased_i64_hex(cursor.substr(46, 16), out.local_id)) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Invalid hex fields in pagination cursor"};
  }

  const std::string_view uid_sv = cursor.substr(63, 32);
  std::vector<std::uint8_t> uid_bytes;
  if (!hex_to_bytes(uid_sv, uid_bytes) || uid_bytes.size() != 16) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                 "Invalid msg_uid in pagination cursor"};
  }

  out.sort_key = ascii_lower(cursor.substr(3, 59));
  out.msg_uid = ascii_lower(uid_sv);
  return out;
}

std::string Message::cursor() const {
  return encode_message_cursor(sort_key, msg_uid);
}

JsonValue Conversation::to_json() const {
  auto row = JsonValue::make_object();
  row.set("account_id", JsonValue::make_string(account_id));
  row.set("conv_id", JsonValue::make_string(conv_id));
  row.set("kind", JsonValue::make_string(kind));
  row.set("display_name", JsonValue::make_string(display_name));
  row.set("last_msg_uid", JsonValue::make_string(last_msg_uid));
  row.set("last_activity", JsonValue::make_int(last_activity));
  row.set("summary", JsonValue::make_string(summary));
  row.set("unread", JsonValue::make_int(unread));
  row.set("is_orphan", JsonValue::make_bool(is_orphan));
  return row;
}

JsonValue Contact::to_json() const {
  auto row = JsonValue::make_object();
  row.set("account_id", JsonValue::make_string(account_id));
  row.set("username", JsonValue::make_string(username));
  row.set("alias", JsonValue::make_string(alias));
  row.set("remark", JsonValue::make_string(remark));
  row.set("nickname", JsonValue::make_string(nickname));
  row.set("display_name", JsonValue::make_string(display_name));
  row.set("kind", JsonValue::make_string(kind));
  row.set("avatar_ref", JsonValue::make_string(avatar_ref));
  return row;
}

JsonValue Message::to_json() const {
  JsonValue o = JsonValue::make_object();
  o.set("msg_uid", JsonValue::make_string(msg_uid));
  o.set("conv_id", JsonValue::make_string(conv_id));
  o.set("sender", JsonValue::make_string(sender));
  if (!group_sender_source.empty()) {
    o.set("group_sender_source", JsonValue::make_string(group_sender_source));
  }
  o.set("is_self", JsonValue::make_bool(is_self));
  o.set("ts", JsonValue::make_int(ts));
  o.set("sort_key", JsonValue::make_string(sort_key));
  o.set("cursor", JsonValue::make_string(cursor()));
  o.set("type", JsonValue::make_string(type));
  if (!subtype.empty()) {
    o.set("subtype", JsonValue::make_string(subtype));
  }
  o.set("raw_type_code", JsonValue::make_int(raw_type_code));
  o.set("content_text", JsonValue::make_string(content_text));

  auto parsed_content = parse_json(content_json);
  if (parsed_content.ok()) {
    o.set("content", std::move(parsed_content.value()));
  } else {
    o.set("content", JsonValue::make_object());
  }

  if (!quote_uid.empty()) {
    o.set("quote_uid", JsonValue::make_string(quote_uid));
  }
  o.set("status", JsonValue::make_string(status));
  o.set("revision", JsonValue::make_int(revision));
  o.set("parse_status", JsonValue::make_string(parse_status));
  if (raw_byte_len > 0) {
    o.set("raw_byte_len", JsonValue::make_int(raw_byte_len));
  }
  return o;
}

TypeClassification classify_raw_message_type(std::int64_t raw_type_code) {
  TypeClassification out;
  if (raw_type_code < 0) {
    out.base_type = raw_type_code;
    out.normalized_type = "unknown";
    out.known = false;
    return out;
  }
  const auto u = static_cast<std::uint64_t>(raw_type_code);
  out.base_type = static_cast<std::int64_t>(u & 0xffffffffULL);
  out.packed_subtype = static_cast<std::int64_t>(u >> 32);

  switch (out.base_type) {
    case 1:
      out.normalized_type = "text";
      out.known = true;
      break;
    case 3:
      out.normalized_type = "image";
      out.known = true;
      break;
    case 34:
      out.normalized_type = "voice";
      out.known = true;
      break;
    case 42:
      out.normalized_type = "contact_card";
      out.known = true;
      break;
    case 43:
      out.normalized_type = "video";
      out.known = true;
      break;
    case 47:
      out.normalized_type = "emoji";
      out.known = true;
      break;
    case 48:
      out.normalized_type = "location";
      out.known = true;
      break;
    case 49:
      out.normalized_type =
          out.packed_subtype > 0
              ? classify_appmsg_subtype(static_cast<int>(out.packed_subtype))
              : "app.other";
      out.known = true;
      break;
    case 50:
      out.normalized_type = "call";
      out.known = true;
      break;
    case 10000:
      out.normalized_type = "system";
      out.known = true;
      break;
    case 10002:
      out.normalized_type = "revoke";
      out.known = true;
      break;
    default:
      out.normalized_type = "unknown";
      out.known = false;
      break;
  }
  return out;
}

std::string classify_appmsg_subtype(int appmsg_type) {
  switch (appmsg_type) {
    case 3:
      return "app.music";
    case 5:
      return "app.link";
    case 6:
      return "app.file";
    case 19:
      return "app.chat_history";
    case 33:
    case 36:
      return "app.miniprogram";
    case 57:
      return "app.quote";
    case 2000:
      return "app.transfer";
    case 2001:
      return "app.redpacket";
    default:
      return "app.other";
  }
}

bool DomainNormalizer::is_group_conversation(std::string_view conv_id) const noexcept {
  return ends_with(conv_id, profile_.chatroom_suffix);
}

std::string DomainNormalizer::classify_conversation_kind(
    std::string_view conv_id,
    bool is_orphan) const {
  if (is_orphan || starts_with(conv_id, "orphan:")) {
    return "unknown";
  }
  if (is_group_conversation(conv_id)) {
    return "group";
  }
  if (profile_.system_usernames.count(std::string(conv_id)) > 0) {
    return "system";
  }
  return "direct";
}

Contact DomainNormalizer::normalize_contact(
    std::string_view account_id,
    const RawContactRow& raw) const {
  Contact c;
  c.account_id = std::string(account_id);
  c.username = sanitize_utf8(raw.username);
  c.alias = sanitize_utf8(raw.alias);
  c.remark = sanitize_utf8(raw.remark);
  c.nickname = sanitize_utf8(raw.nickname);
  c.display_name = derive_contact_display_name(c.remark, c.nickname, c.username);
  c.avatar_ref = sanitize_utf8(raw.avatar_url);

  if (is_group_conversation(c.username)) {
    c.kind = "chatroom";
  } else {
    if (profile_.is_official(c.username)) {
      c.kind = "official";
    } else if (profile_.system_usernames.count(c.username) > 0) {
      c.kind = "other";
    } else {
      c.kind = "person";
    }
  }

  JsonValue raw_obj = JsonValue::make_object();
  if (raw.has_contact_type) {
    raw_obj.set("contact_type", JsonValue::make_int(raw.contact_type));
  }
  if (!raw.unmapped.empty()) {
    raw_obj.set("unmapped_columns", unmapped_to_json_object(raw.unmapped));
  }
  c.raw_json = serialize_json(raw_obj, false);
  return c;
}

std::vector<Chatroom> DomainNormalizer::normalize_chatrooms(
    std::string_view account_id,
    const std::vector<RawChatroomRow>& raw_rooms,
    const std::vector<RawChatroomMemberRow>& raw_members,
    const std::map<std::string, Contact>& contacts_by_username) const {
  std::map<std::string, Chatroom> rooms_map;

  // Seed from @chatroom contacts first so display names are populated even if chatroom table is partial.
  for (const auto& [uname, contact] : contacts_by_username) {
    if (contact.kind == "chatroom") {
      Chatroom cr;
      cr.account_id = std::string(account_id);
      cr.username = uname;
      cr.name = contact.display_name;
      rooms_map[uname] = std::move(cr);
    }
  }

  for (const auto& r : raw_rooms) {
    const std::string uname = sanitize_utf8(r.username);
    if (uname.empty()) continue;
    Chatroom& cr = rooms_map[uname];
    cr.account_id = std::string(account_id);
    cr.username = uname;
    if (cr.name.empty()) {
      auto cit = contacts_by_username.find(uname);
      cr.name = (cit != contacts_by_username.end()) ? cit->second.display_name : uname;
    }
    cr.owner = sanitize_utf8(r.owner);

    if (!r.members_raw.empty()) {
      const auto members = split_by_delimiters(r.members_raw, profile_.chatroom_member_delimiters);
      const auto nicks =
          split_by_delimiters(r.display_names_raw, profile_.chatroom_member_delimiters);
      std::set<std::string> seen;
      for (std::size_t i = 0; i < members.size(); ++i) {
        const std::string mu = sanitize_utf8(members[i]);
        if (mu.empty() || !seen.insert(mu).second) continue;
        ChatroomMember m;
        m.username = mu;
        if (i < nicks.size()) {
          m.group_nickname = sanitize_utf8(nicks[i]);
        }
        cr.members.push_back(std::move(m));
      }
    }

    JsonValue raw_obj = JsonValue::make_object();
    if (!r.unmapped.empty()) {
      raw_obj.set("unmapped_columns", unmapped_to_json_object(r.unmapped));
    }
    cr.raw_json = serialize_json(raw_obj, false);
  }

  // Merge / override members from dedicated chatroom_member rows if present.
  for (const auto& rm : raw_members) {
    const std::string room_u = sanitize_utf8(rm.room_username);
    const std::string mem_u = sanitize_utf8(rm.member_username);
    if (room_u.empty() || mem_u.empty()) continue;

    Chatroom& cr = rooms_map[room_u];
    cr.account_id = std::string(account_id);
    cr.username = room_u;
    if (cr.name.empty()) {
      auto cit = contacts_by_username.find(room_u);
      cr.name = (cit != contacts_by_username.end()) ? cit->second.display_name : room_u;
    }

    const std::string gnick = sanitize_utf8(rm.group_nickname);
    auto existing = std::find_if(
        cr.members.begin(), cr.members.end(),
        [&](const ChatroomMember& m) { return m.username == mem_u; });
    if (existing == cr.members.end()) {
      cr.members.push_back(ChatroomMember{mem_u, gnick, "{}"});
      existing = cr.members.end() - 1;
    } else if (!gnick.empty()) {
      existing->group_nickname = gnick;
    }
    if (!rm.unmapped.empty()) {
      JsonValue obj = JsonValue::make_object();
      obj.set("unmapped_columns", unmapped_to_json_object(rm.unmapped));
      existing->raw_json = serialize_json(obj, false);
    }
  }

  std::vector<Chatroom> out;
  out.reserve(rooms_map.size());
  for (auto& kv : rooms_map) {
    out.push_back(std::move(kv.second));
  }
  return out;
}

Conversation DomainNormalizer::normalize_session(
    std::string_view account_id,
    const RawSessionRow& raw,
    const std::map<std::string, Contact>& contacts_by_username,
    const std::map<std::string, Chatroom>& chatrooms_by_username) const {
  Conversation conv;
  conv.account_id = std::string(account_id);
  conv.conv_id = sanitize_utf8(raw.username);
  conv.is_orphan = false;
  conv.kind = classify_conversation_kind(conv.conv_id, false);
  conv.last_activity = raw.last_timestamp;
  conv.summary = sanitize_utf8(raw.summary);
  conv.unread = raw.unread_count;

  if (auto cit = contacts_by_username.find(conv.conv_id); cit != contacts_by_username.end()) {
    conv.display_name = cit->second.display_name;
  } else if (auto grit = chatrooms_by_username.find(conv.conv_id);
             grit != chatrooms_by_username.end() && !grit->second.name.empty()) {
    conv.display_name = grit->second.name;
  } else {
    conv.display_name = conv.conv_id;
  }

  JsonValue raw_obj = JsonValue::make_object();
  if (raw.last_msg_type != 0) {
    raw_obj.set("last_msg_type", JsonValue::make_int(raw.last_msg_type));
  }
  if (!raw.last_msg_sender.empty()) {
    raw_obj.set("last_msg_sender", JsonValue::make_string(sanitize_utf8(raw.last_msg_sender)));
  }
  if (!raw.unmapped.empty()) {
    raw_obj.set("unmapped_columns", unmapped_to_json_object(raw.unmapped));
  }
  conv.raw_json = serialize_json(raw_obj, false);
  return conv;
}

Message DomainNormalizer::normalize_message(
    std::string_view account_id,
    std::string_view self_username,
    const RawMessageRow& raw) const {
  Message msg;
  msg.account_id = std::string(account_id);
  msg.conv_id = sanitize_utf8(raw.conv_id);
  msg.source_shard = raw.source_shard;
  msg.source_table = raw.source_table;
  msg.ts = raw.create_time;
  msg.sort_seq = raw.has_sort_seq ? raw.sort_seq : 0;
  msg.shard_order = raw.shard_order;
  msg.local_id = raw.local_id;
  msg.server_id = raw.has_server_id ? raw.server_id : 0;
  msg.raw_type_code = raw.raw_type_code;

  if (raw.has_server_id && raw.server_id != 0) {
    msg.msg_uid = compute_msg_uid_by_server_id(account_id, msg.conv_id, raw.server_id);
    msg.msg_uid_kind = "server_id";
  } else {
    msg.msg_uid = compute_msg_uid_fallback(
        account_id, msg.conv_id, raw.source_shard, raw.local_id, msg.ts);
    msg.msg_uid_kind = "local_fallback";
  }

  msg.sort_key = encode_sort_key(msg.ts, msg.sort_seq, msg.shard_order, msg.local_id);

  msg.is_self = raw.has_is_sender && (raw.is_sender == profile_.self_sender_value);
  if (raw.has_status && profile_.revoked_status_codes.count(raw.raw_status) > 0) {
    msg.status = "revoked";
  }

  const TypeClassification tc = classify_raw_message_type(raw.raw_type_code);
  msg.type = tc.normalized_type;
  if (tc.packed_subtype > 0) {
    msg.subtype = std::to_string(tc.packed_subtype);
  }
  if (!tc.known) {
    msg.parse_status = "unknown_type";
  }

  // 1) Prefer the primary body. A separate compressed body can also be
  // accompanied by whitespace or just a group sender prefix in the main column.
  const bool is_group = is_group_conversation(msg.conv_id);
  Span<const std::uint8_t> payload(raw.content_bytes);
  CompressionProbe comp = detect_compression_magic(payload);
  std::string_view raw_text_view;
  if (!payload.empty() && !comp.compressed) {
    raw_text_view = strip_nul_padding({reinterpret_cast<const char*>(payload.data()), payload.size()});
  }
  std::string prefix;
  if (!comp.compressed && !raw.compress_content_bytes.empty()) {
    std::string_view rest = raw_text_view;
    if (is_group && !msg.is_self) {
      try_split_group_sender_prefix(profile_, raw_text_view, prefix, rest);
    }
    if (trim_ws(rest).empty()) {
      payload = raw.compress_content_bytes;
      comp = detect_compression_magic(payload);
      if (!comp.compressed) {
        comp.compressed = true;
        comp.algorithm = "unknown_blob";
      }
      raw_text_view = {};
    } else {
      prefix.clear();
    }
  }

  std::string decoded;
  std::string decode_error;
  msg.was_compressed = comp.compressed;
  if (comp.algorithm == "zstd") {
    auto result = decompress_zstd(payload, max_decompressed_bytes_);
    if (result) {
      decoded = std::move(result.value());
      raw_text_view = strip_nul_padding(decoded);
    } else {
      decode_error = result.error().message;
      msg.parse_status = "decompress_failed";
    }
  } else if (comp.compressed) {
    msg.parse_status = "compressed_unsupported";
  }

  // 2) Resolve sender from metadata or the decoded content.
  std::string_view body_view = raw_text_view;

  if (is_group) {
    bool sender_resolved = false;
    for (GroupSenderStrategy strat : profile_.group_sender_strategies) {
      if (strat == GroupSenderStrategy::DedicatedColumn &&
          !raw.dedicated_sender_username.empty()) {
        msg.sender = sanitize_utf8(raw.dedicated_sender_username);
        msg.group_sender_source = group_sender_strategy_name(strat);
        sender_resolved = true;
        break;
      }
      if (strat == GroupSenderStrategy::Name2IdLookup &&
          !raw.name2id_sender_username.empty()) {
        msg.sender = sanitize_utf8(raw.name2id_sender_username);
        msg.group_sender_source = group_sender_strategy_name(strat);
        sender_resolved = true;
        break;
      }
      if (strat == GroupSenderStrategy::ContentPrefix && !msg.is_self) {
        std::string_view stripped = raw_text_view;
        if (!prefix.empty() || try_split_group_sender_prefix(profile_, raw_text_view, prefix, stripped)) {
          msg.sender = sanitize_utf8(prefix);
          msg.group_sender_source = group_sender_strategy_name(strat);
          body_view = stripped;
          sender_resolved = true;
          break;
        }
      }
    }
    if (sender_resolved && !msg.is_self &&
        msg.group_sender_source != group_sender_strategy_name(GroupSenderStrategy::ContentPrefix)) {
      std::string dup_sender;
      std::string_view stripped;
      if (try_split_group_sender_prefix(profile_, raw_text_view, dup_sender, stripped) &&
          dup_sender == msg.sender) {
        body_view = stripped;
      }
    }

    if (!sender_resolved) {
      if (msg.is_self) {
        msg.sender = self_username.empty() ? "self" : std::string(self_username);
        msg.group_sender_source = "self";
      } else {
        msg.sender = "";
        msg.group_sender_source = "unknown";
      }
    } else if (!self_username.empty() && msg.sender == self_username) {
      msg.is_self = true;
    }
  } else {
    if (msg.is_self) {
      msg.sender = self_username.empty() ? "self" : std::string(self_username);
    } else if (!raw.dedicated_sender_username.empty()) {
      msg.sender = sanitize_utf8(raw.dedicated_sender_username);
    } else if (!raw.name2id_sender_username.empty()) {
      msg.sender = sanitize_utf8(raw.name2id_sender_username);
    } else {
      msg.sender = msg.conv_id;
    }
  }

  // 3) Parse message payload according to compression / type classification.
  JsonValue content_obj = JsonValue::make_object();
  JsonValue raw_obj = JsonValue::make_object();
  raw_obj.set("type_code", JsonValue::make_int(raw.raw_type_code));
  if (raw.has_status) {
    raw_obj.set("raw_status", JsonValue::make_int(raw.raw_status));
  }
  if (!raw.unmapped.empty()) {
    raw_obj.set("unmapped_columns", unmapped_to_json_object(raw.unmapped));
  }
  if (!raw.packed_info_bytes.empty()) {
    raw_obj.set("packed_info_bytes",
                JsonValue::make_int(static_cast<std::int64_t>(raw.packed_info_bytes.size())));
  }

  if (comp.compressed) {
    raw_obj.set("compressed_raw_bytes", JsonValue::make_int(static_cast<std::int64_t>(payload.size())));
    raw_obj.set("compressed_magic", JsonValue::make_string(comp.magic_hex));
  }
  if (msg.parse_status == "compressed_unsupported" || msg.parse_status == "decompress_failed") {
    msg.raw_byte_len = static_cast<std::int64_t>(payload.size());
    content_obj.set("compressed", JsonValue::make_bool(true));
    content_obj.set("algorithm", JsonValue::make_string(comp.algorithm));
    content_obj.set("magic_hex", JsonValue::make_string(comp.magic_hex));
    content_obj.set("raw_bytes", JsonValue::make_int(msg.raw_byte_len));
    if (!decode_error.empty()) content_obj.set("parse_error", JsonValue::make_string(decode_error));
  } else if (tc.base_type == 49) {
    const AppMsgXmlResult xml_res = parse_appmsg_xml_safe(body_view);
    if (xml_res.status == XmlParseStatus::Ok) {
      msg.parse_status = "ok";
      if (xml_res.info.appmsg_type != 0) {
        msg.type = classify_appmsg_subtype(xml_res.info.appmsg_type);
        msg.subtype = std::to_string(xml_res.info.appmsg_type);
      }
      msg.content_text = !xml_res.info.title.empty() ? xml_res.info.title : xml_res.info.des;

      content_obj.set("appmsg_type", JsonValue::make_int(xml_res.info.appmsg_type));
      content_obj.set("title", JsonValue::make_string(xml_res.info.title));
      content_obj.set("des", JsonValue::make_string(xml_res.info.des));
      content_obj.set("url", JsonValue::make_string(xml_res.info.url));
      if (!xml_res.info.record_text.empty()) {
        content_obj.set("record_text", JsonValue::make_string(xml_res.info.record_text));
        if (msg.content_text.empty()) msg.content_text = xml_res.info.record_text;
      }
      if (!xml_res.info.file_name.empty()) {
        content_obj.set("file_name", JsonValue::make_string(xml_res.info.file_name));
      }
      if (!xml_res.info.file_ext.empty()) {
        content_obj.set("file_ext", JsonValue::make_string(xml_res.info.file_ext));
      }
      if (xml_res.info.file_size > 0) {
        content_obj.set("file_size", JsonValue::make_int(xml_res.info.file_size));
      }
      if (xml_res.info.has_quote) {
        if (msg.content_text.empty()) msg.content_text = xml_res.info.quote_content;
        JsonValue q = JsonValue::make_object();
        q.set("type", JsonValue::make_int(xml_res.info.quote_type));
        q.set("server_id", JsonValue::make_int(xml_res.info.quote_server_id));
        q.set("sender", JsonValue::make_string(xml_res.info.quote_sender));
        q.set("display_name", JsonValue::make_string(xml_res.info.quote_display_name));
        q.set("content", JsonValue::make_string(xml_res.info.quote_content));
        if (xml_res.info.quote_server_id != 0) {
          msg.quote_uid = compute_msg_uid_by_server_id(
              account_id, msg.conv_id, xml_res.info.quote_server_id);
          q.set("quote_uid", JsonValue::make_string(msg.quote_uid));
        }
        content_obj.set("quote", std::move(q));
      }
    } else {
      // Parse or security failure: preserve original text, mark parse_status, never drop!
      msg.parse_status = xml_parse_status_name(xml_res.status);
      msg.raw_byte_len = static_cast<std::int64_t>(body_view.size());
      msg.content_text = sanitize_utf8(body_view);
      content_obj.set("raw_xml", JsonValue::make_string(msg.content_text));
      content_obj.set("parse_error", JsonValue::make_string(xml_res.error_detail));
    }
  } else if (tc.base_type == 10002) {
    const std::string clean_body = sanitize_utf8(body_view);
    const RevokeSysMsgInfo rev_info = parse_sysmsg_xml_safe(body_view);
    if (rev_info.is_revoke_sysmsg) {
      msg.type = "revoke";
      msg.subtype = "revokemsg";
      msg.revoked_target_server_id = rev_info.target_server_id;
      msg.content_text = !rev_info.replace_msg.empty() ? rev_info.replace_msg : clean_body;
      content_obj.set("text", JsonValue::make_string(msg.content_text));
      if (rev_info.target_server_id != 0) {
        content_obj.set("revoked_server_id", JsonValue::make_int(rev_info.target_server_id));
      }
    } else if (!rev_info.sysmsg_type.empty()) {
      msg.type = "system.other";
      msg.subtype = rev_info.sysmsg_type;
      msg.content_text = clean_body;
      content_obj.set("text", JsonValue::make_string(clean_body));
    } else {
      msg.type = "revoke";
      msg.content_text = clean_body;
      content_obj.set("text", JsonValue::make_string(clean_body));
    }
  } else {
    const std::string clean_body = sanitize_utf8(body_view);
    msg.content_text = clean_body;
    content_obj.set("text", JsonValue::make_string(clean_body));
    if (!tc.known) {
      msg.raw_byte_len = static_cast<std::int64_t>(payload.size());
    }
  }

  msg.content_json = serialize_json(content_obj, false);
  msg.raw_json = serialize_json(raw_obj, false);

  // 4) Compute deterministic content_hash so edits / status changes increment revision+1.
  {
    DomainSha256 ch;
    ch.update_str("wxdt.msg_content.v1");
    ch.update_i64(msg.raw_type_code);
    ch.update_str(msg.status);
    ch.update_str(msg.sender);
    ch.update_u64(msg.is_self ? 1u : 0u);
    ch.update_u64(static_cast<std::uint64_t>(raw.content_bytes.size()));
    ch.update_bytes(raw.content_bytes.data(), raw.content_bytes.size());
    ch.update_u64(static_cast<std::uint64_t>(raw.compress_content_bytes.size()));
    ch.update_bytes(raw.compress_content_bytes.data(), raw.compress_content_bytes.size());
    msg.content_hash = ch.finish_hex128();
  }

  return msg;
}

}  // namespace wxdt
