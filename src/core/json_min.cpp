#include "core/json_min.h"

#include <cctype>
#include <charconv>
#include <cstdio>

namespace wxdt {

namespace {

class JsonParser {
 public:
  JsonParser(std::string_view src, std::size_t max_items, bool strict_integers)
      : src_(src), max_items_(max_items), strict_integers_(strict_integers) {}

  Result<JsonValue> parse_root() {
    skip_ws();
    auto res = parse_value(0);
    if (!res.ok()) {
      return res.error();
    }
    skip_ws();
    if (pos_ != src_.size()) {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                   "Unexpected trailing characters in JSON"};
    }
    return res;
  }

 private:
  static constexpr int kMaxDepth = 32;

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

  Result<JsonValue> parse_value(int depth) {
    if (depth > kMaxDepth) {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                   "JSON nesting depth limit exceeded"};
    }
    skip_ws();
    if (pos_ >= src_.size()) {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                   "Unexpected end of JSON input"};
    }
    const char c = src_[pos_];
    if (c == '"') {
      auto s = parse_string();
      if (!s.ok()) return s.error();
      return JsonValue::make_string(std::move(s.value()));
    }
    if (c == '{') {
      return parse_object(depth + 1);
    }
    if (c == '[') {
      return parse_array(depth + 1);
    }
    if (c == 't') {
      if (src_.substr(pos_, 4) == "true") {
        pos_ += 4;
        return JsonValue::make_bool(true);
      }
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Invalid token in JSON"};
    }
    if (c == 'f') {
      if (src_.substr(pos_, 5) == "false") {
        pos_ += 5;
        return JsonValue::make_bool(false);
      }
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Invalid token in JSON"};
    }
    if (c == 'n') {
      if (src_.substr(pos_, 4) == "null") {
        pos_ += 4;
        return JsonValue::make_null();
      }
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Invalid token in JSON"};
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return parse_number();
    }
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Unexpected character in JSON"};
  }

  static void append_utf8(std::string& out, std::uint32_t cp) {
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

  bool parse_hex4(std::uint32_t& out_val) {
    if (pos_ + 4 > src_.size()) return false;
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const int nib = hex_nibble(src_[pos_ + static_cast<std::size_t>(i)]);
      if (nib < 0) return false;
      v = (v << 4) | static_cast<std::uint32_t>(nib);
    }
    pos_ += 4;
    out_val = v;
    return true;
  }

  Result<std::string> parse_string() {
    ++pos_;  // skip opening '"'
    std::string out;
    if (strict_integers_) out.reserve(64);
    while (pos_ < src_.size()) {
      const char c = src_[pos_++];
      if (c == '"') {
        return out;
      }
      if (static_cast<unsigned char>(c) < 0x20u) {
        secure_zero_string(out);
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                     "Unescaped control character in JSON string"};
      }
      if (c == '\\') {
        if (pos_ >= src_.size()) {
          secure_zero_string(out);
          return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                       "Unterminated escape in JSON string"};
        }
        const char esc = src_[pos_++];
        switch (esc) {
          case '"':
            out.push_back('"');
            break;
          case '\\':
            out.push_back('\\');
            break;
          case '/':
            out.push_back('/');
            break;
          case 'b':
            out.push_back('\b');
            break;
          case 'f':
            out.push_back('\f');
            break;
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          case 'u': {
            std::uint32_t u1 = 0;
            if (!parse_hex4(u1)) {
              secure_zero_string(out);
              return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                           "Invalid \\uXXXX escape in JSON"};
            }
            if (u1 >= 0xd800u && u1 <= 0xdbffu) {
              if (pos_ + 2 <= src_.size() && src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                pos_ += 2;
                std::uint32_t u2 = 0;
                if (!parse_hex4(u2) || u2 < 0xdc00u || u2 > 0xdfffu) {
                  secure_zero_string(out);
                  return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                               "Invalid UTF-16 surrogate pair in JSON"};
                }
                const std::uint32_t cp =
                    0x10000u + (((u1 - 0xd800u) << 10) | (u2 - 0xdc00u));
                append_utf8(out, cp);
              } else {
                secure_zero_string(out);
                return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                             "Unpaired high surrogate in JSON"};
              }
            } else {
              append_utf8(out, u1);
            }
            break;
          }
          default:
            secure_zero_string(out);
            return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                         "Invalid escape sequence in JSON"};
        }
      } else {
        out.push_back(c);
      }
    }
    secure_zero_string(out);
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                 "Unterminated JSON string"};
  }

  Result<JsonValue> parse_number() {
    const std::size_t start = pos_;
    if (src_[pos_] == '-') ++pos_;
    if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Invalid JSON number"};
    }
    const auto digits = pos_;
    while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
      ++pos_;
    }
    if (strict_integers_) {
      if (pos_ - digits > 1 && src_[digits] == '0')
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Leading zero in integer"};
      std::uint64_t value = 0;
      auto parsed = std::from_chars(src_.data() + start, src_.data() + pos_, value);
      if (parsed.ec != std::errc{})
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Expected unsigned integer"};
      if (value > INT64_MAX) return JsonValue::make_uint(value);
      return JsonValue::make_int(static_cast<std::int64_t>(value));
    }
    if (pos_ < src_.size() && (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
      // Fractional/exponent numbers are skipped and stored truncated to 0 if ever present.
      while (pos_ < src_.size() &&
             (std::isdigit(static_cast<unsigned char>(src_[pos_])) ||
              src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E' ||
              src_[pos_] == '+' || src_[pos_] == '-')) {
        ++pos_;
      }
      return JsonValue::make_int(0);
    }
    const std::string token(src_.substr(start, pos_ - start));
    char* endp = nullptr;
    const long long val = std::strtoll(token.c_str(), &endp, 10);
    if (endp == nullptr || *endp != '\0') {
      return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Invalid integer in JSON"};
    }
    return JsonValue::make_int(static_cast<std::int64_t>(val));
  }

  Result<JsonValue> parse_array(int depth) {
    ++pos_;  // '['
    JsonValue arr = JsonValue::make_array();
    skip_ws();
    if (pos_ < src_.size() && src_[pos_] == ']') {
      ++pos_;
      return arr;
    }
    while (pos_ < src_.size()) {
      if (max_items_ && arr.as_array().size() >= max_items_) {
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "JSON array too large"};
      }
      auto elem = parse_value(depth);
      if (!elem.ok()) return elem.error();
      arr.push(std::move(elem.value()));
      skip_ws();
      if (pos_ < src_.size() && src_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (pos_ < src_.size() && src_[pos_] == ']') {
        ++pos_;
        return arr;
      }
      break;
    }
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Malformed JSON array"};
  }

  Result<JsonValue> parse_object(int depth) {
    ++pos_;  // '{'
    JsonValue obj = JsonValue::make_object();
    skip_ws();
    if (pos_ < src_.size() && src_[pos_] == '}') {
      ++pos_;
      return obj;
    }
    std::size_t members = 0;
    while (pos_ < src_.size()) {
      if (max_items_ && ++members > max_items_) {
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "JSON object too large"};
      }
      skip_ws();
      if (pos_ >= src_.size() || src_[pos_] != '"') {
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                     "Expected string key in JSON object"};
      }
      auto key = parse_string();
      if (!key.ok()) return key.error();
      skip_ws();
      if (pos_ >= src_.size() || src_[pos_] != ':') {
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted,
                     "Expected ':' after key in JSON object"};
      }
      ++pos_;
      auto val = parse_value(depth);
      if (!val.ok()) return val.error();
      if (strict_integers_ && obj.get(key.value()))
        return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Duplicate JSON field"};
      obj.set(std::move(key.value()), std::move(val.value()));
      skip_ws();
      if (pos_ < src_.size() && src_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (pos_ < src_.size() && src_[pos_] == '}') {
        ++pos_;
        return obj;
      }
      break;
    }
    return Error{ErrorLayer::KeyStore, ErrorCode::StoreCorrupted, "Malformed JSON object"};
  }

  std::string_view src_;
  std::size_t max_items_;
  bool strict_integers_;
  std::size_t pos_ = 0;
};

template <typename Output>
void append_escaped(Output& out, std::string_view s);

template <typename Output>
void serialize_impl(const JsonValue& v, Output& out, bool pretty, int indent) {
  const auto write_indent = [&](int lvl) {
    if (pretty) {
      out.append(static_cast<std::size_t>(lvl * 2), ' ');
    }
  };
  switch (v.kind()) {
    case JsonValue::Kind::Null:
      out.append("null");
      break;
    case JsonValue::Kind::Bool:
      out.append(v.as_bool() ? "true" : "false");
      break;
    case JsonValue::Kind::Int:
      out.append(std::to_string(v.as_int()));
      break;
    case JsonValue::Kind::Uint:
      out.append(std::to_string(v.as_uint()));
      break;
    case JsonValue::Kind::String:
      out.push_back('"');
      append_escaped(out, v.as_string());
      out.push_back('"');
      break;
    case JsonValue::Kind::Array: {
      const auto& arr = v.as_array();
      if (arr.empty()) {
        out.append("[]");
        break;
      }
      out.push_back('[');
      if (pretty) out.push_back('\n');
      for (std::size_t i = 0; i < arr.size(); ++i) {
        write_indent(indent + 1);
        serialize_impl(arr[i], out, pretty, indent + 1);
        if (i + 1 < arr.size()) out.push_back(',');
        if (pretty) out.push_back('\n');
      }
      write_indent(indent);
      out.push_back(']');
      break;
    }
    case JsonValue::Kind::Object: {
      const auto& obj = v.as_object();
      if (obj.empty()) {
        out.append("{}");
        break;
      }
      out.push_back('{');
      if (pretty) out.push_back('\n');
      for (std::size_t i = 0; i < obj.size(); ++i) {
        write_indent(indent + 1);
        out.push_back('"');
        append_escaped(out, obj[i].first);
        out.append(pretty ? "\": " : "\":");
        serialize_impl(obj[i].second, out, pretty, indent + 1);
        if (i + 1 < obj.size()) out.push_back(',');
        if (pretty) out.push_back('\n');
      }
      write_indent(indent);
      out.push_back('}');
      break;
    }
  }
}

template <typename Output>
void append_escaped(Output& out, std::string_view s) {
  for (char ch : s) {
    const auto uc = static_cast<unsigned char>(ch);
    switch (ch) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      default:
        if (uc < 0x20u) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(uc));
          out.append(buf);
        } else {
          out.push_back(ch);
        }
        break;
    }
  }
}

// Count first so serialization never reallocates a buffer containing secrets.
struct JsonSize {
  std::size_t bytes = 0;
  void push_back(char) { ++bytes; }
  void append(std::string_view text) { bytes += text.size(); }
  void append(std::size_t n, char) { bytes += n; }
};

}  // namespace

std::string json_escape_string(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  append_escaped(out, s);
  return out;
}

Result<JsonValue> parse_json(std::string_view input, std::size_t max_items, bool strict_integers) {
  // Skip UTF-8 BOM if present.
  if (input.size() >= 3 &&
      static_cast<unsigned char>(input[0]) == 0xefu &&
      static_cast<unsigned char>(input[1]) == 0xbbu &&
      static_cast<unsigned char>(input[2]) == 0xbfu) {
    input.remove_prefix(3);
  }
  JsonParser parser(input, max_items, strict_integers);
  return parser.parse_root();
}

std::string serialize_json(const JsonValue& value, bool pretty, bool preallocate) {
  std::string out;
  if (preallocate) {
    JsonSize size;
    serialize_impl(value, size, pretty, 0);
    out.reserve(size.bytes + (pretty ? 1 : 0));
  }
  serialize_impl(value, out, pretty, 0);
  if (pretty) {
    out.push_back('\n');
  }
  return out;
}

}  // namespace wxdt
