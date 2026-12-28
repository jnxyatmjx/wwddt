#include "core/key_provider.h"

#include <algorithm>

#include "core/json_min.h"

namespace wxdt {

namespace {

bool is_hex_string(std::string_view sv) noexcept {
  if (sv.empty()) return false;
  for (char c : sv) {
    if (hex_nibble(c) < 0) return false;
  }
  return true;
}

constexpr std::size_t kMaxInputBytes = 4 * 1024 * 1024;
constexpr std::size_t kMaxEntries = 1024;

bool valid_relative_path(std::string_view path) {
  if (path.empty() || path.find(':') != std::string_view::npos) return false;
  for (unsigned char c : path) {
    if (c < 0x20 || c == 0x7f) return false;
  }
  for (;;) {
    const auto slash = path.find('/');
    const auto part = path.substr(0, slash);
    if (part.empty() || part == "." || part == "..") return false;
    if (slash == std::string_view::npos) return true;
    path.remove_prefix(slash + 1);
  }
}

std::string_view string_field(const JsonValue& node, std::string_view name) {
  const auto* v = node.get(name);
  return v && v->is_string() ? std::string_view(v->as_string()) : std::string_view{};
}

Result<KeyInput> parse_wxkit(const JsonValue& root, const JsonValue& keys) {
  if (keys.as_object().empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput, "Empty wxkit keys object"};
  }
  WxkitExport batch;
  batch.wxid = string_field(root, "wxid");
  for (const auto& [path, node] : keys.as_object()) {
    auto& item = batch.keys.emplace_back();
    item.relative_path = path;
    std::replace(item.relative_path.begin(), item.relative_path.end(), '\\', '/');
    KeyForm form;
    if (parse_key_form(string_field(node, "mode"), form)) item.form = form;
    const auto key = string_field(node, "key_hex");
    const auto salt = string_field(node, "salt_hex");
    std::vector<std::uint8_t> decoded;
    if (!valid_relative_path(item.relative_path)) {
      item.relative_path = "<invalid>";
      item.error = "Invalid relative path";
    } else if (!item.form) {
      item.error = "Invalid mode";
    } else if (key.size() != 2 * CipherParams::kKeySize || !is_hex_string(key)) {
      item.error = "Expected 64 hex digits for key";
    } else if (salt.size() != 2 * item.salt.size() || !hex_to_bytes(salt, decoded)) {
      item.error = "Expected 32 hex digits for salt";
    } else {
      std::copy(decoded.begin(), decoded.end(), item.salt.begin());
      hex_to_bytes(key, decoded);
      item.secret = SecureBuffer(decoded.data(), decoded.size());
      secure_zero(decoded.data(), decoded.size());
    }
  }
  return KeyInput{std::move(batch)};
}

std::string_view trim_ws(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' ||
                         sv.front() == '\r' || sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' ||
                         sv.back() == '\r' || sv.back() == '\n')) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool ends_with_ci_db(std::string_view s) noexcept {
  if (s.size() < 3) return false;
  const std::string_view tail = s.substr(s.size() - 3);
  return tail[0] == '.' &&
         (tail[1] == 'd' || tail[1] == 'D') &&
         (tail[2] == 'b' || tail[2] == 'B');
}

Result<void> append_from_json_node(
    const JsonValue& node,
    std::vector<KeyMaterial>& out) {
  if (out.size() >= kMaxEntries) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput, "More than 1024 keys"};
  }
  if (node.is_string()) {
    const std::string& s = node.as_string();
    if (!s.empty()) {
      KeyMaterial km;
      km.secret.assign_from(s);
      out.push_back(std::move(km));
    }
    return Result<void>::success();
  }
  if (node.is_array()) {
    for (const auto& elem : node.as_array()) {
      auto r = append_from_json_node(elem, out);
      if (!r.ok()) return r;
    }
    return Result<void>::success();
  }
  if (node.is_object()) {
    if (const JsonValue* keys_arr = node.get("keys"); keys_arr != nullptr && keys_arr->is_array()) {
      return append_from_json_node(*keys_arr, out);
    }

    const JsonValue* secret_field = node.get("key");
    if (secret_field == nullptr) secret_field = node.get("passphrase");
    if (secret_field == nullptr) secret_field = node.get("enc_key");

    if (secret_field != nullptr && secret_field->is_string()) {
      if (!secret_field->as_string().empty()) {
        KeyMaterial km;
        km.secret.assign_from(secret_field->as_string());
        if (const JsonValue* salt_v = node.get("salt"); salt_v != nullptr && salt_v->is_string()) {
          km.hint_salt_hex = salt_v->as_string();
        }
        if (const JsonValue* db_v = node.get("db"); db_v != nullptr && db_v->is_string()) {
          km.hint_db = db_v->as_string();
        } else if (const JsonValue* path_v = node.get("path");
                   path_v != nullptr && path_v->is_string()) {
          km.hint_db = path_v->as_string();
        }
        if (const JsonValue* kind_v = node.get("kind"); kind_v != nullptr && kind_v->is_string()) {
          km.kind = kind_v->as_string();
        }
        out.push_back(std::move(km));
      }
      return Result<void>::success();
    }

    // Map format: { "<32-hex-salt or db_path>": "<secret>", ... }
    for (const auto& [k, v] : node.as_object()) {
      if (v.is_string() && !v.as_string().empty()) {
        if (out.size() >= kMaxEntries) {
          return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput, "More than 1024 keys"};
        }
        KeyMaterial km;
        km.secret.assign_from(v.as_string());
        if (k.size() == 32 && is_hex_string(k)) {
          km.hint_salt_hex = k;
        } else {
          km.hint_db = k;
        }
        out.push_back(std::move(km));
      } else if (v.is_object()) {
        const std::size_t before = out.size();
        auto r = append_from_json_node(v, out);
        if (!r.ok()) return r;
        for (std::size_t i = before; i < out.size(); ++i) {
          if (k.size() == 32 && is_hex_string(k) && out[i].hint_salt_hex.empty()) {
            out[i].hint_salt_hex = k;
          } else if (out[i].hint_db.empty()) {
            out[i].hint_db = k;
          }
        }
      }
    }
    return Result<void>::success();
  }
  return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput,
               "Unsupported JSON structure in key import input"};
}

}  // namespace

ImportProvider ImportProvider::from_file(std::filesystem::path file_path) {
  ImportProvider p;
  p.mode_ = Mode::File;
  p.file_path_ = std::move(file_path);
  return p;
}

ImportProvider ImportProvider::from_stream(std::istream& stream) {
  ImportProvider p;
  p.mode_ = Mode::Stream;
  p.stream_ = &stream;
  return p;
}

Result<KeyInput> ImportProvider::parse_text(std::string_view content) {
  if (content.size() > kMaxInputBytes) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput, "Key input exceeds 4 MiB"};
  }
  // Strip optional UTF-8 BOM.
  if (content.size() >= 3 &&
      static_cast<unsigned char>(content[0]) == 0xefu &&
      static_cast<unsigned char>(content[1]) == 0xbbu &&
      static_cast<unsigned char>(content[2]) == 0xbfu) {
    content.remove_prefix(3);
  }

  const std::string_view trimmed = trim_ws(content);
  if (trimmed.empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput,
                 "Key input is empty"};
  }

  std::vector<KeyMaterial> out;
  if (trimmed.front() == '{' || trimmed.front() == '[') {
    auto json_res = parse_json(trimmed, kMaxEntries);
    if (!json_res.ok()) {
      return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput,
                   "Invalid JSON key input or more than 1024 entries"};
    }
    const auto* keys = json_res.value().get("keys");
    if (keys && keys->is_object()) {
      return parse_wxkit(json_res.value(), *keys);
    }
    auto app_res = append_from_json_node(json_res.value(), out);
    if (!app_res.ok()) {
      return app_res.error();
    }
  } else {
    std::size_t pos = 0;
    while (pos < content.size()) {
      std::size_t eol = content.find('\n', pos);
      if (eol == std::string_view::npos) {
        eol = content.size();
      }
      std::string_view line = content.substr(pos, eol - pos);
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }
      pos = eol + 1;

      if (line.empty()) {
        continue;
      }

      if (out.size() >= kMaxEntries) {
        return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput, "More than 1024 keys"};
      }
      // Check structured "32-hex-salt:secret" or "path.db:64-hex-key" (or '=').
      const std::size_t sep = line.find_first_of(":=");
      if (sep != std::string_view::npos && sep > 0 && sep + 1 < line.size()) {
        const std::string_view lhs = trim_ws(line.substr(0, sep));
        const std::string_view rhs = trim_ws(line.substr(sep + 1));
        if (lhs.size() == 32 && is_hex_string(lhs) && !rhs.empty()) {
          KeyMaterial km;
          km.hint_salt_hex = std::string(lhs);
          km.secret.assign_from(rhs);
          out.push_back(std::move(km));
          continue;
        }
        if (ends_with_ci_db(lhs) &&
            ((rhs.size() == 64 || rhs.size() == 96) && is_hex_string(rhs))) {
          KeyMaterial km;
          km.hint_db = std::string(lhs);
          km.secret.assign_from(rhs);
          out.push_back(std::move(km));
          continue;
        }
      }

      KeyMaterial km;
      km.secret.assign_from(line);
      out.push_back(std::move(km));
    }
  }

  if (out.empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput,
                 "No usable key material found in input"};
  }
  return KeyInput{std::move(out)};
}

Result<KeyInput> ImportProvider::acquire() {
  if (mode_ == Mode::File) {
    auto bytes_res = read_shared_file_prefix(file_path_, kMaxInputBytes + 1, nullptr);
    if (!bytes_res.ok()) {
      return bytes_res.error();
    }
    auto& bytes = bytes_res.value();
    const std::string_view sv(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    auto parsed = parse_text(sv);
    if (!bytes.empty()) {
      secure_zero(bytes.data(), bytes.size());
    }
    return parsed;
  }

  if (stream_ == nullptr) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput,
                 "Null input stream for ImportProvider"};
  }
  SecureBuffer raw(kMaxInputBytes + 1);
  stream_->read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
  if (stream_->bad() || (stream_->fail() && !stream_->eof())) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InvalidKeyInput, "Failed to read key input"};
  }
  return parse_text(raw.as_string_view().substr(0, static_cast<std::size_t>(stream_->gcount())));
}

void KeyProviderRegistry::register_provider(std::unique_ptr<KeyProvider> provider) {
  if (!provider) return;
  for (auto& existing : providers_) {
    if (existing->name() == provider->name()) {
      existing = std::move(provider);
      return;
    }
  }
  providers_.push_back(std::move(provider));
}

KeyProvider* KeyProviderRegistry::find(std::string_view provider_name) const noexcept {
  for (const auto& p : providers_) {
    if (p->name() == provider_name) {
      return p.get();
    }
  }
  return nullptr;
}

std::vector<std::string> KeyProviderRegistry::list_names() const {
  std::vector<std::string> names;
  names.reserve(providers_.size());
  for (const auto& p : providers_) {
    names.push_back(p->name());
  }
  return names;
}

}  // namespace wxdt
