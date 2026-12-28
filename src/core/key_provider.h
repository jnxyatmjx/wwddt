#pragma once

#include <array>
#include <filesystem>
#include <functional>
#include <istream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "core/error.h"
#include "core/kdf.h"
#include "core/platform.h"

namespace wxdt {

struct KeyMaterial {
  SecureBuffer secret;
  // Optional hints when imported from structured "salt -> key" or "db_path -> key" exports.
  std::string hint_salt_hex;
  std::string hint_db;
  std::string kind = "db";
};

// Keep declared forms separate from inputs requiring automatic detection.
struct WxkitKey {
  std::string relative_path;
  std::optional<KeyForm> form;
  SecureBuffer secret;
  std::array<std::uint8_t, CipherParams::kSaltSize> salt{};
  std::string error;
};

struct WxkitExport {
  std::string wxid;
  std::vector<WxkitKey> keys;
};

using KeyInput = std::variant<std::vector<KeyMaterial>, WxkitExport>;

// Extension boundary per DESIGN.md 2.3 & 4.2.
// P1 implements ImportProvider only; automatic acquisition providers are out of scope
// and only reserved at the registry level.
class KeyProvider {
 public:
  virtual ~KeyProvider() = default;
  virtual std::string name() const = 0;
  virtual Result<KeyInput> acquire() = 0;
};

class ImportProvider final : public KeyProvider {
 public:
  static ImportProvider from_file(std::filesystem::path file_path);
  static ImportProvider from_stream(std::istream& stream);

  // Parses raw/passphrase key material from plain text or JSON export formats.
  static Result<KeyInput> parse_text(std::string_view content);

  std::string name() const override { return "imported"; }
  Result<KeyInput> acquire() override;

 private:
  enum class Mode { File, Stream };
  Mode mode_ = Mode::File;
  std::filesystem::path file_path_;
  std::istream* stream_ = nullptr;
};

class KeyProviderRegistry {
 public:
  void register_provider(std::unique_ptr<KeyProvider> provider);
  KeyProvider* find(std::string_view provider_name) const noexcept;
  std::vector<std::string> list_names() const;

 private:
  std::vector<std::unique_ptr<KeyProvider>> providers_;
};

}  // namespace wxdt
