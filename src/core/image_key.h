#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>

#include "core/platform.h"

namespace wxdt {

constexpr std::size_t kMaxImageKeyInput = 64 * 1024;

struct ImageKey {
  std::array<std::uint8_t, 16> aes{};
  std::uint8_t xor_byte = 0;
  bool has_xor = false;

  ~ImageKey() {
    secure_zero(aes.data(), aes.size());
    secure_zero(&xor_byte, sizeof(xor_byte));
  }
};

struct ImageKeySummary {
  std::string account;
  bool has_xor = false;
  std::string imported_at;
};

}  // namespace wxdt
