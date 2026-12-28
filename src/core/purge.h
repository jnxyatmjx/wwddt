#pragma once

#include <cstdint>
#include <filesystem>
#include <vector>

#include "core/error.h"

namespace wxdt {

struct PurgeOptions {
  std::filesystem::path cache, keystore, source;
  bool include_keys = false;
  bool execute = false;
};

struct PurgeItem {
  std::filesystem::path path;
  std::uintmax_t bytes;
};

struct PurgeReport {
  std::vector<PurgeItem> targets;
  std::uintmax_t total_bytes = 0;
  std::uintmax_t freed_bytes = 0;
};

Result<PurgeReport> purge(const PurgeOptions& options);

}  // namespace wxdt
