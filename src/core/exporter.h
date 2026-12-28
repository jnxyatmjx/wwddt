#pragma once

#include <cstddef>
#include "core/search_index.h"

namespace wxdt {

struct ExportOptions {
  MessageFilter filter;
  std::filesystem::path out;
  std::string format = "ndjson";
  bool include_raw = false;
  bool bom = false;
  bool force = false;
  bool embed_media = false;
  std::size_t max_embed_bytes = 2 * 1024 * 1024;
  std::filesystem::path keystore = default_config_dir();
};

struct ExportReport {
  std::filesystem::path manifest;
  std::int64_t count = 0;
  std::string sha256;
  bool degraded = false;
};

class Exporter {
 public:
  static Result<ExportReport> run(const Store& store, const ExportOptions& options);
};

}  // namespace wxdt
