#pragma once
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/watcher.h"

namespace wxdt {
struct Response {
  Response() = default;
  Response(int s, std::string b) : status(s), body(std::move(b)) {}

  int status = 200;
  std::string body = {};
  bool stream = false;
  std::optional<std::int64_t> cursor = {};
  std::string content_type = "application/json; charset=utf-8";
  std::string cache_control = "no-store";
  std::vector<std::pair<std::string, std::string>> headers = {};
  bool suppress_body = false;
  bool omit_content_length = false;
  bool has_content_length_override = false;
  std::uint64_t content_length_override = 0;
  std::filesystem::path stream_file = {};
  std::uint64_t stream_offset = 0;
  std::uint64_t stream_length = 0;
};

Response http_error(int status);

Response route(Watcher& watcher,
               std::string_view method,
               std::string_view target,
               const std::map<std::string, std::string>& req_headers,
               std::atomic<bool>& stopping);

Response route(Watcher& watcher,
               std::string_view target,
               const std::optional<std::string>& last_id,
               std::atomic<bool>& stopping);
}  // namespace wxdt
