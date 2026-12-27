#pragma once

#include "core/watcher.h"

namespace wxdt {
struct HttpOptions {
  std::string bind = "127.0.0.1";
  std::uint16_t port = 0;
  std::filesystem::path token_file = default_config_dir() / "serve.token";
  std::size_t max_connections = 32, queue_capacity = 1000;
  std::chrono::milliseconds heartbeat{15000}, timeout{10000};
};

class HttpServer {
 public:
  explicit HttpServer(Watcher& watcher, HttpOptions options = {});
  ~HttpServer();
  Result<std::uint16_t> start();
  void stop();
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}  // namespace wxdt
