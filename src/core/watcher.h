#pragma once

#include "core/events.h"
#include "core/sync_service.h"

namespace wxdt {

struct WatchOptions {
  SyncOptions sync;
  std::vector<std::string> accounts;
  std::chrono::milliseconds poll{1000}, quiet{200}, reconcile{3600000}, retry{500};
  bool full_on_start = true;
};

struct WatchHealth {
  std::string last_sync, last_error;
  std::string status = "pending";
  std::int64_t syncs = 0, full_syncs = 0;
  int failures = 0;
  bool degraded = false;
};

class Watcher {
 public:
  explicit Watcher(WatchOptions options) : options_(std::move(options)) {}
  ~Watcher();
  // Prepare before subscribing so console consumers can observe the startup sync.
  Result<void> prepare();
  void start();
  void stop();
  std::map<std::string, WatchHealth> health() const;
  EventBus& bus() { return bus_; }
  const std::filesystem::path& keystore() const { return options_.sync.keystore; }
  std::filesystem::path path() const { return options_.sync.out / "store.db"; }
 private:
  void run(Account account, bool maintenance);
  WatchOptions options_;
  std::vector<Account> selected_;
  EventBus bus_;
  mutable std::mutex mutex_;
  std::condition_variable wake_;
  std::atomic<bool> stopping_{false};
  std::map<std::string, WatchHealth> health_;
  std::vector<std::thread> workers_;
};

}  // namespace wxdt
