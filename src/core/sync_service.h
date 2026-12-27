#pragma once

#include <atomic>
#include "core/keystore.h"
#include "core/store.h"

namespace wxdt {

struct SyncOptions {
  std::filesystem::path root;
  std::filesystem::path out = default_cache_dir();
  std::filesystem::path keystore = default_config_dir();
  bool full = false;
  bool probe_only = false;
  bool incremental_mirrors = false;
  std::atomic<bool>* stopping = nullptr;
};

struct AccountSyncResult {
  ProbeReport probe;
  std::size_t contacts = 0;
  std::size_t chatrooms = 0;
  std::size_t sessions = 0;
  std::size_t new_rows = 0;
  std::size_t window_checked = 0;
  std::size_t window_changed = 0;
  std::size_t unknown_types = 0;
  std::size_t compressed = 0;
  std::size_t xml_errors = 0;
  UpsertBatchStats messages;
  MediaUpsertStats media;
};

struct SyncReport {
  ExitCode exit_code = ExitCode::Ok;
  std::vector<AccountSyncResult> accounts;
};

class SyncService {
 public:
  static Result<void> check_destination(const std::filesystem::path& path,
                                        const std::vector<Account>& accounts);
  // Probe mode uses temporary mirrors and never opens the normalized store.
  static Result<SyncReport> run(const SyncOptions& options);
};

}  // namespace wxdt
