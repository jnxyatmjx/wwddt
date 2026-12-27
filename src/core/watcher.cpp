#include "core/watcher.h"
#include <algorithm>
#include <set>

namespace wxdt {
namespace {
using namespace std::chrono;
using Clock = steady_clock;
using Fingerprints = std::map<std::string, SourceFingerprint>;

Fingerprints scan(const Account& account, bool& failed) {
  Fingerprints files;
  for (const auto& db : Discovery::list_sources(account.root_path)) {
    if (!SchemaProfile::wechat4_default().accepts(db)) continue;
    auto fp = SnapshotReader::read_fingerprint(db.path);
    if (!fp || fp.value().db_salt_len != CipherParams::kSaltSize) failed = true;
    else files.emplace(db.relative_path, fp.value());
  }
  if (files.empty()) failed = true;
  return files;
}

std::uint64_t activity(const Account& account) {
  std::uint64_t newest = 0;
  bool failed = false;
  for (const auto& pair : scan(account, failed)) {
    newest = std::max({newest, pair.second.db_mtime_ns, pair.second.wal_mtime_ns});
  }
  return newest;
}
}  // namespace

Result<void> Watcher::prepare() {
  const auto& cfg = options_;
  if (cfg.sync.root.empty() || cfg.poll.count() <= 0 || cfg.quiet.count() < 0 ||
      cfg.retry.count() <= 0 || cfg.reconcile.count() <= 0 || !selected_.empty())
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "Invalid watch settings"};
  DiscoveryOptions opts;
  opts.explicit_root = std::filesystem::absolute(cfg.sync.root);
  auto accounts = Discovery::discover(opts);
  if (!accounts) return accounts.error();
  if (auto r = SyncService::check_destination(cfg.sync.out, accounts.value()); !r) return r;
  std::set<std::string> wanted(cfg.accounts.begin(), cfg.accounts.end());
  std::uint64_t newest = 0;
  for (const auto& a : accounts.value()) {
    if (cfg.accounts.empty()) {
      auto time = activity(a);
      if (selected_.empty() || time > newest) {
        selected_ = {a};
        newest = time;
      }
    } else if (wanted.erase(a.account_id)) selected_.push_back(a);
  }
  if (!wanted.empty()) return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "Unknown account"};
  for (const auto& a : selected_) health_.try_emplace(a.account_id);
  auto store = Store::open_readwrite(path());
  if (!store) return store.error();
  if (auto r = prune_events(store.value().db()); !r) return r;
  return bus_.start(path());
}

Watcher::~Watcher() { stop(); }

void Watcher::start() {
  if (!workers_.empty()) return;
  for (const auto& a : selected_)
    workers_.emplace_back(&Watcher::run, this, a, workers_.empty());
}

void Watcher::stop() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
  }
  wake_.notify_all();
  for (auto& t : workers_) if (t.joinable()) t.join();
}

std::map<std::string, WatchHealth> Watcher::health() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return health_;
}

void Watcher::run(Account account, bool maintenance) {
  auto sync = options_.sync;
  sync.root = account.root_path;
  sync.incremental_mirrors = true;
  sync.probe_only = false;
  sync.stopping = &stopping_;
  WatchHealth state;
  Fingerprints observed;
  std::set<std::string> expected;
  for (const auto& db : account.db_files)
    if (SchemaProfile::wechat4_default().accepts(db)) expected.insert(db.relative_path);
  auto full_due = Clock::now() + options_.reconcile;
  auto prune_due = Clock::now() + minutes(1);
  auto quiet_until = Clock::now();
  bool pending = true, full = options_.full_on_start;
  auto delay = milliseconds(0);
  for (;;) {
    {
      std::unique_lock<std::mutex> lock(mutex_);
      if (wake_.wait_for(lock, delay, [&]{ return stopping_.load(); })) return;
    }
    delay = options_.poll;
    try {
      auto now = Clock::now();
      if (maintenance && now >= prune_due) {
        auto db = Store::open_readwrite(path());
        if (!db || !prune_events(db.value().db())) {
          state.last_error = "RetentionFailed";
          ++state.failures;
        }
        prune_due = now + minutes(1);
      }
      if (maintenance) delay = std::min(delay, ceil<milliseconds>(prune_due - now));
      bool failed = false;
      auto files = scan(account, failed);
      for (const auto& pair : files) expected.insert(pair.first);
      failed = failed || files.size() != expected.size();
      now = Clock::now();
      if (now >= full_due) full = true;
      if (observed != files) {
        if (state.syncs && !state.failures) quiet_until = now + options_.quiet;
        observed = std::move(files);
        pending = true;
      }
      if (!full && !failed && !state.failures) {
        delay = std::min(delay, ceil<milliseconds>(full_due - now));
        if (!pending) continue;
        if (quiet_until > now) {
          delay = std::min(delay, ceil<milliseconds>(quiet_until - now));
          continue;
        }
      }
      // Remember the pre-sync fingerprints. A change during sync must trigger another tick.
      sync.full = full || state.failures > 0;
      auto report = SyncService::run(sync);
      if (report) bus_.notify();
      // Missing private tokenizer support is permanent. A completed physical
      // check advances the sync clock and must not trigger a full retry loop.
      const bool index_gaps_only = report && report.value().accounts.size() == 1 &&
          report.value().accounts.front().probe.index_gaps &&
          !report.value().accounts.front().probe.has_sync_errors();
      if (!report || failed || (report.value().exit_code != ExitCode::Ok && !index_gaps_only)) {
        state.last_error = !report ? report.error().code_name() :
            (failed ? "SourceUnreadable" : "SyncDegraded");
        ++state.failures;
        if (!report) full = true; // mirror may have advanced past a rolled-back checkpoint
      } else {
        state.status = index_gaps_only ? kIndexGapsStatus : "ok";
        state.last_sync = current_utc_iso8601();
        state.last_error.clear();
        state.failures = 0;
        ++state.syncs;
        if (sync.full) {
          ++state.full_syncs;
          full_due = Clock::now() + options_.reconcile;
        }
        pending = full = false;
        delay = std::min(delay, ceil<milliseconds>(full_due - Clock::now()));
      }
    } catch (const std::exception&) {
      state.last_error = "SyncFailed";
      ++state.failures;
      full = true;
    }
    if (state.failures > 0) state.status = "failed";
    state.degraded = state.status != "ok";
    if (state.failures > 0)
      delay = std::min(milliseconds(30000), options_.retry * (1 << std::min(10, state.failures - 1)));
    std::lock_guard<std::mutex> lock(mutex_);
    health_.at(account.account_id) = state;
  }
}
}  // namespace wxdt
