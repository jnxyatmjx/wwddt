#pragma once

#include "core/store.h"
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>

namespace wxdt {

struct EventRange {
  std::int64_t first = 0, last = 0;
  // Zero is the initial position of a fresh log.
  bool expired(std::int64_t cursor) const {
    if (cursor == last) return false;
    if (cursor == 0 && first == 1) return false;
    return cursor > last || !first || cursor < first;
  }
};

struct Event {
  std::int64_t cursor;
  std::string type, data;
};

Result<void> initialize_events(SqliteDb& db);
Result<void> prune_events(SqliteDb& db, std::int64_t max_rows = 1000000, int days = 7);
Result<EventRange> event_range(const SqliteDb& db);
// Reads one short snapshot. A reset replaces the batch if retention overtook the reader.
Result<std::vector<Event>> read_events(SqliteDb& db, std::int64_t after,
                                       std::int64_t through = INT64_MAX);

class Subscription {
 public:
  std::int64_t boundary() const { return boundary_; }
  // A timeout returns nullptr. A lagged subscription ends with stream.lag.
  std::shared_ptr<const Event> next(std::chrono::milliseconds timeout);
 private:
  friend class EventBus;
  std::mutex mutex_;
  std::condition_variable wake_;
  std::deque<std::shared_ptr<const Event>> queue_;
  std::int64_t boundary_ = 0;
  std::size_t capacity_ = 0;
  bool lag_ = false;
};

// One log tailer fans out committed rows. No socket or callback runs under the bus lock.
class EventBus {
 public:
  ~EventBus();
  Result<void> start(const std::filesystem::path& path);
  Result<std::shared_ptr<Subscription>> subscribe(const SqliteDb& reader, std::size_t capacity = 1000);
  void notify();
 private:
  void run(Store store, std::int64_t after);
  std::thread worker_;
  std::mutex mutex_;
  std::condition_variable wake_;
  bool dirty_ = false, stopping_ = false;
  std::vector<std::weak_ptr<Subscription>> subscribers_;
};

}  // namespace wxdt
