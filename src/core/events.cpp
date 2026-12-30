#include "core/events.h"
#include "core/json_min.h"
#include <algorithm>

namespace wxdt {

Result<void> initialize_events(SqliteDb& db) {
  auto tx = SqliteTransaction::begin(db);
  if (!tx) return tx.error();
  bool legacy;
  {
    auto query = db.prepare("SELECT 1 FROM pragma_table_info('event_log') WHERE name='entity_key'");
    if (!query) return query.error();
    auto row = query.value().step();
    if (!row) return row.error();
    legacy = row.value();
  }
  if (legacy) {
    if (auto r = db.exec("ALTER TABLE event_log RENAME TO legacy_events"); !r) return r;
  }
  if (auto r = db.exec(R"SQL(
    CREATE TABLE IF NOT EXISTS event_log(
      cursor INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type TEXT NOT NULL, account_id TEXT NOT NULL, conv_id TEXT NOT NULL DEFAULT '',
      msg_uid TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0,
      payload_json TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
    );
    CREATE INDEX IF NOT EXISTS event_time ON event_log(created_at);
  )SQL"); !r) return r;
  if (legacy) {
    if (auto r = db.exec(
        "INSERT INTO event_log(cursor,event_type,account_id,msg_uid,payload_json,created_at) "
        "SELECT cursor,type,account_id,entity_key,payload_json,ts FROM legacy_events;"
        "DROP TABLE legacy_events;"); !r) return r;
  }

  // Payload carries the message text so watch/SSE consumers see the original
  // content without a follow-up query. Same commit/rollback boundary as the
  // entity. Triggers are recreated so existing stores pick up payload changes.
  if (auto r = db.exec(R"SQL(
    DROP TRIGGER IF EXISTS message_created;
    DROP TRIGGER IF EXISTS message_changed;
    CREATE TRIGGER message_created AFTER INSERT ON messages BEGIN
      INSERT INTO event_log(event_type,account_id,conv_id,msg_uid,revision,payload_json)
      VALUES('message.created',new.account_id,new.conv_id,new.msg_uid,new.revision,
        json_object('status',new.status,'sender',new.sender,'is_self',new.is_self,
                    'ts',new.ts,'type',new.type,'subtype',new.subtype,
                    'content_text',new.content_text));
    END;
    CREATE TRIGGER message_changed AFTER UPDATE ON messages
    WHEN old.revision<>new.revision BEGIN
      INSERT INTO event_log(event_type,account_id,conv_id,msg_uid,revision,payload_json)
      VALUES(CASE new.status WHEN 'revoked' THEN 'message.revoked' ELSE 'message.updated' END,
        new.account_id,new.conv_id,new.msg_uid,new.revision,
        json_object('status',new.status,'sender',new.sender,'is_self',new.is_self,
                    'ts',new.ts,'type',new.type,'subtype',new.subtype,
                    'content_text',new.content_text));
    END;
    CREATE TRIGGER IF NOT EXISTS conversation_created AFTER INSERT ON conversations BEGIN
      INSERT INTO event_log(event_type,account_id,conv_id,payload_json)
      VALUES('conversation.updated',new.account_id,new.conv_id,
        '{"last_activity":'||new.last_activity||',"unread":'||new.unread||'}');
    END;
    CREATE TRIGGER IF NOT EXISTS conversation_changed AFTER UPDATE ON conversations
    WHEN (new.kind,new.display_name,new.last_msg_uid,new.last_activity,new.summary,new.unread,new.is_orphan)
      <> (old.kind,old.display_name,old.last_msg_uid,old.last_activity,old.summary,old.unread,old.is_orphan)
    BEGIN
      INSERT INTO event_log(event_type,account_id,conv_id,payload_json)
      VALUES('conversation.updated',new.account_id,new.conv_id,
        '{"last_activity":'||new.last_activity||',"unread":'||new.unread||'}');
    END;
  )SQL"); !r) return r;
  return tx.value().commit();
}

Result<void> prune_events(SqliteDb& db, std::int64_t max_rows, int days) {
  if (max_rows < 0 || days < 0)
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "Invalid retention"};
  auto q = db.prepare("DELETE FROM event_log WHERE created_at < strftime('%s','now')-?1*86400 "
                      "OR cursor <= (SELECT cursor FROM event_log ORDER BY cursor DESC LIMIT 1 OFFSET ?2)");
  if (!q) return q.error();
  if (auto r = q.value().bind_int(1, days); !r) return r;
  if (auto r = q.value().bind_int64(2, max_rows); !r) return r;
  return q.value().step_done();
}

Result<EventRange> event_range(const SqliteDb& db) {
  auto q = db.prepare("SELECT (SELECT min(cursor) FROM event_log),"
                      "(SELECT seq FROM sqlite_sequence WHERE name='event_log')");
  if (!q) return q.error();
  auto r = q.value().step();
  if (!r) return r.error();
  return EventRange{q.value().column_int64(0), q.value().column_int64(1)};
}

Result<std::vector<Event>> read_events(SqliteDb& db, std::int64_t after, std::int64_t through) {
  // The range and rows must come from the same snapshot, including during pruning.
  if (auto r = db.exec("BEGIN"); !r) return r.error();
  struct EndRead { SqliteDb& db; ~EndRead() { db.exec("ROLLBACK"); } } end{db};
  auto range = event_range(db);
  if (!range) return range.error();
  std::vector<Event> batch;
  auto last = range.value().last;
  if (range.value().expired(after)) {
    batch.push_back({last, "sync.reset", "{\"type\":\"sync.reset\",\"cursor\":" +
                     std::to_string(last) + ",\"full_sync\":true}"});
    return batch;
  }
  auto q = db.prepare(
      "SELECT e.cursor,e.event_type,e.account_id,e.conv_id,e.msg_uid,e.revision,e.payload_json,e.created_at "
      "FROM event_log e LEFT JOIN conversations c USING(account_id,conv_id) "
      "WHERE e.cursor>?1 AND e.cursor<=?2 AND coalesce(c.hidden,0)=0 ORDER BY e.cursor LIMIT 500");
  if (!q) return q.error();
  auto& s = q.value();
  if (auto r = s.bind_int64(1, after); !r) return r.error();
  if (auto r = s.bind_int64(2, through); !r) return r.error();
  using J = JsonValue;
  while (true) {
    auto r = s.step();
    if (!r) return r.error();
    if (!r.value()) break;
    auto data = J::make_object();
    data.set("v", J::make_int(1));
    data.set("cursor", J::make_int(s.column_int64(0)));
    data.set("type", J::make_string(s.column_text(1)));
    data.set("account_id", J::make_string(s.column_text(2)));
    data.set("conv_id", J::make_string(s.column_text(3)));
    data.set("msg_uid", J::make_string(s.column_text(4)));
    data.set("revision", J::make_int(s.column_int64(5)));
    data.set("ts", J::make_int(s.column_int64(7)));
    auto payload = parse_json(s.column_text(6));
    if (!payload) return payload.error();
    std::string key;
    if (s.column_text(1) == "media.updated" && payload.value().is_object()) {
      if (const auto* mid = payload.value().get("media_id"); mid && mid->is_string() && !mid->as_string().empty()) {
        key = mid->as_string() + "#" + std::to_string(s.column_int64(5));
      }
    }
    if (key.empty()) {
      key = s.column_text(4).empty()
                ? s.column_text(3) + "#" + std::to_string(s.column_int64(0))
                : s.column_text(4) + "#" + std::to_string(s.column_int64(5));
    }
    data.set("key", J::make_string(key));
    data.set("payload", std::move(payload.value()));
    batch.push_back({s.column_int64(0), s.column_text(1), serialize_json(data)});
  }
  return batch;
}

std::shared_ptr<const Event> Subscription::next(std::chrono::milliseconds timeout) {
  std::unique_lock<std::mutex> lock(mutex_);
  wake_.wait_for(lock, timeout, [&]{ return lag_ || !queue_.empty(); });
  if (lag_) return std::make_shared<Event>(Event{0, "stream.lag", "{}"});
  if (queue_.empty()) return {};
  auto event = queue_.front();
  queue_.pop_front();
  return event;
}

EventBus::~EventBus() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
  }
  wake_.notify_one();
  if (worker_.joinable()) worker_.join();
}

Result<void> EventBus::start(const std::filesystem::path& path) {
  auto store = Store::open_readonly(path);
  if (!store) return store.error();
  auto range = event_range(store.value().db());
  if (!range) return range.error();
  worker_ = std::thread(&EventBus::run, this, std::move(store.value()), range.value().last);
  return {};
}

Result<std::shared_ptr<Subscription>> EventBus::subscribe(const SqliteDb& reader, std::size_t capacity) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto range = event_range(reader);
  if (!range) return range.error();
  auto sub = std::make_shared<Subscription>();
  sub->boundary_ = range.value().last;
  sub->capacity_ = capacity;
  subscribers_.push_back(sub);
  return sub;
}

void EventBus::notify() {
  std::lock_guard<std::mutex> lock(mutex_);
  dirty_ = true;
  wake_.notify_one();
}

void EventBus::run(Store store, std::int64_t after) {
  for (;;) {
    {
      std::unique_lock<std::mutex> lock(mutex_);
      wake_.wait_for(lock, std::chrono::milliseconds(250), [&]{ return stopping_ || dirty_; });
      if (stopping_) return;
      dirty_ = false;
      // Replay belongs to each subscriber. Skip commits older than the earliest
      // live boundary, even if pruning advanced while the bus had no listeners.
      std::int64_t earliest = INT64_MAX;
      auto gone = [&](const auto& ref) {
        auto sub = ref.lock();
        if (!sub) return true;
        earliest = std::min(earliest, sub->boundary_);
        return false;
      };
      subscribers_.erase(std::remove_if(subscribers_.begin(), subscribers_.end(), gone),
                         subscribers_.end());
      if (subscribers_.empty()) continue;
      after = std::max(after, earliest);
    }
    auto batch = read_events(store.db(), after);
    if (!batch || batch.value().empty()) continue;
    std::lock_guard<std::mutex> lock(mutex_);
    dirty_ = batch.value().size() == 500 || dirty_;
    after = batch.value().back().cursor;
    std::vector<std::shared_ptr<const Event>> rows;
    for (auto& item : batch.value()) rows.push_back(std::make_shared<Event>(std::move(item)));
    for (auto& weak : subscribers_) {
      auto sub = weak.lock();
      if (!sub || after <= sub->boundary_) continue;
      std::lock_guard<std::mutex> guard(sub->mutex_);
      if (sub->lag_) continue;
      for (auto& event : rows) {
        if (event->cursor <= sub->boundary_) continue;
        if (sub->queue_.size() >= sub->capacity_) {
          sub->lag_ = true;
          sub->queue_.clear();
          break;
        }
        sub->queue_.push_back(event);
      }
      sub->wake_.notify_one();
    }
  }
}

}  // namespace wxdt
