#pragma once

#include <functional>
#include "core/store.h"

namespace wxdt {
std::optional<std::int64_t> parse_timestamp(std::string_view s);

struct MessageFilter {
  std::string account, conv, sender, type, text;
  std::optional<std::int64_t> from, to;
  bool include_revoked = true;
};

struct SearchQuery : MessageFilter {
  std::size_t limit = 50;
  std::string cursor;
  bool by_time = false;
};

struct SearchHit {
  Message message;
  std::string sender_name, conv_name, snippet;
};

struct SearchMode {
  bool indexed = false;
  bool degraded = false;
};

struct SearchPage : SearchMode {
  std::vector<SearchHit> hits;
  std::string next_cursor;
};

class SearchIndex {
 public:
  static bool available();
  static Result<void> initialize(SqliteDb& db, bool writable);
  static Result<SearchPage> search(const Store& store, const SearchQuery& query);
  // Single SQLite statement / read snapshot. Empty text selects the full filtered timeline.
  static Result<SearchMode> stream(const Store& store, const MessageFilter& filter,
                                  const std::function<Result<void>(const SearchHit&)>& visit);
};

std::string escape_html(std::string_view s);

}  // namespace wxdt
