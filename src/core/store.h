#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/domain.h"
#include "core/error.h"
#include "core/media.h"
#include "core/mirror_writer.h"
#include "core/sqlite_db.h"

namespace wxdt {

struct UpsertBatchStats {
  std::size_t inserted = 0;
  std::size_t updated = 0;
  std::size_t unchanged = 0;
  std::size_t deduplicated = 0;
  std::size_t possible_duplicates = 0;
  std::size_t revoked_by_notice = 0;
};

struct MediaUpsertStats {
  std::size_t inserted = 0;
  std::size_t updated = 0;
  std::size_t unchanged = 0;
};

struct TableSyncCheckpoint {
  bool exists = false;
  std::int64_t max_local_id = 0;
  std::map<std::int64_t, std::string> window_hashes;
};

struct TimelinePage {
  std::string account_id;
  std::string conv_id;
  // Chronologically ordered (oldest -> newest within the requested page window).
  std::vector<Message> messages;
  bool has_more = false;
  // Pass to --before <next_cursor> to fetch the preceding (older) page.
  std::string next_cursor;
};

class Store {
 public:
  Store() noexcept = default;

  // Opens or creates store.db in read-write mode, enforcing 0700 directory / 0600 file
  // (or Windows owner-only DACL), and initializes all P2 tables & indexes.
  static Result<Store> open_readwrite(const std::filesystem::path& store_path);

  // Opens an existing store.db strictly read-only for CLI query commands.
  static Result<Store> open_readonly(const std::filesystem::path& store_path);

  SqliteDb& db() noexcept { return db_; }
  const SqliteDb& db() const noexcept { return db_; }
  const std::filesystem::path& path() const noexcept { return path_; }

  // --- Mutations (call inside transaction or standalone) ---

  Result<void> upsert_account(const AccountRecord& account);
  Result<void> upsert_contacts(const std::vector<Contact>& contacts);
  Result<void> upsert_chatrooms(const std::vector<Chatroom>& chatrooms);
  Result<void> upsert_conversations(const std::vector<Conversation>& conversations,
                                    bool synthesized = false);
  Result<UpsertBatchStats> upsert_messages(const std::vector<Message>& messages);
  Result<MediaUpsertStats> upsert_media(
      const std::vector<MediaRecord>& records,
      bool is_new_message = false);

  // Ensures every conversation present in `messages` or `conversations` for account_id
  // has up-to-date last_msg_uid, last_activity, display_name, and fallback summary.
  Result<void> consolidate_conversations(
      std::string_view account_id,
      const SchemaProfile& profile = SchemaProfile::wechat4_default(),
      std::map<std::string, Conversation> sessions = {});

  Result<bool> resolve_orphan(std::string_view account_id, const ConversationRoute& route);

  // --- Checkpoints (sync_state) ---

  Result<std::optional<MirrorCheckpoint>> load_db_checkpoint(
      std::string_view account_id,
      std::string_view source_db) const;

  Result<void> save_db_checkpoint(
      std::string_view account_id,
      std::string_view source_db,
      const MirrorCheckpoint& cp);

  Result<TableSyncCheckpoint> load_table_checkpoint(
      std::string_view account_id,
      std::string_view source_db,
      std::string_view source_table) const;

  Result<void> save_table_checkpoint(
      std::string_view account_id,
      std::string_view source_db,
      std::string_view source_table,
      std::int64_t max_local_id,
      const std::map<std::int64_t, std::string>& window_hashes);

  // Decode the messages columns in store schema order.
  static Message read_message_row(const SqliteStmt& stmt);

  // --- Queries ---

  Result<std::vector<AccountRecord>> list_accounts() const;
  Result<std::optional<AccountRecord>> get_account(std::string_view account_id) const;
  Result<std::vector<std::string>> known_usernames(std::string_view account_id) const;

  Result<std::vector<Conversation>> list_conversations(
      std::string_view account_id = {},
      std::size_t limit = 50, const Conversation* after = nullptr) const;

  Result<std::vector<Contact>> list_contacts(
      std::string_view account_id = {},
      std::string_view search_text = {}, std::int64_t limit = -1,
      const Contact* after = nullptr) const;

  Result<std::optional<Chatroom>> get_chatroom(
      std::string_view account_id,
      std::string_view chatroom_username) const;

  Result<std::vector<ChatroomMember>> list_chatroom_members(
      std::string_view account_id,
      std::string_view chatroom_username) const;

  Result<TimelinePage> show_messages(
      std::string_view conv_id,
      std::size_t limit = 50,
      std::string_view before_cursor = {},
      std::string_view account_id = {}) const;

  Result<std::optional<Message>> get_message_by_uid(
      std::string_view account_id,
      std::string_view msg_uid) const;

  // --- Media Queries (P5) ---

  Result<bool> has_any_media() const;

  Result<std::optional<MediaRecord>> get_media_by_id(
      std::string_view media_id,
      bool respect_hidden = true) const;

  Result<std::vector<MediaRecord>> list_message_media(
      std::string_view account_id,
      std::string_view msg_uid) const;

  Result<std::vector<MediaRecord>> list_media(
      const MediaListFilter& filter = {}) const;

  Result<std::vector<MediaRecord>> list_account_media_for_refresh(
      std::string_view account_id) const;

 private:
  Store(SqliteDb db, std::filesystem::path path) noexcept
      : db_(std::move(db)), path_(std::move(path)) {}

  Result<void> init_schema();

  SqliteDb db_;
  std::filesystem::path path_;
};

}  // namespace wxdt
