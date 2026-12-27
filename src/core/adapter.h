#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/discovery.h"
#include "core/error.h"
#include "core/json_min.h"
#include "core/sqlite_db.h"

namespace wxdt {

enum class FieldTransform {
  None,
  MaybeCompressedBlobOrText,
  High32SubtypePackedType,
  GroupSenderPrefixInContent,
  ChatroomMemberListFormat,
  EpochSecondsOrMillis,
};

enum class TableMatchKind {
  ExactCaseInsensitive,
  PrefixPlusHex32CaseInsensitive,
};

enum class GroupSenderStrategy {
  DedicatedColumn,
  Name2IdLookup,
  ContentPrefix,
};

const char* group_sender_strategy_name(GroupSenderStrategy s) noexcept;

struct FieldSpec {
  std::string logical_name;
  std::vector<std::string> candidate_columns;
  bool required = false;
  FieldTransform transform = FieldTransform::None;
  std::string probe_note;
};

struct TableSpec {
  std::string logical_entity;
  SourceDbKind expected_db_kind = SourceDbKind::Other;
  TableMatchKind match_kind = TableMatchKind::ExactCaseInsensitive;
  // Candidate exact table names, or candidate prefixes when PrefixPlusHex32CaseInsensitive.
  std::vector<std::string> candidates;
  bool table_required = false;
  std::vector<FieldSpec> fields;
  std::string probe_note;
};

// Centralized declarative WeChat 4.x schema assumptions (DESIGN.md 4.4, 7.2, 7.3).
// ALL WeChat table/column/encoding assumptions are concentrated in SchemaProfile::wechat4_default()
// and annotated with 【需探查】 pending verification on Hong's Windows machine.
struct SchemaProfile {
  std::string name;
  std::vector<TableSpec> tables;

  // 【需探查】 Relative source paths, message shard order and timestamp unit.
  std::string contact_path;
  std::string session_path;
  std::vector<std::string> message_path_prefixes;
  std::string message_path_suffix;
  std::int64_t millis_threshold = 0;
  std::int64_t self_sender_value = 1;
  std::vector<std::string> sender_separators;
  bool accepts(const SourceDb& source) const;
  bool is_official(std::string_view username) const;

  // Group sender resolution priority order (【需探查】).
  std::vector<GroupSenderStrategy> group_sender_strategies;

  // Username classification conventions (【需探查】).
  std::string chatroom_suffix;
  std::vector<std::string> official_prefixes;
  std::set<std::string> system_usernames;

  // Chatroom member list delimiters when stored as packed string (【需探查】).
  std::vector<char> chatroom_member_delimiters;

  // Message status values indicating recall/revocation (【需探查】).
  std::set<std::int64_t> revoked_status_codes;

  // Known verified schema fingerprints (empty until real-environment probe confirms).
  std::set<std::string> known_fingerprints;

  static const SchemaProfile& wechat4_default();
  const TableSpec* find_table_spec(std::string_view logical_entity) const noexcept;
};

// --- Probe Report Types (strictly structural, zero user content) ---

struct ColumnProbeInfo {
  std::string name;
  std::string declared_type;
  bool not_null = false;
  bool primary_key = false;
};

struct BoundFieldInfo {
  std::string logical_field;
  std::string actual_column;
};

struct TablePatternProbe {
  std::string logical_entity;
  std::string table_pattern;
  std::uint32_t matching_table_count = 0;
  std::vector<ColumnProbeInfo> columns;
  std::vector<BoundFieldInfo> bound_fields;
  std::vector<std::string> missing_required_fields;
  std::vector<std::string> unknown_columns;
  std::string row_magnitude;
  std::set<std::string> index_patterns;
  std::map<std::string, std::uint64_t> content_formats;
  std::map<std::int64_t, std::uint64_t> type_code_distribution;
  std::string group_sender_binding;
  bool degraded = false;
};

struct DbProbeReport {
  std::string relative_path;
  SourceDbKind kind = SourceDbKind::Other;
  bool readable = true;
  bool degraded = false;
  std::string error_detail;
  std::string integrity_status;
  std::vector<TablePatternProbe> table_patterns;
};

struct ProbeReport {
  std::string redacted_account_id;
  std::string profile_name;
  std::string schema_fingerprint;
  // "verified", "compatible", or "degraded"
  std::string profile_match = "compatible";
  bool contact_degraded = false;
  bool session_degraded = false;
  bool message_degraded = false;
  bool index_gaps = false;
  bool integrity_failed = false;
  std::vector<std::string> warnings;
  std::vector<DbProbeReport> databases;

  bool has_sync_errors() const noexcept {
    return integrity_failed || contact_degraded || session_degraded || message_degraded ||
           profile_match == "degraded";
  }

  bool any_degraded() const noexcept { return index_gaps || has_sync_errors(); }
  const char* sync_status() const noexcept;
  JsonValue to_json() const;
};

// --- Intermediate Raw Rows ---

struct UnmappedField {
  std::string column_name;
  JsonValue value;
};

struct RawContactRow {
  std::string username;
  std::string alias;
  std::string remark;
  std::string nickname;
  std::int64_t contact_type = 0;
  bool has_contact_type = false;
  std::string avatar_url;
  std::vector<UnmappedField> unmapped;
};

struct RawChatroomRow {
  std::string username;
  std::string owner;
  std::string members_raw;
  std::string display_names_raw;
  std::vector<UnmappedField> unmapped;
};

struct RawChatroomMemberRow {
  std::string room_username;
  std::string member_username;
  std::string group_nickname;
  std::vector<UnmappedField> unmapped;
};

struct RawSessionRow {
  std::string username;
  std::string summary;
  std::int64_t last_timestamp = 0;
  std::int64_t unread_count = 0;
  std::int64_t last_msg_type = 0;
  std::string last_msg_sender;
  std::vector<UnmappedField> unmapped;
};

struct RawMessageRow {
  std::string source_shard;
  std::uint32_t shard_order = 0;
  std::string source_table;
  std::string conv_id;
  bool is_orphan_conv = false;

  std::int64_t local_id = 0;
  std::int64_t server_id = 0;
  bool has_server_id = false;
  std::int64_t raw_type_code = 0;
  std::int64_t sort_seq = 0;
  bool has_sort_seq = false;
  std::int64_t create_time = 0;

  std::int64_t real_sender_id = 0;
  bool has_real_sender_id = false;
  std::string dedicated_sender_username;
  std::string name2id_sender_username;

  std::int64_t is_sender = 0;
  bool has_is_sender = false;
  std::int64_t raw_status = 0;
  bool has_status = false;

  std::vector<std::uint8_t> content_bytes;
  bool content_was_blob = false;
  std::vector<std::uint8_t> compress_content_bytes;
  std::vector<std::uint8_t> packed_info_bytes;

  std::string row_hash;
  std::vector<UnmappedField> unmapped;
};

// --- Shard Routing & Incremental Window Specs ---

struct MirrorDbInput {
  SourceDbKind kind = SourceDbKind::Other;
  std::string relative_path;
  std::filesystem::path mirror_path;
  bool available = true;
  std::string error_detail;
  std::string integrity_status;
};

struct ShardSessionTableRef {
  std::string shard_relative_path;
  std::uint32_t shard_order = 0;
  std::filesystem::path mirror_path;
  std::string table_name;
  std::string table_hash_lower;
};

struct ConversationRoute {
  std::string table_hash_lower;
  std::string conv_id;
  bool is_orphan = false;
  std::vector<ShardSessionTableRef> shards;
};

struct TableIncrementalSpec {
  bool incremental = false;
  std::int64_t prev_max_local_id = 0;
  std::size_t recent_window_limit = 200;
  const std::map<std::int64_t, std::string>* prev_window_hashes = nullptr;
};

struct TableMessageReadResult {
  bool table_degraded = false;
  std::string degraded_reason;
  std::vector<RawMessageRow> rows_to_upsert;
  std::size_t new_rows_read = 0;
  std::size_t window_rows_checked = 0;
  std::size_t window_rows_changed = 0;
  std::int64_t next_max_local_id = 0;
  std::map<std::int64_t, std::string> next_window_hashes;
};

struct ContactReadResult {
  bool degraded = false;
  std::string degraded_reason;
  std::vector<RawContactRow> contacts;
  std::vector<RawChatroomRow> chatrooms;
  std::vector<RawChatroomMemberRow> chatroom_members;
};

struct SessionReadResult {
  bool degraded = false;
  std::string degraded_reason;
  std::vector<RawSessionRow> sessions;
};

using Md5HexFn = std::function<Result<std::string>(std::string_view)>;

// Computes lowercase 32-char MD5 hex via OpenSSL 3 EVP. Returns Error on provider failure.
Result<std::string> compute_md5_hex(std::string_view input);

// Extracts numeric shard index from e.g. "message/message_12.db" -> 12 (fallback 0).
std::uint32_t extract_message_shard_order(std::string_view relative_path) noexcept;

// Replaces Msg_<32hex> (and any 32-hex token in table names) with pattern form e.g. "Msg_<32hex>".
std::string anonymize_table_pattern(
    std::string_view table_name,
    const SchemaProfile& profile = SchemaProfile::wechat4_default());

class SchemaAdapter {
 public:
  explicit SchemaAdapter(const SchemaProfile& profile = SchemaProfile::wechat4_default())
      : profile_(profile) {}

  const SchemaProfile& profile() const noexcept { return profile_; }

  // Probes plaintext mirror databases, binds candidate columns, computes schema fingerprint,
  // and produces a strictly structural ProbeReport containing zero user content.
  ProbeReport probe_account(
      std::string_view account_id,
      const std::vector<MirrorDbInput>& mirrors,
      bool collect_statistics = true) const;

  // Reads contacts, chatrooms, and chatroom_members from a plaintext contact.db mirror.
  Result<ContactReadResult> read_contacts_and_chatrooms(
      const std::filesystem::path& contact_mirror_path) const;

  // Reads session rows from a plaintext session.db mirror.
  Result<SessionReadResult> read_sessions(
      const std::filesystem::path& session_mirror_path) const;

  // Reads Name2Id integer -> username mappings from a plaintext message shard mirror.
  Result<std::map<std::int64_t, std::string>> read_name2id(
      const SqliteDb& shard_db) const;

  // Scans message shard mirrors for Msg_<32hex> session tables, builds table -> shards index,
  // and reverse-maps md5(username) -> conv_id (marking unmatched tables as orphan conversations).
  Result<std::vector<ConversationRoute>> build_conversation_routes(
      const std::vector<MirrorDbInput>& message_mirrors,
      const std::set<std::string>& candidate_usernames,
      std::vector<std::string>* out_warnings = nullptr,
      const Md5HexFn& md5_fn = compute_md5_hex) const;

  // Reads raw message rows from one Msg_<32hex> table in a shard mirror, supporting both
  // full scan and checkpoint incremental scan (new rows + recent window hash diff).
  Result<TableMessageReadResult> read_shard_messages(
      const SqliteDb& shard_db,
      const ShardSessionTableRef& ref,
      std::string_view conv_id,
      bool is_orphan_conv,
      const std::map<std::int64_t, std::string>& name2id_map,
      const TableIncrementalSpec& inc_spec = {}) const;

 private:
  const SchemaProfile& profile_;
};

}  // namespace wxdt
