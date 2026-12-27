#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "core/adapter.h"
#include "core/error.h"
#include "core/json_min.h"
#include "core/span.h"

namespace wxdt {
std::string sanitize_utf8(std::string_view input);

// --- Normalized Domain Entities (DESIGN.md 5.1 - 5.4) ---

struct AccountRecord {
  std::string account_id;
  std::string self_username;
  std::string root_path;
  std::string platform;
  std::string schema_fingerprint;
  std::string status = "ok";
  std::string updated_at;
};

struct Contact {
  JsonValue to_json() const;
  std::string account_id;
  std::string username;
  std::string alias;
  std::string remark;
  std::string nickname;
  // Derived: remark > nickname > username (DESIGN.md 5.1)
  std::string display_name;
  // "person", "chatroom", "official", "other"
  std::string kind = "person";
  std::string avatar_ref;
  std::string raw_json = "{}";
};

struct ChatroomMember {
  std::string username;
  std::string group_nickname;
  std::string raw_json = "{}";
};

struct Chatroom {
  std::string account_id;
  std::string username;
  std::string name;
  std::string owner;
  std::vector<ChatroomMember> members;
  std::string raw_json = "{}";
};

struct Conversation {
  JsonValue to_json() const;
  std::string account_id;
  std::string conv_id;
  // "direct", "group", "system", "unknown"
  std::string kind = "direct";
  std::string display_name;
  std::string last_msg_uid;
  std::int64_t last_activity = 0;
  std::string summary;
  std::int64_t unread = 0;
  bool is_orphan = false;
  bool hidden = false;
  std::string raw_json = "{}";
};

struct Message {
  std::string account_id;
  std::string msg_uid;
  // "server_id" or "local_fallback"
  std::string msg_uid_kind = "local_fallback";
  std::string conv_id;
  std::string sender;
  std::string group_sender_source;
  bool is_self = false;

  std::int64_t ts = 0;
  std::int64_t sort_seq = 0;
  std::uint32_t shard_order = 0;
  std::int64_t local_id = 0;
  std::string sort_key;

  std::int64_t server_id = 0;
  std::string type = "unknown";
  std::string subtype;
  std::int64_t raw_type_code = 0;

  std::string content_text;
  std::string content_json = "{}";
  std::string quote_uid;

  // "normal" or "revoked"
  std::string status = "normal";
  std::int64_t revision = 1;
  // "ok", "decompress_failed", "compressed_unsupported", "xml_malformed", "xml_security_rejected", "unknown_type"
  std::string parse_status = "ok";
  std::int64_t raw_byte_len = 0;
  std::string content_hash;

  std::string source_shard;
  std::string source_table;
  std::string raw_json = "{}";

  // Transient flag for sync statistics, including successfully decoded messages.
  bool was_compressed = false;

  // Non-zero when a 10002 <sysmsg type="revokemsg"> message references an earlier server_id.
  std::int64_t revoked_target_server_id = 0;

  std::string cursor() const;
  JsonValue to_json() const;
};

// --- Minimal Safe XML Parser for Type 49 & System Messages ---

enum class XmlParseStatus {
  Ok,
  Malformed,
  SecurityRejected,
};

const char* xml_parse_status_name(XmlParseStatus status) noexcept;

struct XmlParseLimits {
  std::size_t max_bytes = 256 * 1024;
  std::size_t max_depth = 32;
  std::size_t max_nodes = 4096;
};

struct AppMsgInfo {
  int appmsg_type = 0;
  std::string title;
  std::string des;
  std::string record_text;
  std::string url;
  std::string file_name;
  std::string file_ext;
  std::int64_t file_size = 0;

  bool has_quote = false;
  std::int64_t quote_type = 0;
  std::int64_t quote_server_id = 0;
  std::string quote_sender;
  std::string quote_display_name;
  std::string quote_content;
};

struct AppMsgXmlResult {
  XmlParseStatus status = XmlParseStatus::Ok;
  std::string error_detail;
  AppMsgInfo info;
};

struct RevokeSysMsgInfo {
  bool is_revoke_sysmsg = false;
  std::string sysmsg_type;
  std::int64_t target_server_id = 0;
  std::string replace_msg;
};

// Parses Type 49 <msg><appmsg>...</appmsg></msg> XML safely:
// - Rejects <!DOCTYPE / <!ENTITY / external or custom entity expansion
// - Enforces byte size, nesting depth, and node count limits
AppMsgXmlResult parse_appmsg_xml_safe(
    std::string_view xml_input,
    const XmlParseLimits& limits = {});

// Best-effort safe parse of Type 10002 <sysmsg type="revokemsg">...</sysmsg>.
RevokeSysMsgInfo parse_sysmsg_xml_safe(
    std::string_view xml_input,
    const XmlParseLimits& limits = {});

// --- Compression Detection ---

struct CompressionProbe {
  bool compressed = false;
  std::string algorithm;
  std::string magic_hex;
};

// Detects known compression magic bytes (zstd 28 b5 2f fd, zstd skippable, lz4, gzip).
CompressionProbe detect_compression_magic(Span<const std::uint8_t> data) noexcept;

// --- ID, Sort Key, Cursor, and Normalization Helpers ---

// Derives display_name: non-empty remark > non-empty nickname > username.
std::string derive_contact_display_name(
    std::string_view remark,
    std::string_view nickname,
    std::string_view username);

// Stable 128-bit (32-hex) msg_uid from (account_id, conv_id, server_id).
std::string compute_msg_uid_by_server_id(
    std::string_view account_id,
    std::string_view conv_id,
    std::int64_t server_id);

// Stable 128-bit (32-hex) fallback msg_uid from (account_id, conv_id, shard_id, local_id, create_time).
std::string compute_msg_uid_fallback(
    std::string_view account_id,
    std::string_view conv_id,
    std::string_view shard_id,
    std::int64_t local_id,
    std::int64_t create_time);

// Encodes (ts, sort_seq, shard_order, local_id) as a fixed-width lexicographically sortable key.
std::string encode_sort_key(
    std::int64_t ts,
    std::int64_t sort_seq,
    std::uint32_t shard_order,
    std::int64_t local_id);

struct ParsedMessageCursor {
  std::string sort_key;
  std::string msg_uid;
  std::int64_t ts = 0;
  std::int64_t sort_seq = 0;
  std::uint32_t shard_order = 0;
  std::int64_t local_id = 0;
};

std::string encode_message_cursor(std::string_view sort_key, std::string_view msg_uid);
Result<ParsedMessageCursor> decode_message_cursor(std::string_view cursor);

// Classifies raw WeChat message type code (handling 64-bit packed high-32 subtype if present).
struct TypeClassification {
  std::int64_t base_type = 0;
  std::int64_t packed_subtype = 0;
  std::string normalized_type;
  bool known = false;
};

TypeClassification classify_raw_message_type(std::int64_t raw_type_code);
std::string classify_appmsg_subtype(int appmsg_type);

class DomainNormalizer {
 public:
  static constexpr std::size_t kDefaultDecompressedBytes = 16 * 1024 * 1024;
  explicit DomainNormalizer(
      const SchemaProfile& profile = SchemaProfile::wechat4_default(),
      std::size_t max_decompressed_bytes = kDefaultDecompressedBytes)
      : profile_(profile), max_decompressed_bytes_(max_decompressed_bytes) {}

  Contact normalize_contact(
      std::string_view account_id,
      const RawContactRow& raw) const;

  std::vector<Chatroom> normalize_chatrooms(
      std::string_view account_id,
      const std::vector<RawChatroomRow>& raw_rooms,
      const std::vector<RawChatroomMemberRow>& raw_members,
      const std::map<std::string, Contact>& contacts_by_username) const;

  Conversation normalize_session(
      std::string_view account_id,
      const RawSessionRow& raw,
      const std::map<std::string, Contact>& contacts_by_username,
      const std::map<std::string, Chatroom>& chatrooms_by_username) const;

  Message normalize_message(
      std::string_view account_id,
      std::string_view self_username,
      const RawMessageRow& raw) const;

  bool is_group_conversation(std::string_view conv_id) const noexcept;
  std::string classify_conversation_kind(std::string_view conv_id, bool is_orphan) const;

 private:
  const SchemaProfile& profile_;
  std::size_t max_decompressed_bytes_;
};

}  // namespace wxdt
