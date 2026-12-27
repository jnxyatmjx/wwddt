#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "core/error.h"

namespace wxdt {

enum class SourceDbKind {
  Message,
  MessageFts,
  Contact,
  Session,
  Media,
  Other,
};

const char* source_db_kind_name(SourceDbKind kind) noexcept;

struct SourceDb {
  SourceDbKind kind = SourceDbKind::Other;
  std::filesystem::path path;
  // Forward-slash path relative to <account>/db_storage (e.g. "message/message_0.db").
  std::string relative_path;
  bool has_wal = false;
};

struct Account {
  std::string account_id;
  std::filesystem::path root_path;
  std::filesystem::path xwechat_root;
  std::string platform;
  std::vector<SourceDb> db_files;
  std::vector<std::filesystem::path> media_roots;
};

struct DiscoveryOptions {
  // Explicit --root path (either xwechat_files root or a specific account directory).
  std::filesystem::path explicit_root;
  // Check WXDT_ROOT environment variable when explicit_root is empty.
  bool use_env_override = true;
  // Optional override candidate list (primarily for deterministic testing).
  std::vector<std::filesystem::path> custom_candidates;
};

class Discovery {
 public:
  // Criterion per DESIGN.md 4.1: directory contains db_storage/{message,contact,session}.
  static bool is_account_dir(const std::filesystem::path& dir) noexcept;

  // Platform default candidate xwechat_files roots ([需探查] items modeled as candidate list).
  static std::vector<std::filesystem::path> default_candidate_roots(
      bool include_env_override = true);

  // Locates WeChat 4.x account directories and populates their source databases.
  static Result<std::vector<Account>> discover(const DiscoveryOptions& opts = {});

  // Enumerates all *.db files under <account>/db_storage with kind and WAL presence.
  static std::vector<SourceDb> list_sources(const std::filesystem::path& account_root);

  // Produces a deterministic redacted token "<acct:8-hex-sha256>" for safe logs/doctor output.
  static std::string redact_account_id(std::string_view account_id);

  // Replaces occurrences of account_id (and current OS username if present) in a UTF-8 path.
  static std::string redact_path(
      const std::filesystem::path& p,
      std::string_view account_id = {});
};

}  // namespace wxdt
