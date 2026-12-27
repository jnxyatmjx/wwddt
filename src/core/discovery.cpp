#include "core/discovery.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>

#include "core/platform.h"
#include "core/span.h"

namespace wxdt {

const char* source_db_kind_name(SourceDbKind kind) noexcept {
  switch (kind) {
    case SourceDbKind::Message:
      return "message";
    case SourceDbKind::MessageFts:
      return "message_fts";
    case SourceDbKind::Contact:
      return "contact";
    case SourceDbKind::Session:
      return "session";
    case SourceDbKind::Media:
      return "media";
    case SourceDbKind::Other:
      return "other";
  }
  return "other";
}

namespace {

std::string ascii_lower(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (std::size_t i = 0; i < sv.size(); ++i) {
    out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
  }
  return out;
}

bool ends_with(std::string_view s, std::string_view suffix) noexcept {
  return s.size() >= suffix.size() &&
         s.substr(s.size() - suffix.size()) == suffix;
}

SourceDbKind classify_db(std::string_view rel_path_lower, std::string_view filename_lower) {
  if (filename_lower.find("fts") != std::string_view::npos) {
    return SourceDbKind::MessageFts;
  }
  const std::size_t slash = rel_path_lower.find('/');
  const std::string_view top_dir =
      (slash != std::string_view::npos) ? rel_path_lower.substr(0, slash) : std::string_view{};

  if (top_dir == "message") {
    return SourceDbKind::Message;
  }
  if (top_dir == "contact") {
    return SourceDbKind::Contact;
  }
  if (top_dir == "session") {
    return SourceDbKind::Session;
  }
  if (top_dir.find("hardlink") != std::string_view::npos ||
      top_dir.find("media") != std::string_view::npos ||
      top_dir.find("image") != std::string_view::npos ||
      filename_lower.find("hardlink") != std::string_view::npos ||
      filename_lower.find("media") != std::string_view::npos ||
      filename_lower.find("voice") != std::string_view::npos ||
      filename_lower.find("image") != std::string_view::npos) {
    return SourceDbKind::Media;
  }
  return SourceDbKind::Other;
}

Account build_account(const std::filesystem::path& acct_dir) {
  Account acct;
  std::filesystem::path norm = acct_dir.lexically_normal();
  if (norm.filename().empty() && norm.has_parent_path()) {
    norm = norm.parent_path();
  }
  acct.account_id = path_to_utf8(norm.filename());
  acct.root_path = norm;
  acct.xwechat_root = norm.parent_path();
  acct.platform = current_platform_name();
  acct.db_files = Discovery::list_sources(norm);

  // Best-effort discovery of common media directories under account root ([需探查]).
  std::error_code ec;
  const std::array<const char*, 4> kMediaCandidates = {
      "msg", "FileStorage", "attach", "video"};
  for (const char* sub : kMediaCandidates) {
    const std::filesystem::path mp = norm / sub;
    if (std::filesystem::is_directory(mp, ec)) {
      acct.media_roots.push_back(mp);
    }
  }
  return acct;
}

void collect_accounts_under_dir(
    const std::filesystem::path& root_dir,
    std::vector<Account>& out_accounts,
    bool& out_perm_denied) {
  if (Discovery::is_account_dir(root_dir)) {
    out_accounts.push_back(build_account(root_dir));
    return;
  }

  std::error_code ec;
  std::vector<std::filesystem::path> children;
  for (std::filesystem::directory_iterator it(root_dir, ec), end; !ec && it != end;
       it.increment(ec)) {
    if (std::filesystem::is_directory(it->path(), ec)) {
      children.push_back(it->path());
    }
  }
  if (ec == std::errc::permission_denied) {
    out_perm_denied = true;
    return;
  }

  std::sort(children.begin(), children.end(),
            [](const std::filesystem::path& a, const std::filesystem::path& b) {
              return path_to_utf8(a.filename()) < path_to_utf8(b.filename());
            });

  for (const auto& child : children) {
    if (Discovery::is_account_dir(child)) {
      out_accounts.push_back(build_account(child));
    }
  }

  // If the caller pointed --root one level above xwechat_files (e.g. ~/Documents),
  // also check <root_dir>/xwechat_files.
  if (out_accounts.empty()) {
    const std::filesystem::path nested = root_dir / "xwechat_files";
    if (std::filesystem::is_directory(nested, ec)) {
      std::vector<std::filesystem::path> nested_children;
      for (std::filesystem::directory_iterator it(nested, ec), end; !ec && it != end;
           it.increment(ec)) {
        if (std::filesystem::is_directory(it->path(), ec)) {
          nested_children.push_back(it->path());
        }
      }
      std::sort(nested_children.begin(), nested_children.end(),
                [](const std::filesystem::path& a, const std::filesystem::path& b) {
                  return path_to_utf8(a.filename()) < path_to_utf8(b.filename());
                });
      for (const auto& child : nested_children) {
        if (Discovery::is_account_dir(child)) {
          out_accounts.push_back(build_account(child));
        }
      }
    }
  }
}

void push_unique_path(
    std::vector<std::filesystem::path>& vec,
    const std::filesystem::path& p) {
  if (p.empty()) return;
  const std::string u = path_to_utf8(p.lexically_normal());
  for (const auto& existing : vec) {
    if (path_to_utf8(existing.lexically_normal()) == u) {
      return;
    }
  }
  vec.push_back(p);
}

}  // namespace

bool Discovery::is_account_dir(const std::filesystem::path& dir) noexcept {
  std::error_code ec;
  const std::filesystem::path db_storage = dir / "db_storage";
  if (!std::filesystem::is_directory(db_storage, ec) || ec) {
    return false;
  }
  return std::filesystem::is_directory(db_storage / "message", ec) && !ec &&
         std::filesystem::is_directory(db_storage / "contact", ec) && !ec &&
         std::filesystem::is_directory(db_storage / "session", ec) && !ec;
}

std::vector<std::filesystem::path> Discovery::default_candidate_roots(
    bool include_env_override) {
  std::vector<std::filesystem::path> candidates;
  if (include_env_override) {
    const std::string env_root = get_env_utf8("WXDT_ROOT");
    if (!env_root.empty()) {
      push_unique_path(candidates, utf8_to_path(env_root));
    }
  }

  // [需探查] Platform candidate roots with --root / WXDT_ROOT explicit fallback.
#ifdef _WIN32
  const std::string userprofile = get_env_utf8("USERPROFILE");
  if (!userprofile.empty()) {
    const std::filesystem::path up = utf8_to_path(userprofile);
    push_unique_path(candidates, up / "Documents" / "xwechat_files");
    push_unique_path(candidates, up / "xwechat_files");
    push_unique_path(candidates, up / "My Documents" / "xwechat_files");
  }
  const std::string onedrive = get_env_utf8("OneDrive");
  if (!onedrive.empty()) {
    push_unique_path(candidates, utf8_to_path(onedrive) / "Documents" / "xwechat_files");
  }
  const std::string public_dir = get_env_utf8("PUBLIC");
  if (!public_dir.empty()) {
    push_unique_path(candidates, utf8_to_path(public_dir) / "Documents" / "xwechat_files");
  }
#else
  const std::string home = get_env_utf8("HOME");
  if (!home.empty()) {
    const std::filesystem::path hp = utf8_to_path(home);
    push_unique_path(candidates, hp / "Documents" / "xwechat_files");
    push_unique_path(candidates, hp / "xwechat_files");
    push_unique_path(candidates, hp / ".local" / "share" / "xwechat_files");
    // Flatpak / sandboxed package candidates ([需探查])
    push_unique_path(candidates,
                     hp / ".var" / "app" / "com.tencent.WeChat" / "Documents" / "xwechat_files");
    push_unique_path(candidates,
                     hp / ".var" / "app" / "com.tencent.WeChat" / "xwechat_files");
    push_unique_path(candidates,
                     hp / ".var" / "app" / "com.tencent.weixin" / "Documents" / "xwechat_files");
    push_unique_path(candidates,
                     hp / ".var" / "app" / "com.tencent.weixin" / "xwechat_files");
  }
  const std::string xdg_data = get_env_utf8("XDG_DATA_HOME");
  if (!xdg_data.empty()) {
    push_unique_path(candidates, utf8_to_path(xdg_data) / "xwechat_files");
  }
#endif
  return candidates;
}

std::vector<SourceDb> Discovery::list_sources(const std::filesystem::path& account_root) {
  std::vector<SourceDb> out;
  const std::filesystem::path db_storage = account_root / "db_storage";
  std::error_code ec;
  if (!std::filesystem::is_directory(db_storage, ec) || ec) {
    return out;
  }

  const auto iter_opts = std::filesystem::directory_options::skip_permission_denied;
  for (std::filesystem::recursive_directory_iterator it(db_storage, iter_opts, ec), end;
       !ec && it != end;
       it.increment(ec)) {
    const std::filesystem::path p = it->path();
    std::error_code fec;
    if (!std::filesystem::is_regular_file(p, fec) || fec) {
      continue;
    }

    const std::string fname = path_to_utf8(p.filename());
    const std::string fname_lower = ascii_lower(fname);
    if (!ends_with(fname_lower, ".db")) {
      continue;
    }

    std::error_code rec;
    const std::filesystem::path rel = std::filesystem::relative(p, db_storage, rec);
    std::string rel_utf8 = rec ? fname : path_to_utf8(rel.generic_u8string().empty() ? rel : rel);
    std::replace(rel_utf8.begin(), rel_utf8.end(), '\\', '/');

    const std::string rel_lower = ascii_lower(rel_utf8);
    SourceDb src;
    src.kind = classify_db(rel_lower, fname_lower);
    src.path = p;
    src.relative_path = std::move(rel_utf8);

    const std::filesystem::path wal_path = utf8_to_path(path_to_utf8(p) + "-wal");
    std::error_code wec;
    src.has_wal = std::filesystem::is_regular_file(wal_path, wec) && !wec;
    out.push_back(std::move(src));
  }

  std::sort(out.begin(), out.end(), [](const SourceDb& a, const SourceDb& b) {
    return a.relative_path < b.relative_path;
  });
  return out;
}

Result<std::vector<Account>> Discovery::discover(const DiscoveryOptions& opts) {
  if (!opts.explicit_root.empty()) {
    std::error_code ec;
    const bool exists = std::filesystem::exists(opts.explicit_root, ec);
    if (ec == std::errc::permission_denied) {
      return Error{ErrorLayer::Discovery, ErrorCode::PermissionDenied,
                   "Permission denied accessing specified --root"};
    }
    if (!exists || ec) {
      return Error{ErrorLayer::Discovery, ErrorCode::RootNotFound,
                   "Specified --root path does not exist"};
    }
    if (!std::filesystem::is_directory(opts.explicit_root, ec) || ec) {
      return Error{ErrorLayer::Discovery, ErrorCode::RootNotFound,
                   "Specified --root path is not a directory"};
    }

    std::vector<Account> accounts;
    bool perm_denied = false;
    collect_accounts_under_dir(opts.explicit_root, accounts, perm_denied);
    if (accounts.empty()) {
      if (perm_denied) {
        return Error{ErrorLayer::Discovery, ErrorCode::PermissionDenied,
                     "Permission denied scanning account directories under --root"};
      }
      return Error{ErrorLayer::Discovery, ErrorCode::NoAccount,
                   "No valid WeChat 4.x account directory (requires db_storage/{message,contact,session}) found under --root"};
    }
    return accounts;
  }

  const std::vector<std::filesystem::path> candidates =
      !opts.custom_candidates.empty()
          ? opts.custom_candidates
          : default_candidate_roots(opts.use_env_override);

  bool any_root_existed = false;
  bool any_perm_denied = false;
  std::string tried_summary;

  for (const auto& cand : candidates) {
    if (!tried_summary.empty()) {
      tried_summary.append(", ");
    }
    tried_summary.append(redact_path(cand));

    std::error_code ec;
    const bool exists = std::filesystem::exists(cand, ec);
    if (ec == std::errc::permission_denied) {
      any_perm_denied = true;
      continue;
    }
    if (!exists || ec || !std::filesystem::is_directory(cand, ec) || ec) {
      continue;
    }
    any_root_existed = true;

    std::vector<Account> accounts;
    collect_accounts_under_dir(cand, accounts, any_perm_denied);
    if (!accounts.empty()) {
      return accounts;
    }
  }

  if (any_perm_denied && !any_root_existed) {
    return Error{ErrorLayer::Discovery, ErrorCode::PermissionDenied,
                 "Permission denied probing candidate xwechat_files directories"};
  }
  if (any_root_existed) {
    return Error{ErrorLayer::Discovery, ErrorCode::NoAccount,
                 "Found candidate xwechat_files directory, but no valid account with db_storage/{message,contact,session}"};
  }
  return Error{ErrorLayer::Discovery, ErrorCode::RootNotFound,
               "Could not locate xwechat_files in candidate paths (" + tried_summary +
                   "); specify --root <PATH>"};
}

std::string Discovery::redact_account_id(std::string_view account_id) {
  if (account_id.empty()) {
    return "<acct>";
  }
  std::array<std::uint8_t, 32> digest{};
  unsigned int dlen = 0;
  if (EVP_Digest(account_id.data(), account_id.size(),
                 digest.data(), &dlen, EVP_sha256(), nullptr) != 1 ||
      dlen < 4) {
    return "<acct>";
  }
  return "<acct:" + bytes_to_hex(Span<const std::uint8_t>(digest.data(), 4)) + ">";
}

std::string Discovery::redact_path(
    const std::filesystem::path& p,
    std::string_view account_id) {
  std::string s = path_to_utf8(p);
  if (!account_id.empty()) {
    const std::string token = redact_account_id(account_id);
    std::size_t pos = 0;
    while ((pos = s.find(account_id, pos)) != std::string::npos) {
      s.replace(pos, account_id.size(), token);
      pos += token.size();
    }
  }
  return s;
}

}  // namespace wxdt
