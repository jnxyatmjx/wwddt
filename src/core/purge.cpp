#include "core/purge.h"

#include <stdexcept>

#ifdef _WIN32
#include <windows.h>
#endif

#include "core/keystore.h"

namespace wxdt {
namespace {
namespace fs = std::filesystem;

void reject(const fs::path& path, const char* reason) {
  throw std::invalid_argument(std::string("Refusing purge: ") + reason + " (" + path_to_utf8(path) + ")");
}

fs::file_status inspect(const fs::path& path) {
  const auto status = fs::symlink_status(path);
  if (!fs::exists(status)) return status;
  if (fs::is_symlink(status)) reject(path, "symbolic link");
#ifdef _WIN32
  const auto attrs = GetFileAttributesW(path.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
    reject(path, "unreadable path or reparse point");
#endif
  return status;
}

class Plan {
 public:
  explicit Plan(const fs::path& root) {
    if (!root.empty()) source = fs::canonical(root);
  }

  void check_dir(const fs::path& dir) const {
    if (!fs::is_directory(inspect(dir))) reject(dir, "expected directory");
    // Protect even partial accounts that discovery cannot open or no longer lists.
    if (fs::exists(fs::symlink_status(dir / "db_storage")) ||
        (!source.empty() && fs::equivalent(dir, source))) {
      reject(dir, "source account or source root");
    }
  }

  void check_base(const fs::path& base) const {
    if (base.empty()) reject(base, "empty directory");
    auto dir = fs::absolute(base);
    if (!fs::exists(inspect(dir))) return;
    for (; !dir.empty(); dir = dir.parent_path()) {
      check_dir(dir);
      if (dir == dir.root_path()) break;
    }
  }

  void add(const fs::path& path, bool directory = false) {
    const auto target = fs::absolute(path);
    const auto status = inspect(target);
    if (!fs::exists(status)) return;
    if (directory != fs::is_directory(status)) reject(target, "unexpected file type");
    const auto before = report.total_bytes;
    collect(target, status, directory);
    report.targets.push_back({target, report.total_bytes - before});
  }

  void execute() {
    // Delete only preflighted entries in postorder. A new child makes removal
    // of its parent fail instead of being swept up by remove_all.
    for (const auto& entry : entries) {
      check_base(entry.path.parent_path());
      const auto status = inspect(entry.path);
      if (fs::is_directory(status)) check_dir(entry.path);
      else if (!fs::is_regular_file(status) || fs::file_size(entry.path) != entry.bytes)
        reject(entry.path, "cache changed during purge");
      if (fs::remove(entry.path)) report.freed_bytes += entry.bytes;
    }
  }

  PurgeReport report;

 private:
  fs::path source;
  std::vector<PurgeItem> entries;

  void collect(const fs::path& path, fs::file_status status, bool in_tree) {
    std::uintmax_t bytes = 0;
    if (fs::is_directory(status)) {
      check_dir(path);
      for (const auto& child : fs::directory_iterator(path))
        collect(child.path(), inspect(child.path()), true);
    } else {
      if (!fs::is_regular_file(status)) reject(path, "special file");
      if (in_tree) {
        // A custom keystore can be nested inside an otherwise disposable tree.
        const KeyStore keys(path.parent_path());
        auto name = path_to_utf8(path.filename());
#ifdef _WIN32
        for (char& c : name) {
          if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        }
#endif
        if (name == path_to_utf8(keys.storage_path().filename()) ||
            name == path_to_utf8(keys.image_storage_path().filename()))
          reject(path, "keystore nested in cache tree");
      }
      bytes = fs::file_size(path);
      report.total_bytes += bytes;
    }
    entries.push_back({path, bytes});
  }
};
}  // namespace

Result<PurgeReport> purge(const PurgeOptions& options) {
  try {
    Plan plan(options.source);
    plan.check_base(options.cache);
    // Events, search and media metadata are tables in store.db.
    for (const char* name : {"store.db", "store.db-wal", "store.db-shm", "store.db-journal"})
      plan.add(options.cache / name);
    plan.add(options.cache / "mirror", true);
    plan.add(options.cache / "media_cache", true);
    if (options.include_keys) {
      plan.check_base(options.keystore);
      const KeyStore keys(options.keystore);
      plan.add(keys.storage_path());
      plan.add(keys.image_storage_path());
    }
    if (options.execute) plan.execute();
    return std::move(plan.report);
  } catch (const std::invalid_argument& e) {
    return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, e.what()};
  } catch (const fs::filesystem_error& e) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "Cannot inspect or remove " + path_to_utf8(e.path1()) + ". Stop sync/watch/serve and retry."};
  }
}
}  // namespace wxdt
