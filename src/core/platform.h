#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "core/error.h"
#include "core/span.h"

namespace wxdt {

// Securely wipes memory so compiler optimizations do not elide the zeroing.
void secure_zero(void* ptr, std::size_t len) noexcept;

inline void secure_zero_string(std::string& s) noexcept {
  if (!s.empty()) {
    secure_zero(s.data(), s.size());
    s.clear();
  }
}

// RAII buffer that wipes its contents on destruction or resize/clear.
class SecureBuffer {
 public:
  SecureBuffer() = default;
  explicit SecureBuffer(std::size_t size) : buf_(size, 0) {}
  SecureBuffer(const std::uint8_t* ptr, std::size_t len) : buf_(ptr, ptr + len) {}

  ~SecureBuffer() { clear(); }

  SecureBuffer(const SecureBuffer& other) : buf_(other.buf_) {}
  SecureBuffer& operator=(const SecureBuffer& other) {
    if (this != &other) {
      clear();
      buf_ = other.buf_;
    }
    return *this;
  }

  SecureBuffer(SecureBuffer&& other) noexcept : buf_(std::move(other.buf_)) {}
  SecureBuffer& operator=(SecureBuffer&& other) noexcept {
    if (this != &other) {
      clear();
      buf_ = std::move(other.buf_);
    }
    return *this;
  }

  void assign_from(std::string_view sv) {
    clear();
    buf_.resize(sv.size());
    for (std::size_t i = 0; i < sv.size(); ++i) {
      buf_[i] = static_cast<std::uint8_t>(sv[i]);
    }
  }

  void clear() noexcept {
    if (!buf_.empty()) {
      secure_zero(buf_.data(), buf_.size());
      buf_.clear();
    }
  }

  std::uint8_t* data() noexcept { return buf_.data(); }
  const std::uint8_t* data() const noexcept { return buf_.data(); }
  std::size_t size() const noexcept { return buf_.size(); }
  bool empty() const noexcept { return buf_.empty(); }
  Span<const std::uint8_t> span() const noexcept { return Span<const std::uint8_t>(buf_); }

  std::string_view as_string_view() const noexcept {
    return std::string_view(reinterpret_cast<const char*>(buf_.data()), buf_.size());
  }

 private:
  std::vector<std::uint8_t> buf_;
};

// Hardens the process against leaking secrets via core dumps / crash reports.
void disable_crash_dumps() noexcept;

const char* current_platform_name() noexcept;

// UTF-8 <-> std::filesystem::path conversions safe across Linux and Windows UTF-16.
std::string path_to_utf8(const std::filesystem::path& p);
std::filesystem::path utf8_to_path(std::string_view utf8);

// Reads an environment variable as UTF-8.
std::string get_env_utf8(const char* name);

// Platform config & cache directories:
// - Linux config: $XDG_CONFIG_HOME/wxdt or ~/.config/wxdt
// - Windows config: %APPDATA%\wxdt
// - Linux cache: $XDG_CACHE_HOME/wxdt or ~/.cache/wxdt
// - Windows cache: %LOCALAPPDATA%\wxdt
std::filesystem::path default_config_dir();
std::filesystem::path default_cache_dir();

// Creates directory (and parents) and restricts permissions (0700 on POSIX,
// current-user-only protected DACL on Windows). Optionally marks non-indexed for cache.
Result<void> ensure_private_dir(const std::filesystem::path& dir, bool mark_cache_no_index = false);

// Restricts an existing regular file's permissions to owner-only (0600 on POSIX,
// current-user-only protected DACL on Windows) and verifies permissions.
Result<void> ensure_private_file_permissions(const std::filesystem::path& file_path);

// Verifies that a keystore file or directory has strictly private permissions
// (POSIX: owned by euid, no symlink, mode & 0077 == 0 and no exec on file;
// Windows: non-null DACL without broad World/Users/AuthenticatedUsers grants).
Result<void> verify_private_permissions(const std::filesystem::path& path, bool is_dir);

struct SharedFileStat {
  std::uint64_t size = 0;
  std::uint64_t mtime_ns = 0;
};

// Stats a regular file in non-blocking shared read-only mode without reading content bytes.
Result<SharedFileStat> stat_shared_file(const std::filesystem::path& path);

// Opens a source file strictly read-only in non-blocking shared mode
// (Windows: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE; POSIX: O_RDONLY)
// and reads up to max_bytes starting at byte `offset` along with handle stat metadata.
Result<std::vector<std::uint8_t>> read_shared_file_range(
    const std::filesystem::path& path,
    std::uint64_t offset,
    std::size_t max_bytes,
    SharedFileStat* out_stat = nullptr);

// Opens a source file strictly read-only in non-blocking shared mode
// (Windows: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE; POSIX: O_RDONLY)
// and reads up to max_bytes from offset 0 along with handle stat metadata.
Result<std::vector<std::uint8_t>> read_shared_file_prefix(
    const std::filesystem::path& path,
    std::size_t max_bytes,
    SharedFileStat* out_stat = nullptr);

// Reads entire file via shared read-only handle along with handle stat metadata.
Result<std::vector<std::uint8_t>> read_shared_file_all(
    const std::filesystem::path& path,
    SharedFileStat* out_stat = nullptr);

// Writes content to a private temporary file in dest_path's parent directory,
// flushes to disk, sets private permissions (0600 / current-user DACL), and
// atomically replaces dest_path (POSIX rename; Windows MoveFileExW REPLACE_EXISTING).
Result<void> write_private_file_atomic(
    const std::filesystem::path& dest_path,
    Span<const std::uint8_t> content);

// Stage streaming outputs in a new owner-only sibling directory, then
// publish each file atomically without truncating an existing destination.
Result<std::filesystem::path> private_staging_dir(const std::filesystem::path& parent);
Result<void> publish_private_file(const std::filesystem::path& staged,
                                  const std::filesystem::path& dest, bool force);

// Returns current UTC timestamp in ISO-8601 format ("YYYY-MM-DDTHH:MM:SSZ").
std::string current_utc_iso8601();

// Returns true if standard input is attached to an interactive terminal.
bool stdin_is_tty() noexcept;

#ifdef _WIN32
// Windows DPAPI current-user scope encryption/decryption helpers.
Result<std::vector<std::uint8_t>> dpapi_protect(Span<const std::uint8_t> plaintext);
Result<SecureBuffer> dpapi_unprotect(Span<const std::uint8_t> ciphertext);
#endif

}  // namespace wxdt
