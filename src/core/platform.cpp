#include "core/platform.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <io.h>
#include <wincrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

namespace wxdt {

void secure_zero(void* ptr, std::size_t len) noexcept {
  if (ptr == nullptr || len == 0) {
    return;
  }
  OPENSSL_cleanse(ptr, len);
#ifdef _WIN32
  SecureZeroMemory(ptr, len);
#endif
}

void disable_crash_dumps() noexcept {
#ifdef _WIN32
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#else
  struct rlimit rl {};
  rl.rlim_cur = 0;
  rl.rlim_max = 0;
  (void)setrlimit(RLIMIT_CORE, &rl);
#ifdef __linux__
  (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
#endif
}

const char* current_platform_name() noexcept {
#ifdef _WIN32
  return "windows";
#else
  return "linux";
#endif
}

std::string path_to_utf8(const std::filesystem::path& p) {
  return p.u8string();
}

std::filesystem::path utf8_to_path(std::string_view utf8) {
  return std::filesystem::u8path(utf8.begin(), utf8.end());
}

std::string get_env_utf8(const char* name) {
  if (name == nullptr || *name == '\0') {
    return {};
  }
#ifdef _WIN32
  const int wlen = MultiByteToWideChar(CP_UTF8, 0, name, -1, nullptr, 0);
  if (wlen <= 0) {
    return {};
  }
  std::wstring wname(static_cast<std::size_t>(wlen), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, name, -1, wname.data(), wlen);
  wname.pop_back();
  const wchar_t* val = _wgetenv(wname.c_str());
  if (val == nullptr || *val == L'\0') {
    return {};
  }
  const int ulen = WideCharToMultiByte(CP_UTF8, 0, val, -1, nullptr, 0, nullptr, nullptr);
  if (ulen <= 0) {
    return {};
  }
  std::string out(static_cast<std::size_t>(ulen), '\0');
  WideCharToMultiByte(CP_UTF8, 0, val, -1, out.data(), ulen, nullptr, nullptr);
  out.pop_back();
  return out;
#else
  const char* val = std::getenv(name);
  return val != nullptr ? std::string(val) : std::string();
#endif
}

std::filesystem::path default_config_dir() {
  const std::string override_dir = get_env_utf8("WXDT_CONFIG_DIR");
  if (!override_dir.empty()) {
    return utf8_to_path(override_dir);
  }
#ifdef _WIN32
  const std::string appdata = get_env_utf8("APPDATA");
  if (!appdata.empty()) {
    return utf8_to_path(appdata) / "wxdt";
  }
  const std::string userprofile = get_env_utf8("USERPROFILE");
  if (!userprofile.empty()) {
    return utf8_to_path(userprofile) / "AppData" / "Roaming" / "wxdt";
  }
  return utf8_to_path("wxdt_config");
#else
  const std::string xdg = get_env_utf8("XDG_CONFIG_HOME");
  if (!xdg.empty()) {
    return utf8_to_path(xdg) / "wxdt";
  }
  const std::string home = get_env_utf8("HOME");
  if (!home.empty()) {
    return utf8_to_path(home) / ".config" / "wxdt";
  }
  return utf8_to_path(".wxdt_config");
#endif
}

std::filesystem::path default_cache_dir() {
  const std::string override_dir = get_env_utf8("WXDT_CACHE_DIR");
  if (!override_dir.empty()) {
    return utf8_to_path(override_dir);
  }
#ifdef _WIN32
  const std::string local_appdata = get_env_utf8("LOCALAPPDATA");
  if (!local_appdata.empty()) {
    return utf8_to_path(local_appdata) / "wxdt";
  }
  const std::string userprofile = get_env_utf8("USERPROFILE");
  if (!userprofile.empty()) {
    return utf8_to_path(userprofile) / "AppData" / "Local" / "wxdt";
  }
  return utf8_to_path("wxdt_cache");
#else
  const std::string xdg = get_env_utf8("XDG_CACHE_HOME");
  if (!xdg.empty()) {
    return utf8_to_path(xdg) / "wxdt";
  }
  const std::string home = get_env_utf8("HOME");
  if (!home.empty()) {
    return utf8_to_path(home) / ".cache" / "wxdt";
  }
  return utf8_to_path(".wxdt_cache");
#endif
}

namespace {

#ifdef _WIN32
Result<std::vector<std::uint8_t>> query_current_user_token_buf() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                 "OpenProcessToken failed"};
  }
  DWORD needed = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
  if (needed == 0) {
    CloseHandle(token);
    return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                 "GetTokenInformation size query failed"};
  }
  std::vector<std::uint8_t> buf(needed);
  if (!GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) {
    CloseHandle(token);
    return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                 "GetTokenInformation failed"};
  }
  CloseHandle(token);
  return buf;
}

Result<void> check_windows_private_path(const std::filesystem::path& path, bool is_dir) {
  const DWORD attrs = GetFileAttributesW(path.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    const DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
      return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Path does not exist"};
    }
    return Error{ErrorLayer::Platform,
                 err == ERROR_ACCESS_DENIED ? ErrorCode::PermissionDenied : ErrorCode::IoError,
                 "GetFileAttributesW failed with error " + std::to_string(err)};
  }
  if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Private path must not be a reparse point"};
  }
  const bool directory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
  if (directory != is_dir) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 is_dir ? "Expected private directory" : "Expected regular file"};
  }
  return Result<void>::success();
}

Result<void> set_windows_owner_only_acl(const std::filesystem::path& path, bool is_dir) {
  if (auto type = check_windows_private_path(path, is_dir); !type) return type;
  auto tok_res = query_current_user_token_buf();
  if (!tok_res.ok()) {
    return tok_res.error();
  }
  auto* token_user = reinterpret_cast<TOKEN_USER*>(tok_res.value().data());
  PSID user_sid = token_user->User.Sid;

  EXPLICIT_ACCESS_W ea{};
  ea.grfAccessPermissions = GENERIC_ALL;
  ea.grfAccessMode = SET_ACCESS;
  ea.grfInheritance = is_dir ? SUB_CONTAINERS_AND_OBJECTS_INHERIT : NO_INHERITANCE;
  ea.Trustee.pMultipleTrustee = nullptr;
  ea.Trustee.MultipleTrusteeOperation = NO_MULTIPLE_TRUSTEE;
  ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
  ea.Trustee.ptstrName = static_cast<LPWSTR>(user_sid);

  PACL dacl = nullptr;
  const DWORD acl_rc = SetEntriesInAclW(1, &ea, nullptr, &dacl);
  if (acl_rc != ERROR_SUCCESS || dacl == nullptr) {
    return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                 "SetEntriesInAclW failed"};
  }

  std::wstring wpath = path.wstring();
  std::vector<wchar_t> mutable_path(wpath.begin(), wpath.end());
  mutable_path.push_back(L'\0');

  const DWORD sec_rc = SetNamedSecurityInfoW(
      mutable_path.data(),
      SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
      nullptr,
      nullptr,
      dacl,
      nullptr);
  LocalFree(dacl);
  if (sec_rc != ERROR_SUCCESS) {
    return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                 "SetNamedSecurityInfoW failed"};
  }
  return Result<void>::success();
}
#endif

std::string random_temp_suffix() {
  std::array<std::uint8_t, 8> rnd{};
  if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    for (std::size_t i = 0; i < rnd.size(); ++i) {
      rnd[i] = static_cast<std::uint8_t>((now >> (i * 8)) & 0xffu);
    }
  }
  return bytes_to_hex(rnd);
}

}  // namespace

Result<void> ensure_private_dir(const std::filesystem::path& dir, bool mark_cache_no_index) {
  if (dir.empty()) {
    return Error{ErrorLayer::Platform, ErrorCode::InvalidArgument, "Empty directory path"};
  }
  std::error_code ec;
  const bool existed = std::filesystem::exists(dir, ec);
  if (ec) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "Failed to stat directory: " + ec.message()};
  }
  if (!existed) {
    std::filesystem::create_directories(dir, ec);
    if (ec) {
      return Error{ErrorLayer::Platform, ErrorCode::IoError,
                   "Failed to create directory: " + ec.message()};
    }
  } else if (!std::filesystem::is_directory(dir, ec)) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "Target path exists and is not a directory"};
  }

#ifdef _WIN32
  auto acl_res = set_windows_owner_only_acl(dir, true);
  if (!acl_res.ok()) {
    return acl_res.error();
  }
  if (mark_cache_no_index) {
    const DWORD attrs = GetFileAttributesW(dir.wstring().c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
      (void)SetFileAttributesW(dir.wstring().c_str(),
                               attrs | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    }
  }
#else
  struct stat st {};
  if (::lstat(dir.c_str(), &st) != 0) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "lstat failed on directory: " + std::string(std::strerror(errno))};
  }
  if (S_ISLNK(st.st_mode)) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Private directory must not be a symbolic link"};
  }
  if (!existed) {
    if (::chmod(dir.c_str(), 0700) != 0) {
      return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                   "chmod 0700 failed: " + std::string(std::strerror(errno))};
    }
  } else {
    auto perm_res = verify_private_permissions(dir, true);
    if (!perm_res.ok()) {
      return perm_res.error();
    }
  }
#endif

  if (mark_cache_no_index) {
    const std::filesystem::path tag_path = dir / "CACHEDIR.TAG";
    if (!std::filesystem::exists(tag_path, ec)) {
      static constexpr char kCacheTag[] =
          "Signature: 8a477f597d28d172789f06886806bc55\n"
          "# Created by wxdt to exclude plaintext cache from desktop indexers/backups.\n";
      const Span<const std::uint8_t> tag_bytes(
          reinterpret_cast<const std::uint8_t*>(kCacheTag), sizeof(kCacheTag) - 1);
      (void)write_private_file_atomic(tag_path, tag_bytes);
    }
  }
  return Result<void>::success();
}

Result<void> ensure_private_file_permissions(const std::filesystem::path& file_path) {
  if (file_path.empty()) {
    return Error{ErrorLayer::Platform, ErrorCode::InvalidArgument, "Empty file path"};
  }
#ifdef _WIN32
  auto acl_res = set_windows_owner_only_acl(file_path, false);
  if (!acl_res.ok()) {
    return acl_res.error();
  }
  return verify_private_permissions(file_path, false);
#else
  struct stat st {};
  if (::lstat(file_path.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      return Error{ErrorLayer::Platform, ErrorCode::FileNotFound,
                   "File does not exist: " + path_to_utf8(file_path)};
    }
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "lstat failed: " + std::string(std::strerror(errno))};
  }
  if (S_ISLNK(st.st_mode)) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Private file must not be a symbolic link"};
  }
  if (!S_ISREG(st.st_mode)) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "Expected regular file: " + path_to_utf8(file_path)};
  }
  if (::chmod(file_path.c_str(), 0600) != 0) {
    return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                 "chmod 0600 failed: " + std::string(std::strerror(errno))};
  }
  return verify_private_permissions(file_path, false);
#endif
}

Result<void> verify_private_permissions(const std::filesystem::path& path, bool is_dir) {
#ifdef _WIN32
  if (auto type = check_windows_private_path(path, is_dir); !type) return type;
  auto tok_res = query_current_user_token_buf();
  if (!tok_res.ok()) {
    return tok_res.error();
  }
  auto* token_user = reinterpret_cast<TOKEN_USER*>(tok_res.value().data());
  PSID user_sid = token_user->User.Sid;

  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR sd = nullptr;
  auto acl_path = path.wstring();
  const DWORD rc = GetNamedSecurityInfoW(
      acl_path.data(),
      SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION,
      nullptr,
      nullptr,
      &dacl,
      nullptr,
      &sd);
  if (rc != ERROR_SUCCESS) {
    return Error{ErrorLayer::Platform,
                 rc == ERROR_ACCESS_DENIED ? ErrorCode::PermissionDenied : ErrorCode::IoError,
                 "GetNamedSecurityInfoW failed with error " + std::to_string(rc)};
  }
  if (dacl == nullptr) {
    if (sd != nullptr) LocalFree(sd);
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Path has a NULL DACL (accessible to everyone)"};
  }
  ACL_SIZE_INFORMATION acl_info{};
  if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
    LocalFree(sd);
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "GetAclInformation failed"};
  }
  for (DWORD i = 0; i < acl_info.AceCount; ++i) {
    void* ace_ptr = nullptr;
    if (!GetAce(dacl, i, &ace_ptr) || ace_ptr == nullptr) {
      LocalFree(sd);
      return Error{ErrorLayer::Platform, ErrorCode::IoError, "GetAce failed"};
    }
    auto* hdr = static_cast<ACE_HEADER*>(ace_ptr);
    if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
      auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(ace_ptr);
      PSID ace_sid = reinterpret_cast<PSID>(&allowed->SidStart);
      if (EqualSid(ace_sid, user_sid)) {
        continue;
      }
      if (IsWellKnownSid(ace_sid, WinWorldSid) ||
          IsWellKnownSid(ace_sid, WinAuthenticatedUserSid) ||
          IsWellKnownSid(ace_sid, WinBuiltinUsersSid)) {
        LocalFree(sd);
        return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                     "Windows ACL grants broad access beyond current user"};
      }
    }
  }
  LocalFree(sd);
  return Result<void>::success();
#else
  struct stat st {};
  if (::lstat(path.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      return Error{ErrorLayer::Platform, ErrorCode::FileNotFound, "Path does not exist"};
    }
    if (errno == EACCES || errno == EPERM) {
      return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                   "Permission denied checking private path"};
    }
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "lstat failed: " + std::string(std::strerror(errno))};
  }
  if (S_ISLNK(st.st_mode)) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Path must not be a symbolic link"};
  }
  if (is_dir && !S_ISDIR(st.st_mode)) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Expected directory for keystore directory"};
  }
  if (!is_dir && !S_ISREG(st.st_mode)) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Expected regular file for keystore"};
  }
  if (st.st_uid != ::geteuid()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Path is not owned by the current effective user"};
  }
  const mode_t mode = st.st_mode & 0777;
  if ((mode & 0077) != 0) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "0%03o", static_cast<unsigned>(mode));
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 std::string("Permissions too permissive (mode ") + buf +
                     (is_dir ? ", expected 0700)" : ", expected 0600)")};
  }
  if (!is_dir && (mode & 0100) != 0) {
    return Error{ErrorLayer::KeyStore, ErrorCode::InsecurePermissions,
                 "Keystore file must not have execute permission (expected 0600)"};
  }
  return Result<void>::success();
#endif
}

namespace {

Result<std::vector<std::uint8_t>> read_shared_impl(
    const std::filesystem::path& path,
    std::uint64_t offset,
    bool limit_bytes,
    std::size_t max_bytes,
    SharedFileStat* out_stat) {
#ifdef _WIN32
  HANDLE h = CreateFileW(
      path.wstring().c_str(),
      GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr,
      OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
      nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    const DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
      return Error{ErrorLayer::Platform, ErrorCode::FileNotFound,
                   "File not found: " + path_to_utf8(path)};
    }
    if (err == ERROR_ACCESS_DENIED) {
      return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                   "Access denied opening file: " + path_to_utf8(path)};
    }
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "CreateFileW failed with error " + std::to_string(err)};
  }

  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(h, &info)) {
    CloseHandle(h);
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "GetFileInformationByHandle failed"};
  }
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    CloseHandle(h);
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "Path is a directory, expected regular file: " + path_to_utf8(path)};
  }

  const std::uint64_t file_size =
      (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) |
      static_cast<std::uint64_t>(info.nFileSizeLow);
  const std::uint64_t ft =
      (static_cast<std::uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
      static_cast<std::uint64_t>(info.ftLastWriteTime.dwLowDateTime);
  if (out_stat != nullptr) {
    out_stat->size = file_size;
    out_stat->mtime_ns = ft * 100ULL;
  }

  if (offset >= file_size || (limit_bytes && max_bytes == 0)) {
    CloseHandle(h);
    return std::vector<std::uint8_t>{};
  }
  if (offset > 0) {
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
      CloseHandle(h);
      return Error{ErrorLayer::Platform, ErrorCode::IoError, "SetFilePointerEx failed"};
    }
  }

  std::uint64_t target_u64 = file_size - offset;
  if (limit_bytes && static_cast<std::uint64_t>(max_bytes) < target_u64) {
    target_u64 = static_cast<std::uint64_t>(max_bytes);
  }
  if (target_u64 > static_cast<std::uint64_t>(SIZE_MAX)) {
    CloseHandle(h);
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "File too large to fit in memory"};
  }

  const auto target = static_cast<std::size_t>(target_u64);
  std::vector<std::uint8_t> buf(target);
  std::size_t total = 0;
  while (total < target) {
    const std::size_t rem = target - total;
    const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(rem, 1u << 24));
    DWORD got = 0;
    if (!ReadFile(h, buf.data() + total, chunk, &got, nullptr)) {
      CloseHandle(h);
      return Error{ErrorLayer::Platform, ErrorCode::IoError, "ReadFile failed"};
    }
    if (got == 0) {
      buf.resize(total);
      break;
    }
    total += static_cast<std::size_t>(got);
  }
  CloseHandle(h);
  return buf;
#else
  int flags = O_RDONLY;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  const int fd = ::open(path.c_str(), flags);
  if (fd < 0) {
    if (errno == ENOENT || errno == ENOTDIR) {
      return Error{ErrorLayer::Platform, ErrorCode::FileNotFound,
                   "File not found: " + path_to_utf8(path)};
    }
    if (errno == EACCES || errno == EPERM) {
      return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                   "Permission denied: " + path_to_utf8(path)};
    }
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "open failed: " + std::string(std::strerror(errno))};
  }

  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    const int saved = errno;
    ::close(fd);
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "fstat failed: " + std::string(std::strerror(saved))};
  }
  if (!S_ISREG(st.st_mode)) {
    ::close(fd);
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "Path is not a regular file: " + path_to_utf8(path)};
  }

  const auto file_size = static_cast<std::uint64_t>(st.st_size < 0 ? 0 : st.st_size);
  const std::uint64_t mtime_ns =
      static_cast<std::uint64_t>(st.st_mtim.tv_sec) * 1000000000ULL +
      static_cast<std::uint64_t>(st.st_mtim.tv_nsec);
  if (out_stat != nullptr) {
    out_stat->size = file_size;
    out_stat->mtime_ns = mtime_ns;
  }

  if (offset >= file_size || (limit_bytes && max_bytes == 0)) {
    ::close(fd);
    return std::vector<std::uint8_t>{};
  }

  std::uint64_t target_u64 = file_size - offset;
  if (limit_bytes && static_cast<std::uint64_t>(max_bytes) < target_u64) {
    target_u64 = static_cast<std::uint64_t>(max_bytes);
  }
  if (target_u64 > static_cast<std::uint64_t>(SIZE_MAX)) {
    ::close(fd);
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "File too large to fit in memory"};
  }

  const auto target = static_cast<std::size_t>(target_u64);
  std::vector<std::uint8_t> buf(target);
  std::size_t total = 0;
  while (total < target) {
    const std::size_t rem = target - total;
    const auto pos = static_cast<off_t>(offset + total);
    const ssize_t n = ::pread(fd, buf.data() + total, std::min<std::size_t>(rem, 1u << 24), pos);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int saved = errno;
      ::close(fd);
      return Error{ErrorLayer::Platform, ErrorCode::IoError,
                   "pread failed: " + std::string(std::strerror(saved))};
    }
    if (n == 0) {
      buf.resize(total);
      break;
    }
    total += static_cast<std::size_t>(n);
  }
  ::close(fd);
  return buf;
#endif
}

}  // namespace

Result<SharedFileStat> stat_shared_file(const std::filesystem::path& path) {
  SharedFileStat st{};
  auto r = read_shared_impl(path, 0, true, 0, &st);
  if (!r.ok()) {
    return r.error();
  }
  return st;
}

Result<std::vector<std::uint8_t>> read_shared_file_range(
    const std::filesystem::path& path,
    std::uint64_t offset,
    std::size_t max_bytes,
    SharedFileStat* out_stat) {
  return read_shared_impl(path, offset, true, max_bytes, out_stat);
}

Result<std::vector<std::uint8_t>> read_shared_file_prefix(
    const std::filesystem::path& path,
    std::size_t max_bytes,
    SharedFileStat* out_stat) {
  return read_shared_impl(path, 0, true, max_bytes, out_stat);
}

Result<std::vector<std::uint8_t>> read_shared_file_all(
    const std::filesystem::path& path,
    SharedFileStat* out_stat) {
  return read_shared_impl(path, 0, false, 0, out_stat);
}

Result<void> write_private_file_atomic(
    const std::filesystem::path& dest_path,
    Span<const std::uint8_t> content) {
  std::filesystem::path parent = dest_path.parent_path();
  if (parent.empty()) {
    parent = utf8_to_path(".");
  }
  std::error_code ec;
  if (!std::filesystem::exists(parent, ec)) {
    auto dir_res = ensure_private_dir(parent, false);
    if (!dir_res.ok()) {
      return dir_res.error();
    }
  }

  const std::string tmp_name =
      path_to_utf8(dest_path.filename()) + ".tmp." + random_temp_suffix();
  const std::filesystem::path tmp_path = parent / utf8_to_path(tmp_name);

#ifdef _WIN32
  HANDLE h = CreateFileW(
      tmp_path.wstring().c_str(),
      GENERIC_WRITE,
      0,
      nullptr,
      CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL,
      nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "CreateFileW failed for temporary file"};
  }

  std::size_t written_total = 0;
  while (written_total < content.size()) {
    const std::size_t rem = content.size() - written_total;
    const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(rem, 1u << 24));
    DWORD written = 0;
    if (!WriteFile(h, content.data() + written_total, chunk, &written, nullptr)) {
      CloseHandle(h);
      std::filesystem::remove(tmp_path, ec);
      return Error{ErrorLayer::Platform, ErrorCode::IoError, "WriteFile failed"};
    }
    written_total += static_cast<std::size_t>(written);
  }
  if (!FlushFileBuffers(h)) {
    CloseHandle(h);
    std::filesystem::remove(tmp_path, ec);
    return Error{ErrorLayer::Platform, ErrorCode::IoError, "FlushFileBuffers failed"};
  }
  CloseHandle(h);

  auto acl_res = set_windows_owner_only_acl(tmp_path, false);
  if (!acl_res.ok()) {
    std::filesystem::remove(tmp_path, ec);
    return acl_res.error();
  }

  if (!MoveFileExW(tmp_path.wstring().c_str(),
                   dest_path.wstring().c_str(),
                   MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    const DWORD err = GetLastError();
    std::filesystem::remove(tmp_path, ec);
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "MoveFileExW failed with error " + std::to_string(err)};
  }
  return Result<void>::success();
#else
  int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  const int fd = ::open(tmp_path.c_str(), flags, 0600);
  if (fd < 0) {
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "Failed to create temp file: " + std::string(std::strerror(errno))};
  }
  if (::fchmod(fd, 0600) != 0) {
    const int saved = errno;
    ::close(fd);
    ::unlink(tmp_path.c_str());
    return Error{ErrorLayer::Platform, ErrorCode::PermissionDenied,
                 "fchmod 0600 failed: " + std::string(std::strerror(saved))};
  }

  std::size_t written_total = 0;
  while (written_total < content.size()) {
    const std::size_t rem = content.size() - written_total;
    const ssize_t n =
        ::write(fd, content.data() + written_total, std::min<std::size_t>(rem, 1u << 24));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int saved = errno;
      ::close(fd);
      ::unlink(tmp_path.c_str());
      return Error{ErrorLayer::Platform, ErrorCode::IoError,
                   "write failed: " + std::string(std::strerror(saved))};
    }
    written_total += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) != 0) {
    const int saved = errno;
    ::close(fd);
    ::unlink(tmp_path.c_str());
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "fsync failed: " + std::string(std::strerror(saved))};
  }
  ::close(fd);

  if (::rename(tmp_path.c_str(), dest_path.c_str()) != 0) {
    const int saved = errno;
    ::unlink(tmp_path.c_str());
    return Error{ErrorLayer::Platform, ErrorCode::IoError,
                 "rename failed: " + std::string(std::strerror(saved))};
  }
  return Result<void>::success();
#endif
}

Result<std::filesystem::path> private_staging_dir(const std::filesystem::path& parent) {
  std::error_code ec;
  if (!parent.empty() && !std::filesystem::exists(parent, ec)) {
    if (auto r = ensure_private_dir(parent); !r) return r.error();
  }
  auto path = parent / utf8_to_path(".wxdt-" + random_temp_suffix());
#ifdef _WIN32
  const bool created = CreateDirectoryW(path.c_str(), nullptr) != 0;
#else
  const bool created = ::mkdir(path.c_str(), 0700) == 0;
#endif
  if (!created) return Error{ErrorLayer::Platform, ErrorCode::IoError, "Cannot stage export"};
  if (auto r = ensure_private_dir(path); !r) {
    std::filesystem::remove(path, ec);
    return r.error();
  }
  return path;
}

Result<void> publish_private_file(const std::filesystem::path& staged,
                                  const std::filesystem::path& dest, bool force) {
  if (auto r = ensure_private_file_permissions(staged); !r) return r;
#ifdef _WIN32
  DWORD flags = MOVEFILE_WRITE_THROUGH;
  if (force) flags |= MOVEFILE_REPLACE_EXISTING;
  if (MoveFileExW(staged.c_str(), dest.c_str(), flags)) return {};
#else
  // link is atomic and fails on EEXIST. The staging owner unlinks its copy.
  if ((force ? ::rename(staged.c_str(), dest.c_str()) : ::link(staged.c_str(), dest.c_str())) == 0)
    return {};
#endif
  return Error{ErrorLayer::Platform, ErrorCode::IoError, "Cannot publish export file"};
}

std::string current_utc_iso8601() {
  const std::time_t now = std::time(nullptr);
  std::tm utc_tm{};
#ifdef _WIN32
  gmtime_s(&utc_tm, &now);
#else
  gmtime_r(&now, &utc_tm);
#endif
  char buf[64]{};
  if (std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm) == 0) {
    return "1970-01-01T00:00:00Z";
  }
  return std::string(buf);
}

bool stdin_is_tty() noexcept {
#ifdef _WIN32
  return _isatty(_fileno(stdin)) != 0;
#else
  return ::isatty(STDIN_FILENO) != 0;
#endif
}

#ifdef _WIN32
Result<std::vector<std::uint8_t>> dpapi_protect(Span<const std::uint8_t> plaintext) {
  BYTE dummy = 0;
  DATA_BLOB in_blob{};
  in_blob.cbData = static_cast<DWORD>(plaintext.size());
  in_blob.pbData = plaintext.empty() ? &dummy : const_cast<BYTE*>(plaintext.data());

  DATA_BLOB out_blob{};
  if (!CryptProtectData(&in_blob, L"wxdt-keystore", nullptr, nullptr, nullptr,
                        CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
    return Error{ErrorLayer::KeyStore, ErrorCode::DpapiError,
                 "CryptProtectData failed with error " + std::to_string(GetLastError())};
  }
  std::vector<std::uint8_t> out(out_blob.pbData, out_blob.pbData + out_blob.cbData);
  if (out_blob.pbData != nullptr) {
    LocalFree(out_blob.pbData);
  }
  return out;
}

Result<SecureBuffer> dpapi_unprotect(Span<const std::uint8_t> ciphertext) {
  if (ciphertext.empty()) {
    return Error{ErrorLayer::KeyStore, ErrorCode::DpapiError, "Empty DPAPI ciphertext"};
  }
  DATA_BLOB in_blob{};
  in_blob.cbData = static_cast<DWORD>(ciphertext.size());
  in_blob.pbData = const_cast<BYTE*>(ciphertext.data());

  DATA_BLOB out_blob{};
  if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
    return Error{ErrorLayer::KeyStore, ErrorCode::DpapiError,
                 "CryptUnprotectData failed with error " + std::to_string(GetLastError())};
  }
  SecureBuffer plain(out_blob.cbData);
  if (out_blob.cbData > 0 && out_blob.pbData != nullptr) {
    std::memcpy(plain.data(), out_blob.pbData, out_blob.cbData);
    secure_zero(out_blob.pbData, out_blob.cbData);
  }
  if (out_blob.pbData != nullptr) {
    LocalFree(out_blob.pbData);
  }
  return plain;
}
#endif

}  // namespace wxdt
