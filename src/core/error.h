#pragma once

#include <cstdint>
#include <string>
#include <utility>

namespace wxdt {

// Exit code classification per DESIGN.md section 4.10.
enum class ExitCode : int {
  Ok = 0,
  Usage = 2,
  KeyError = 3,
  SourceUnreadable = 4,
  Degraded = 5,
};

enum class ErrorLayer {
  Usage,
  Platform,
  Discovery,
  KeyStore,
  Engine,
  Adapter,
  Domain,
  Store,
  Service,
};

enum class ErrorCode {
  // Usage
  InvalidArgument,
  ForbiddenCliSecret,

  // Platform / IO
  IoError,
  PermissionDenied,
  FileNotFound,

  // Discovery
  RootNotFound,
  NoAccount,

  // KeyStore
  NoMatch,
  AmbiguousForm,
  InsecurePermissions,
  StoreCorrupted,
  InvalidKeyInput,
  KeyNotFound,
  DpapiError,

  // Engine / SQLite / Store / Schema
  HmacMismatch,
  SnapshotUnstable,
  WalCorrupt,
  UnsupportedFormat,
  CryptoError,
  IntegrityCheckFailed,
  SqliteUnavailable,
  SqliteError,
  StoreNotFound,
  SchemaDegraded,
};

struct Error {
  ErrorLayer layer = ErrorLayer::Engine;
  ErrorCode code = ErrorCode::IoError;
  std::string message;
  std::uint32_t page_no = 0;

  ExitCode exit_code() const noexcept {
    switch (code) {
      case ErrorCode::InvalidArgument:
      case ErrorCode::ForbiddenCliSecret:
        return ExitCode::Usage;

      case ErrorCode::NoMatch:
      case ErrorCode::AmbiguousForm:
      case ErrorCode::InsecurePermissions:
      case ErrorCode::StoreCorrupted:
      case ErrorCode::InvalidKeyInput:
      case ErrorCode::KeyNotFound:
      case ErrorCode::DpapiError:
      case ErrorCode::HmacMismatch:
        return ExitCode::KeyError;

      case ErrorCode::IoError:
      case ErrorCode::PermissionDenied:
      case ErrorCode::FileNotFound:
      case ErrorCode::CryptoError:
        return layer == ErrorLayer::KeyStore ? ExitCode::KeyError : ExitCode::SourceUnreadable;

      case ErrorCode::RootNotFound:
      case ErrorCode::NoAccount:
      case ErrorCode::SnapshotUnstable:
      case ErrorCode::UnsupportedFormat:
      case ErrorCode::SqliteError:
      case ErrorCode::StoreNotFound:
        return ExitCode::SourceUnreadable;

      case ErrorCode::WalCorrupt:
      case ErrorCode::IntegrityCheckFailed:
      case ErrorCode::SqliteUnavailable:
      case ErrorCode::SchemaDegraded:
        return ExitCode::Degraded;
    }
    return ExitCode::SourceUnreadable;
  }

  const char* layer_name() const noexcept {
    switch (layer) {
      case ErrorLayer::Usage:
        return "usage";
      case ErrorLayer::Platform:
        return "platform";
      case ErrorLayer::Discovery:
        return "discovery";
      case ErrorLayer::KeyStore:
        return "keystore";
      case ErrorLayer::Engine:
        return "engine";
      case ErrorLayer::Adapter:
        return "adapter";
      case ErrorLayer::Domain:
        return "domain";
      case ErrorLayer::Store:
        return "store";
      case ErrorLayer::Service:
        return "service";
    }
    return "unknown";
  }

  const char* code_name() const noexcept {
    switch (code) {
      case ErrorCode::InvalidArgument:
        return "InvalidArgument";
      case ErrorCode::ForbiddenCliSecret:
        return "ForbiddenCliSecret";
      case ErrorCode::IoError:
        return "IoError";
      case ErrorCode::PermissionDenied:
        return "PermissionDenied";
      case ErrorCode::FileNotFound:
        return "FileNotFound";
      case ErrorCode::RootNotFound:
        return "RootNotFound";
      case ErrorCode::NoAccount:
        return "NoAccount";
      case ErrorCode::NoMatch:
        return "NoMatch";
      case ErrorCode::AmbiguousForm:
        return "AmbiguousForm";
      case ErrorCode::InsecurePermissions:
        return "InsecurePermissions";
      case ErrorCode::StoreCorrupted:
        return "StoreCorrupted";
      case ErrorCode::InvalidKeyInput:
        return "InvalidKeyInput";
      case ErrorCode::KeyNotFound:
        return "KeyNotFound";
      case ErrorCode::DpapiError:
        return "DpapiError";
      case ErrorCode::HmacMismatch:
        return "HmacMismatch";
      case ErrorCode::SnapshotUnstable:
        return "SnapshotUnstable";
      case ErrorCode::WalCorrupt:
        return "WalCorrupt";
      case ErrorCode::UnsupportedFormat:
        return "UnsupportedFormat";
      case ErrorCode::CryptoError:
        return "CryptoError";
      case ErrorCode::IntegrityCheckFailed:
        return "IntegrityCheckFailed";
      case ErrorCode::SqliteUnavailable:
        return "SqliteUnavailable";
      case ErrorCode::SqliteError:
        return "SqliteError";
      case ErrorCode::StoreNotFound:
        return "StoreNotFound";
      case ErrorCode::SchemaDegraded:
        return "SchemaDegraded";
    }
    return "Unknown";
  }
};

template <typename T>
class Result {
 public:
  Result(T value) : has_value_(true), value_(std::move(value)), error_{} {}
  Result(Error err) : has_value_(false), value_{}, error_(std::move(err)) {}

  bool ok() const noexcept { return has_value_; }
  explicit operator bool() const noexcept { return has_value_; }

  T& value() & noexcept { return value_; }
  const T& value() const& noexcept { return value_; }
  T&& value() && noexcept { return std::move(value_); }

  const Error& error() const noexcept { return error_; }

 private:
  bool has_value_;
  T value_;
  Error error_;
};

template <>
class Result<void> {
 public:
  static Result<void> success() { return Result<void>(); }

  Result() noexcept : has_value_(true), error_{} {}
  Result(Error err) : has_value_(false), error_(std::move(err)) {}

  bool ok() const noexcept { return has_value_; }
  explicit operator bool() const noexcept { return has_value_; }

  const Error& error() const noexcept { return error_; }

 private:
  bool has_value_;
  Error error_;
};

}  // namespace wxdt
