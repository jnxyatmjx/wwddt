#pragma once

#include <sqlite3.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "core/error.h"
#include "core/span.h"

namespace wxdt {

// Quotes an identifier (table or column name) safely as a double-quoted SQLite identifier.
std::string sqlite_quote_ident(std::string_view ident);

class SqliteStmt {
 public:
  SqliteStmt() noexcept = default;
  SqliteStmt(sqlite3* db, sqlite3_stmt* stmt, ErrorLayer layer) noexcept
      : db_(db), stmt_(stmt), layer_(layer) {}

  ~SqliteStmt();

  SqliteStmt(const SqliteStmt&) = delete;
  SqliteStmt& operator=(const SqliteStmt&) = delete;

  SqliteStmt(SqliteStmt&& other) noexcept;
  SqliteStmt& operator=(SqliteStmt&& other) noexcept;

  bool valid() const noexcept { return stmt_ != nullptr; }
  sqlite3_stmt* raw() const noexcept { return stmt_; }

  Result<void> reset(bool clear_bindings = false);

  // 1-based parameter binding helpers.
  Result<void> bind_null(int index);
  Result<void> bind_int(int index, int value);
  Result<void> bind_int64(int index, std::int64_t value);
  Result<void> bind_double(int index, double value);
  Result<void> bind_text(int index, std::string_view text);
  Result<void> bind_blob(int index, Span<const std::uint8_t> blob);

  // Advances statement: returns true on SQLITE_ROW, false on SQLITE_DONE, Error otherwise.
  Result<bool> step();

  // Executes a write/DDL statement expected to return SQLITE_DONE.
  Result<void> step_done();

  // 0-based result column accessors.
  int column_count() const noexcept;
  std::string column_name(int col) const;
  int column_type(int col) const noexcept;
  bool column_is_null(int col) const noexcept;
  std::int64_t column_int64(int col) const noexcept;
  double column_double(int col) const noexcept;
  std::string column_text(int col) const;
  std::vector<std::uint8_t> column_blob(int col) const;

 private:
  Error make_stmt_error(int rc, const char* context) const;

  sqlite3* db_ = nullptr;
  sqlite3_stmt* stmt_ = nullptr;
  ErrorLayer layer_ = ErrorLayer::Store;
};

class SqliteDb {
 public:
  SqliteDb() noexcept = default;
  ~SqliteDb();

  SqliteDb(const SqliteDb&) = delete;
  SqliteDb& operator=(const SqliteDb&) = delete;

  SqliteDb(SqliteDb&& other) noexcept;
  SqliteDb& operator=(SqliteDb&& other) noexcept;

  // Opens a plaintext mirror or existing store database strictly read-only.
  // Never invoke on encrypted WeChat source databases!
  static Result<SqliteDb> open_readonly(
      const std::filesystem::path& db_path,
      ErrorLayer layer = ErrorLayer::Adapter);

  // Opens or creates a writable store.db inside a private directory (0700 / owner-only ACL)
  // and enforces private file permissions (0600 / owner-only ACL).
  static Result<SqliteDb> open_readwrite_store(const std::filesystem::path& store_path);

  void close() noexcept;
  bool is_open() const noexcept { return db_ != nullptr; }
  sqlite3* raw() const noexcept { return db_; }
  ErrorLayer layer() const noexcept { return layer_; }

  Result<void> exec(std::string_view sql);
  Result<SqliteStmt> prepare(std::string_view sql) const;
  Result<bool> table_exists(std::string_view table_name) const;

  std::int64_t last_insert_rowid() const noexcept;
  int changes() const noexcept;

 private:
  SqliteDb(sqlite3* db, ErrorLayer layer) noexcept : db_(db), layer_(layer) {}
  Error make_db_error(int rc, const char* context) const;

  sqlite3* db_ = nullptr;
  ErrorLayer layer_ = ErrorLayer::Store;
};

// RAII transaction wrapper: starts BEGIN IMMEDIATE on construction via begin(),
// and rolls back automatically on destruction unless commit() succeeds.
class SqliteTransaction {
 public:
  SqliteTransaction() noexcept = default;
  ~SqliteTransaction();

  SqliteTransaction(const SqliteTransaction&) = delete;
  SqliteTransaction& operator=(const SqliteTransaction&) = delete;

  SqliteTransaction(SqliteTransaction&& other) noexcept;
  SqliteTransaction& operator=(SqliteTransaction&& other) noexcept;

  static Result<SqliteTransaction> begin(SqliteDb& db);
  Result<void> commit();
  void rollback() noexcept;

 private:
  explicit SqliteTransaction(SqliteDb* db) noexcept : db_(db), active_(true) {}

  SqliteDb* db_ = nullptr;
  bool active_ = false;
};

}  // namespace wxdt
