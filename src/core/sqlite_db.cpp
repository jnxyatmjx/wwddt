#include "core/sqlite_db.h"

#include <limits>
#include <utility>

#include "core/platform.h"

namespace wxdt {

namespace {

Error map_sqlite_rc(ErrorLayer layer, int rc, sqlite3* db, const char* context) {
  const int base_rc = rc & 0xff;
  ErrorCode code = ErrorCode::SqliteError;
  if (base_rc == SQLITE_PERM || base_rc == SQLITE_READONLY) {
    code = ErrorCode::PermissionDenied;
  } else if (base_rc == SQLITE_CANTOPEN) {
    code = ErrorCode::FileNotFound;
  }
  std::string msg = context != nullptr ? std::string(context) : std::string("SQLite error");
  msg.append(" (rc=");
  msg.append(std::to_string(rc));
  if (db != nullptr) {
    const char* errmsg = sqlite3_errmsg(db);
    if (errmsg != nullptr && *errmsg != '\0') {
      msg.append(": ");
      msg.append(errmsg);
    }
  }
  msg.push_back(')');
  return Error{layer, code, std::move(msg)};
}

}  // namespace

std::string sqlite_quote_ident(std::string_view ident) {
  std::string out;
  out.reserve(ident.size() + 2);
  out.push_back('"');
  for (char c : ident) {
    if (c == '"') {
      out.append("\"\"");
    } else {
      out.push_back(c);
    }
  }
  out.push_back('"');
  return out;
}

// --- SqliteStmt ---

SqliteStmt::~SqliteStmt() {
  if (stmt_ != nullptr) {
    sqlite3_finalize(stmt_);
    stmt_ = nullptr;
  }
}

SqliteStmt::SqliteStmt(SqliteStmt&& other) noexcept
    : db_(other.db_), stmt_(other.stmt_), layer_(other.layer_) {
  other.db_ = nullptr;
  other.stmt_ = nullptr;
}

SqliteStmt& SqliteStmt::operator=(SqliteStmt&& other) noexcept {
  if (this != &other) {
    if (stmt_ != nullptr) {
      sqlite3_finalize(stmt_);
    }
    db_ = other.db_;
    stmt_ = other.stmt_;
    layer_ = other.layer_;
    other.db_ = nullptr;
    other.stmt_ = nullptr;
  }
  return *this;
}

Error SqliteStmt::make_stmt_error(int rc, const char* context) const {
  return map_sqlite_rc(layer_, rc, db_, context);
}

Result<void> SqliteStmt::reset(bool clear_bindings) {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Cannot reset null SqliteStmt"};
  }
  const int rc = sqlite3_reset(stmt_);
  if (rc != SQLITE_OK) {
    return make_stmt_error(rc, "sqlite3_reset failed");
  }
  if (clear_bindings) {
    const int crc = sqlite3_clear_bindings(stmt_);
    if (crc != SQLITE_OK) {
      return make_stmt_error(crc, "sqlite3_clear_bindings failed");
    }
  }
  return Result<void>::success();
}

Result<void> SqliteStmt::bind_null(int index) {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Null SqliteStmt in bind_null"};
  }
  const int rc = sqlite3_bind_null(stmt_, index);
  if (rc != SQLITE_OK) {
    return make_stmt_error(rc, "sqlite3_bind_null failed");
  }
  return Result<void>::success();
}

Result<void> SqliteStmt::bind_int(int index, int value) {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Null SqliteStmt in bind_int"};
  }
  const int rc = sqlite3_bind_int(stmt_, index, value);
  if (rc != SQLITE_OK) {
    return make_stmt_error(rc, "sqlite3_bind_int failed");
  }
  return Result<void>::success();
}

Result<void> SqliteStmt::bind_int64(int index, std::int64_t value) {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Null SqliteStmt in bind_int64"};
  }
  const int rc = sqlite3_bind_int64(stmt_, index, static_cast<sqlite3_int64>(value));
  if (rc != SQLITE_OK) {
    return make_stmt_error(rc, "sqlite3_bind_int64 failed");
  }
  return Result<void>::success();
}

Result<void> SqliteStmt::bind_double(int index, double value) {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Null SqliteStmt in bind_double"};
  }
  const int rc = sqlite3_bind_double(stmt_, index, value);
  if (rc != SQLITE_OK) {
    return make_stmt_error(rc, "sqlite3_bind_double failed");
  }
  return Result<void>::success();
}

Result<void> SqliteStmt::bind_text(int index, std::string_view text) {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Null SqliteStmt in bind_text"};
  }
  if (text.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return Error{layer_, ErrorCode::InvalidArgument, "Text too large for sqlite3_bind_text"};
  }
  const char* ptr = text.empty() ? "" : text.data();
  const int rc =
      sqlite3_bind_text(stmt_, index, ptr, static_cast<int>(text.size()), SQLITE_TRANSIENT);
  if (rc != SQLITE_OK) {
    return make_stmt_error(rc, "sqlite3_bind_text failed");
  }
  return Result<void>::success();
}

Result<void> SqliteStmt::bind_blob(int index, Span<const std::uint8_t> blob) {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Null SqliteStmt in bind_blob"};
  }
  if (blob.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return Error{layer_, ErrorCode::InvalidArgument, "Blob too large for sqlite3_bind_blob"};
  }
  static constexpr std::uint8_t kDummy = 0;
  const void* ptr = blob.empty() ? static_cast<const void*>(&kDummy)
                                 : static_cast<const void*>(blob.data());
  const int rc =
      sqlite3_bind_blob(stmt_, index, ptr, static_cast<int>(blob.size()), SQLITE_TRANSIENT);
  if (rc != SQLITE_OK) {
    return make_stmt_error(rc, "sqlite3_bind_blob failed");
  }
  return Result<void>::success();
}

Result<bool> SqliteStmt::step() {
  if (stmt_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "Null SqliteStmt in step"};
  }
  const int rc = sqlite3_step(stmt_);
  if (rc == SQLITE_ROW) {
    return true;
  }
  if (rc == SQLITE_DONE) {
    return false;
  }
  return make_stmt_error(rc, "sqlite3_step failed");
}

Result<void> SqliteStmt::step_done() {
  auto res = step();
  if (!res.ok()) {
    return res.error();
  }
  if (res.value()) {
    return Error{layer_, ErrorCode::SqliteError, "Expected SQLITE_DONE, received a row"};
  }
  return Result<void>::success();
}

int SqliteStmt::column_count() const noexcept {
  return stmt_ != nullptr ? sqlite3_column_count(stmt_) : 0;
}

std::string SqliteStmt::column_name(int col) const {
  if (stmt_ == nullptr) {
    return {};
  }
  const char* name = sqlite3_column_name(stmt_, col);
  return name != nullptr ? std::string(name) : std::string();
}

int SqliteStmt::column_type(int col) const noexcept {
  return stmt_ != nullptr ? sqlite3_column_type(stmt_, col) : SQLITE_NULL;
}

bool SqliteStmt::column_is_null(int col) const noexcept {
  return column_type(col) == SQLITE_NULL;
}

std::int64_t SqliteStmt::column_int64(int col) const noexcept {
  return stmt_ != nullptr ? static_cast<std::int64_t>(sqlite3_column_int64(stmt_, col)) : 0;
}

double SqliteStmt::column_double(int col) const noexcept {
  return stmt_ != nullptr ? sqlite3_column_double(stmt_, col) : 0.0;
}

std::string SqliteStmt::column_text(int col) const {
  if (stmt_ == nullptr) {
    return {};
  }
  const unsigned char* txt = sqlite3_column_text(stmt_, col);
  const int n = sqlite3_column_bytes(stmt_, col);
  if (txt == nullptr || n <= 0) {
    return {};
  }
  return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

std::vector<std::uint8_t> SqliteStmt::column_blob(int col) const {
  if (stmt_ == nullptr) {
    return {};
  }
  const void* ptr = sqlite3_column_blob(stmt_, col);
  const int n = sqlite3_column_bytes(stmt_, col);
  if (ptr == nullptr || n <= 0) {
    return {};
  }
  const auto* bytes = static_cast<const std::uint8_t*>(ptr);
  return std::vector<std::uint8_t>(bytes, bytes + static_cast<std::size_t>(n));
}

// --- SqliteDb ---

SqliteDb::~SqliteDb() {
  close();
}

SqliteDb::SqliteDb(SqliteDb&& other) noexcept
    : db_(other.db_), layer_(other.layer_) {
  other.db_ = nullptr;
}

SqliteDb& SqliteDb::operator=(SqliteDb&& other) noexcept {
  if (this != &other) {
    close();
    db_ = other.db_;
    layer_ = other.layer_;
    other.db_ = nullptr;
  }
  return *this;
}

void SqliteDb::close() noexcept {
  if (db_ != nullptr) {
    sqlite3_close_v2(db_);
    db_ = nullptr;
  }
}

Error SqliteDb::make_db_error(int rc, const char* context) const {
  return map_sqlite_rc(layer_, rc, db_, context);
}

Result<SqliteDb> SqliteDb::open_readonly(
    const std::filesystem::path& db_path,
    ErrorLayer layer) {
  std::error_code ec;
  if (!std::filesystem::exists(db_path, ec) || ec) {
    const ErrorCode code =
        (layer == ErrorLayer::Store) ? ErrorCode::StoreNotFound : ErrorCode::FileNotFound;
    return Error{layer, code, "Database file not found: " + path_to_utf8(db_path)};
  }

  sqlite3* raw_db = nullptr;
  std::string utf8 = path_to_utf8(db_path);
  int flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX;
  if (layer == ErrorLayer::Adapter) {
    // Materialized snapshots already include committed WAL frames. Even if page 1
    // still declares WAL mode, never attach a stale sidecar or create a new -shm.
    const auto absolute = std::filesystem::absolute(db_path, ec);
    if (ec) return Error{layer, ErrorCode::IoError, "Cannot resolve mirror path"};
    utf8 = "file:";
    for (char c : absolute.generic_u8string()) {
      if (c == '%') utf8 += "%25";
      else if (c == '#') utf8 += "%23";
      else if (c == '?') utf8 += "%3f";
      else utf8 += c;
    }
    utf8 += "?immutable=1";
    flags |= SQLITE_OPEN_URI;
  }
  const int rc = sqlite3_open_v2(utf8.c_str(), &raw_db, flags, nullptr);
  if (rc != SQLITE_OK || raw_db == nullptr) {
    Error err = map_sqlite_rc(layer, rc, raw_db, "sqlite3_open_v2(READONLY) failed");
    if (raw_db != nullptr) {
      sqlite3_close_v2(raw_db);
    }
    return err;
  }

  sqlite3_busy_timeout(raw_db, 5000);
  SqliteDb wrapped(raw_db, layer);
  auto configured = wrapped.exec("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;");
  if (!configured) return configured.error();
  return wrapped;
}

Result<SqliteDb> SqliteDb::open_readwrite_store(const std::filesystem::path& store_path) {
  if (store_path.empty()) {
    return Error{ErrorLayer::Store, ErrorCode::InvalidArgument, "Empty store.db path"};
  }
  std::filesystem::path parent = store_path.parent_path();
  if (parent.empty()) {
    parent = utf8_to_path(".");
  }
  auto dir_res = ensure_private_dir(parent, true);
  if (!dir_res.ok()) {
    return dir_res.error();
  }

  std::error_code ec;
  if (std::filesystem::exists(store_path, ec) && !ec) {
    auto perm_check = verify_private_permissions(store_path, false);
    if (!perm_check.ok()) {
      return perm_check.error();
    }
  }

  sqlite3* raw_db = nullptr;
  const std::string utf8 = path_to_utf8(store_path);
  const int rc = sqlite3_open_v2(
      utf8.c_str(),
      &raw_db,
      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
      nullptr);
  if (rc != SQLITE_OK || raw_db == nullptr) {
    Error err = map_sqlite_rc(ErrorLayer::Store, rc, raw_db, "sqlite3_open_v2(STORE) failed");
    if (raw_db != nullptr) {
      sqlite3_close_v2(raw_db);
    }
    return err;
  }

  sqlite3_busy_timeout(raw_db, 5000);
  SqliteDb wrapped(raw_db, ErrorLayer::Store);

  // Force SQLite to materialize the file header on newly created databases so we can
  // immediately apply and verify strict 0600 / owner-only ACL permissions.
  auto init_pragma = wrapped.exec(
      "PRAGMA journal_mode = WAL;"
      "PRAGMA synchronous = NORMAL;"
      "PRAGMA foreign_keys = ON;");
  if (!init_pragma.ok()) {
    return init_pragma.error();
  }

  auto file_perm = ensure_private_file_permissions(store_path);
  if (!file_perm.ok()) {
    return file_perm.error();
  }
  return wrapped;
}

Result<void> SqliteDb::exec(std::string_view sql) {
  if (db_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "SqliteDb is not open"};
  }
  const std::string sql_str(sql);
  char* errmsg = nullptr;
  const int rc = sqlite3_exec(db_, sql_str.c_str(), nullptr, nullptr, &errmsg);
  if (rc != SQLITE_OK) {
    std::string detail = errmsg != nullptr ? std::string(errmsg) : std::string();
    if (errmsg != nullptr) {
      sqlite3_free(errmsg);
    }
    Error err = make_db_error(rc, "sqlite3_exec failed");
    if (!detail.empty() && err.message.find(detail) == std::string::npos) {
      err.message.append(" [").append(detail).push_back(']');
    }
    return err;
  }
  return Result<void>::success();
}

Result<SqliteStmt> SqliteDb::prepare(std::string_view sql) const {
  if (db_ == nullptr) {
    return Error{layer_, ErrorCode::InvalidArgument, "SqliteDb is not open"};
  }
  if (sql.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return Error{layer_, ErrorCode::InvalidArgument, "SQL string too large"};
  }
  sqlite3_stmt* raw_stmt = nullptr;
  const char* ptr = sql.empty() ? "" : sql.data();
  const int rc = sqlite3_prepare_v2(db_, ptr, static_cast<int>(sql.size()), &raw_stmt, nullptr);
  if (rc != SQLITE_OK || raw_stmt == nullptr) {
    if (raw_stmt != nullptr) {
      sqlite3_finalize(raw_stmt);
    }
    return make_db_error(rc, "sqlite3_prepare_v2 failed");
  }
  return SqliteStmt(db_, raw_stmt, layer_);
}

Result<bool> SqliteDb::table_exists(std::string_view table_name) const {
  auto stmt_res = prepare(
      "SELECT 1 FROM sqlite_master WHERE type = 'table' AND lower(name) = lower(?1) LIMIT 1;");
  if (!stmt_res.ok()) {
    return stmt_res.error();
  }
  auto& stmt = stmt_res.value();
  auto b = stmt.bind_text(1, table_name);
  if (!b.ok()) {
    return b.error();
  }
  return stmt.step();
}

std::int64_t SqliteDb::last_insert_rowid() const noexcept {
  return db_ != nullptr ? static_cast<std::int64_t>(sqlite3_last_insert_rowid(db_)) : 0;
}

int SqliteDb::changes() const noexcept {
  return db_ != nullptr ? sqlite3_changes(db_) : 0;
}

// --- SqliteTransaction ---

SqliteTransaction::~SqliteTransaction() {
  rollback();
}

SqliteTransaction::SqliteTransaction(SqliteTransaction&& other) noexcept
    : db_(other.db_), active_(other.active_) {
  other.db_ = nullptr;
  other.active_ = false;
}

SqliteTransaction& SqliteTransaction::operator=(SqliteTransaction&& other) noexcept {
  if (this != &other) {
    rollback();
    db_ = other.db_;
    active_ = other.active_;
    other.db_ = nullptr;
    other.active_ = false;
  }
  return *this;
}

Result<SqliteTransaction> SqliteTransaction::begin(SqliteDb& db) {
  auto res = db.exec("BEGIN IMMEDIATE;");
  if (!res.ok()) {
    return res.error();
  }
  return SqliteTransaction(&db);
}

Result<void> SqliteTransaction::commit() {
  if (!active_ || db_ == nullptr) {
    return Error{ErrorLayer::Store, ErrorCode::InvalidArgument,
                 "Transaction is not active in commit()"};
  }
  auto res = db_->exec("COMMIT;");
  if (!res.ok()) {
    return res.error();
  }
  active_ = false;
  return Result<void>::success();
}

void SqliteTransaction::rollback() noexcept {
  if (active_ && db_ != nullptr && db_->is_open()) {
    (void)db_->exec("ROLLBACK;");
  }
  active_ = false;
}

}  // namespace wxdt
