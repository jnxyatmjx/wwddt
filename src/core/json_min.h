#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/error.h"
#include "core/platform.h"

namespace wxdt {

// Minimal self-contained JSON representation for keystore persistence,
// key import file parsing, and CLI --json output (wipes string payloads on destruction).
class JsonValue {
 public:
  enum class Kind {
    Null,
    Bool,
    Int,
    Uint,
    String,
    Array,
    Object,
  };

  using ObjectMember = std::pair<std::string, JsonValue>;

  JsonValue() = default;
  ~JsonValue() { wipe(); }

  JsonValue(const JsonValue&) = default;
  JsonValue& operator=(const JsonValue& other) {
    if (this != &other) {
      wipe();
      kind_ = other.kind_;
      bool_val_ = other.bool_val_;
      int_val_ = other.int_val_;
      uint_val_ = other.uint_val_;
      str_val_ = other.str_val_;
      arr_val_ = other.arr_val_;
      obj_val_ = other.obj_val_;
    }
    return *this;
  }

  JsonValue(JsonValue&& other) noexcept
      : kind_(other.kind_),
        bool_val_(other.bool_val_),
        int_val_(other.int_val_),
        uint_val_(other.uint_val_),
        str_val_(std::move(other.str_val_)),
        arr_val_(std::move(other.arr_val_)),
        obj_val_(std::move(other.obj_val_)) {
    other.kind_ = Kind::Null;
  }

  JsonValue& operator=(JsonValue&& other) noexcept {
    if (this != &other) {
      wipe();
      kind_ = other.kind_;
      bool_val_ = other.bool_val_;
      int_val_ = other.int_val_;
      uint_val_ = other.uint_val_;
      str_val_ = std::move(other.str_val_);
      arr_val_ = std::move(other.arr_val_);
      obj_val_ = std::move(other.obj_val_);
      other.kind_ = Kind::Null;
    }
    return *this;
  }

  static JsonValue make_null() { return JsonValue(); }
  static JsonValue make_bool(bool v) {
    JsonValue j;
    j.kind_ = Kind::Bool;
    j.bool_val_ = v;
    return j;
  }
  static JsonValue make_int(std::int64_t v) {
    JsonValue j;
    j.kind_ = Kind::Int;
    j.int_val_ = v;
    return j;
  }
  static JsonValue make_uint(std::uint64_t v) {
    JsonValue j;
    j.kind_ = Kind::Uint;
    j.uint_val_ = v;
    return j;
  }
  static JsonValue make_string(std::string v) {
    JsonValue j;
    j.kind_ = Kind::String;
    j.str_val_ = std::move(v);
    return j;
  }
  static JsonValue make_array() {
    JsonValue j;
    j.kind_ = Kind::Array;
    return j;
  }
  static JsonValue make_object() {
    JsonValue j;
    j.kind_ = Kind::Object;
    return j;
  }

  Kind kind() const noexcept { return kind_; }
  bool is_null() const noexcept { return kind_ == Kind::Null; }
  bool is_bool() const noexcept { return kind_ == Kind::Bool; }
  bool is_int() const noexcept { return kind_ == Kind::Int; }
  bool is_uint() const noexcept { return kind_ == Kind::Uint; }
  bool is_string() const noexcept { return kind_ == Kind::String; }
  bool is_array() const noexcept { return kind_ == Kind::Array; }
  bool is_object() const noexcept { return kind_ == Kind::Object; }

  bool as_bool() const noexcept { return bool_val_; }
  std::int64_t as_int() const noexcept { return int_val_; }
  std::uint64_t as_uint() const noexcept { return uint_val_; }
  const std::string& as_string() const noexcept { return str_val_; }
  const std::vector<JsonValue>& as_array() const noexcept { return arr_val_; }
  std::vector<JsonValue>& as_array_mut() noexcept { return arr_val_; }
  const std::vector<ObjectMember>& as_object() const noexcept { return obj_val_; }

  void push(JsonValue elem) { arr_val_.push_back(std::move(elem)); }

  void set(std::string key, JsonValue val) {
    for (auto& kv : obj_val_) {
      if (kv.first == key) {
        kv.second = std::move(val);
        return;
      }
    }
    obj_val_.emplace_back(std::move(key), std::move(val));
  }

  const JsonValue* get(std::string_view key) const noexcept {
    for (const auto& kv : obj_val_) {
      if (kv.first == key) {
        return &kv.second;
      }
    }
    return nullptr;
  }

 private:
  void wipe() noexcept {
    secure_zero(&int_val_, sizeof(int_val_));
    secure_zero_string(str_val_);
    arr_val_.clear();
    for (auto& kv : obj_val_) {
      secure_zero_string(kv.first);
    }
    obj_val_.clear();
    kind_ = Kind::Null;
  }

  Kind kind_ = Kind::Null;
  bool bool_val_ = false;
  std::int64_t int_val_ = 0;
  std::uint64_t uint_val_ = 0;
  std::string str_val_;
  std::vector<JsonValue> arr_val_;
  std::vector<ObjectMember> obj_val_;
};

// An optional per-container limit bounds work before inserting object members.
// Strict key input requires unsigned integers up to UINT64_MAX and unique fields.
Result<JsonValue> parse_json(std::string_view input, std::size_t max_items = 0,
                             bool strict_integers = false);
std::string serialize_json(const JsonValue& value, bool pretty = false, bool preallocate = false);
std::string json_escape_string(std::string_view s);

}  // namespace wxdt
