#include <openssl/crypto.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <set>
#include "core/http_server.h"
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#include <shellapi.h>
#endif

#include "core/discovery.h"
#include "core/error.h"
#include "core/exporter.h"
#include "core/json_min.h"
#include "core/kdf.h"
#include "core/key_provider.h"
#include "core/keystore.h"
#include "core/media.h"
#include "core/mirror_writer.h"
#include "core/page_codec.h"
#include "core/platform.h"
#include "core/purge.h"
#include "core/snapshot_reader.h"
#include "core/sync_service.h"

namespace {

using namespace wxdt;

void print_usage(std::ostream& os) {
  os << "Usage:\n"
     << "  wxdt --version\n"
     << "  wxdt version [--json]\n"
     << "  wxdt purge [--out DIR] [--keystore DIR] [--root PATH] [--include-keys] [--dry-run | --yes] [--json]\n"
     << "    Preview by default. Only --yes deletes files. Stop watch/serve first.\n"
     << "  wxdt serve --root PATH [--port N] [--bind ADDR] [--token-file PATH] [--account ID]... [--poll-ms N] [--keystore DIR]\n"
     << "  wxdt watch --root PATH [--account ID]... [--poll-ms N] [--debounce-ms N] [--reconcile-ms N] [--keystore DIR]\n"
     << "  wxdt doctor [--probe] [--root PATH] [--out DIR] [--keystore DIR] [--json]\n"
     << "  wxdt sync --root PATH [--out DIR] [--full] [--keystore DIR] [--json]\n"
     << "  wxdt search <TEXT> [--sort relevance|time] [--limit N] [--cursor C] [filters] [--json]\n"
     << "  wxdt export --format ndjson|html|md|csv --out PATH [--search TEXT] [filters]\n"
     << "              [--include-raw] [--bom] [--embed-media] [--max-embed-bytes N] [--keystore DIR] [--force] [--json]\n"
     << "  filters: [--account ID] [--conv ID] [--sender NAME] [--from TS] [--to TS]\n"
     << "           [--type TYPE] [--exclude-revoked] [--store-dir DIR]\n"
     << "  wxdt media list [--conv ID] [--state STATE] [--kind KIND] [--variant VARIANT]\n"
     << "                  [--account ID] [--limit N] [--store-dir DIR | --out DIR] [--json]\n"
     << "  wxdt media extract <MEDIA_ID> --out PATH [--force] [--format raw|ogg|wav]\n"
     << "                     [--store-dir DIR] [--keystore DIR] [--json]\n"
     << "  wxdt media key import (--from-file PATH | --stdin) [--account ID] [--keystore DIR] [--json]\n"
     << "  wxdt media key list [--keystore DIR] [--json]\n"
     << "  wxdt media key remove --account ID [--keystore DIR] [--json]\n"
     << "    Supply wxkit image_key.json or 16 ASCII / 32 hex digits. Remove shared keys with --account :default.\n"
     << "  wxdt sessions [--limit N] [--account ID] [--out DIR] [--json]\n"
     << "  wxdt contacts [--search TEXT] [--account ID] [--out DIR] [--json]\n"
     << "  wxdt show <conv_id> [--limit N] [--before CURSOR] [--account ID] [--out DIR] [--json]\n"
     << "  wxdt key import (--from-file PATH | --stdin) [--root PATH] [--keystore DIR] [--json]\n"
     << "  wxdt key list [--keystore DIR] [--json]\n"
     << "  wxdt key verify [--root PATH] [--keystore DIR] [--json]\n"
     << "  wxdt key remove <KEY_ID> [--keystore DIR] [--json]\n"
     << "  wxdt sync --mirror-only --root PATH --out DIR [--keystore DIR] [--json]\n"
     << "\n"
     << "Exit codes:\n"
     << "  0  Success\n"
     << "  2  CLI usage error (note: passing secret keys on command line is forbidden)\n"
     << "  3  Key or keystore error\n"
     << "  4  Source database or account directory unreadable / not found\n"
     << "  5  Completed in degraded state\n";
}

bool is_forbidden_secret_flag(std::string_view arg) noexcept {
  return arg == "--key" || arg == "-k" || arg == "--passphrase" || arg == "--raw-key" ||
         arg == "--secret" ||
         arg.rfind("--key=", 0) == 0 ||
         arg.rfind("--passphrase=", 0) == 0 ||
         arg.rfind("--raw-key=", 0) == 0 ||
         arg.rfind("--secret=", 0) == 0;
}

int emit_error(const Error& err, bool as_json) {
  const int code = static_cast<int>(err.exit_code());
  if (as_json) {
    JsonValue root = JsonValue::make_object();
    JsonValue e = JsonValue::make_object();
    e.set("layer", JsonValue::make_string(err.layer_name()));
    e.set("code", JsonValue::make_string(err.code_name()));
    e.set("message", JsonValue::make_string(err.message));
    e.set("exit_code", JsonValue::make_int(code));
    root.set("error", std::move(e));
    std::cout << serialize_json(root, true);
  } else {
    std::cerr << "error [" << err.layer_name() << "/" << err.code_name()
              << "]: " << err.message << "\n";
  }
  return code;
}

int run_sync_service(const SyncOptions& options, bool json) {
  auto report = SyncService::run(options);
  if (!report) {
    auto err = report.error();
    if (options.probe_only) err.message = "Unable to probe local databases";
    return emit_error(err, json);
  }
  const int code = static_cast<int>(report.value().exit_code);
  JsonValue accounts = JsonValue::make_array();
  for (const auto& account : report.value().accounts) {
    const auto& probe = account.probe;
    if (options.probe_only) {
      accounts.push(probe.to_json());
      continue;
    }
    JsonValue item = JsonValue::make_object();
    item.set("account", JsonValue::make_string(probe.redacted_account_id));
    item.set("profile_match", JsonValue::make_string(probe.profile_match));
    item.set("schema_fingerprint", JsonValue::make_string(probe.schema_fingerprint));
    item.set("status", JsonValue::make_string(probe.sync_status()));
    item.set("degraded", JsonValue::make_bool(probe.any_degraded()));
    if (!json) std::cout << probe.redacted_account_id << " " << probe.profile_match
                         << " status=" << probe.sync_status();
    auto metric = [&](const char* name, std::size_t n) {
      if (!json) std::cout << " " << name << "=" << n;
      item.set(name, JsonValue::make_int(static_cast<std::int64_t>(n)));
    };
    metric("contacts", account.contacts);
    metric("chatrooms", account.chatrooms);
    metric("sessions", account.sessions);
    metric("new_rows", account.new_rows);
    metric("window_checked", account.window_checked);
    metric("window_changed", account.window_changed);
    metric("inserted", account.messages.inserted);
    metric("updated", account.messages.updated);
    metric("unchanged", account.messages.unchanged);
    metric("deduplicated", account.messages.deduplicated);
    metric("possible_duplicates", account.messages.possible_duplicates);
    metric("revoked_by_notice", account.messages.revoked_by_notice);
    metric("unknown_types", account.unknown_types);
    metric("compressed", account.compressed);
    metric("xml_errors", account.xml_errors);
    metric("media_inserted", account.media.inserted);
    metric("media_updated", account.media.updated);
    metric("media_unchanged", account.media.unchanged);
    if (!json) std::cout << "\n";

    JsonValue warnings = JsonValue::make_array();
    auto warn = [&](const std::string& s) {
      if (!json) std::cout << "  warning: " << s << "\n";
      warnings.push(JsonValue::make_string(s));
    };
    for (const auto& warning : probe.warnings) warn(warning);
    for (const auto& db : probe.databases) {
      if (!db.error_detail.empty()) warn(db.relative_path + ": " + db.error_detail);
      for (const auto& table : db.table_patterns) {
        for (const auto& missing : table.missing_required_fields) {
          warn(db.relative_path + ": missing " + table.logical_entity + "." + missing);
        }
      }
    }
    item.set("warnings", std::move(warnings));
    accounts.push(std::move(item));
  }
  if (json || options.probe_only) {
    JsonValue output = JsonValue::make_object();
    if (options.probe_only) {
      output.set("version", JsonValue::make_string(WXDT_VERSION));
      output.set("fts5_trigram", JsonValue::make_bool(SearchIndex::available()));
      output.set("search_degraded", JsonValue::make_bool(!SearchIndex::available()));
    }
    output.set("accounts", std::move(accounts));
    output.set("exit_code", JsonValue::make_int(code));
    std::cout << serialize_json(output, true);
  }
  return code;
}

// Keep each human-readable row on one line and never interpret terminal escapes.
std::string cell(std::string s) {
  for (char& c : s) {
    if (static_cast<unsigned char>(c) < 32 || c == 127) c = ' ';
  }
  return s;
}

int cmd_query(const std::string& cmd, const std::vector<std::string>& args) {
  const bool json = std::find(args.begin(), args.end(), "--json") != args.end();
  auto usage = [&](const char* message) {
    return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, message}, json);
  };
  std::filesystem::path dir = default_cache_dir();
  std::string account, search, before, conv;
  std::size_t limit = 50;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--json") continue;
    if (a == "--help" || a == "-h") {
      print_usage(std::cout);
      return 0;
    }
    if (a == "--out" || a == "--account" || (a == "--limit" && cmd != "contacts") ||
        (a == "--before" && cmd == "show") || (a == "--search" && cmd == "contacts")) {
      if (++i == args.size() || args[i].empty() || args[i].rfind("--", 0) == 0) {
        return usage("Missing option value");
      }
      const auto& value = args[i];
      if (a == "--out") dir = utf8_to_path(value);
      else if (a == "--account") account = value;
      else if (a == "--search") search = value;
      else if (a == "--before") before = value;
      else {
        const auto end = value.data() + value.size();
        const auto parsed = std::from_chars(value.data(), end, limit);
        if (parsed.ec != std::errc{} || parsed.ptr != end || limit == 0 ||
            limit >= static_cast<std::size_t>(INT64_MAX)) {
          return usage("Invalid positive integer for --limit");
        }
      }
    } else if (cmd == "show" && conv.empty() && !a.empty() && a[0] != '-') {
      conv = a;
    } else {
      return usage("Unexpected argument");
    }
  }
  if (cmd == "show" && conv.empty()) return usage("show requires a conversation ID");
  if (!before.empty() && !decode_message_cursor(before)) return usage("Invalid cursor");
  auto store = Store::open_readonly(dir / "store.db");
  if (!store) return emit_error(store.error(), json);
  JsonValue rows = JsonValue::make_array();
  if (cmd == "sessions") {
    auto list = store.value().list_conversations(account, limit);
    if (!list) return emit_error(list.error(), json);
    for (const auto& c : list.value()) {
      if (!json) {
        std::cout << cell(c.account_id) << "\t" << c.last_activity << "\t" << cell(c.conv_id)
                  << "\t" << cell(c.display_name) << "\t" << c.unread << "\t" << cell(c.summary) << "\n";
        continue;
      }
      rows.push(c.to_json());
    }
  } else if (cmd == "contacts") {
    auto list = store.value().list_contacts(account, search);
    if (!list) return emit_error(list.error(), json);
    for (const auto& c : list.value()) {
      if (!json) {
        std::cout << cell(c.account_id) << "\t" << cell(c.username) << "\t"
                  << cell(c.display_name) << "\t" << cell(c.alias) << "\t" << c.kind << "\n";
        continue;
      }
      rows.push(c.to_json());
    }
  } else {
    auto timeline = store.value().show_messages(conv, limit, before, account);
    if (!timeline) return emit_error(timeline.error(), json);
    const auto& page = timeline.value();
    for (const auto& m : page.messages) {
      if (json) {
        rows.push(m.to_json());
      } else {
        std::cout << m.ts << "\t" << cell(m.sender) << "\t" << m.type << "\t";
        if (m.status == "revoked") std::cout << "[已撤回] ";
        if (m.parse_status != "ok") std::cout << "[" << m.parse_status << "] ";
        std::cout << cell(m.content_text) << "\n";
      }
    }
    if (json) {
      auto obj = JsonValue::make_object();
      obj.set("account_id", JsonValue::make_string(page.account_id));
      obj.set("conv_id", JsonValue::make_string(page.conv_id));
      obj.set("messages", std::move(rows));
      obj.set("has_more", JsonValue::make_bool(page.has_more));
      obj.set("next_cursor", JsonValue::make_string(page.next_cursor));
      rows = std::move(obj);
    } else if (page.has_more) {
      std::cout << "next_cursor=" << page.next_cursor << "\n";
    }
  }
  if (json) std::cout << serialize_json(rows, true);
  return 0;
}

int cmd_search_export(bool exporting, const std::vector<std::string>& args) {
  const bool json = std::find(args.begin(), args.end(), "--json") != args.end();
  auto usage = [&](const char* msg) {
    return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, msg}, json);
  };
  auto dir = default_cache_dir();
  SearchQuery q;
  ExportOptions opt;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& a = args[i];
    if (a == "--help" || a == "-h") {
      print_usage(std::cout);
      return 0;
    }
    if (a == "--json") continue;
    if (exporting && a == "--force") opt.force = true;
    else if (exporting && a == "--bom") opt.bom = true;
    else if (exporting && a == "--include-raw") opt.include_raw = true;
    else if (exporting && a == "--embed-media") opt.embed_media = true;
    else if (a == "--exclude-revoked") q.include_revoked = false;
    else if (!exporting && q.text.empty() && a.rfind("--", 0) != 0) {
      if (a.empty()) return usage("Expected search text");
      q.text = a;
    } else {
      if (a.rfind("--", 0) != 0 || ++i == args.size() || args[i].empty() ||
          args[i].rfind("--", 0) == 0) return usage("Unexpected argument or missing option value");
      const auto& v = args[i];
      if (a == "--account") q.account = v;
      else if (a == "--conv") q.conv = v;
      else if (a == "--sender") q.sender = v;
      else if (a == "--type") q.type = v;
      else if (a == "--store-dir" || (!exporting && a == "--out")) dir = utf8_to_path(v);
      else if (a == "--from" || a == "--to") {
        auto ts = parse_timestamp(v);
        if (!ts) return usage("Expected Unix seconds or local YYYY-MM-DD[THH:MM[:SS]]");
        (a == "--from" ? q.from : q.to) = ts;
      } else if (!exporting && a == "--limit") {
        const auto end = v.data() + v.size();
        const auto n = std::from_chars(v.data(), end, q.limit);
        if (n.ec != std::errc{} || n.ptr != end || !q.limit ||
            q.limit >= static_cast<std::size_t>(INT64_MAX)) return usage("Invalid --limit");
      } else if (!exporting && a == "--cursor") q.cursor = v;
      else if (!exporting && a == "--sort") {
        if (v != "time" && v != "relevance") return usage("Expected --sort relevance|time");
        q.by_time = v == "time";
      } else if (exporting && a == "--search") q.text = v;
      else if (exporting && a == "--keystore") opt.keystore = utf8_to_path(v);
      else if (exporting && a == "--out") opt.out = utf8_to_path(v);
      else if (exporting && a == "--format") {
        if (v != "ndjson" && v != "html" && v != "md" && v != "csv")
          return usage("Expected --format ndjson|html|md|csv");
        opt.format = v;
      } else if (exporting && a == "--max-embed-bytes") {
        const auto end = v.data() + v.size();
        const auto n = std::from_chars(v.data(), end, opt.max_embed_bytes);
        if (n.ec != std::errc{} || n.ptr != end || v.front() == '-')
          return usage("Invalid non-negative integer for --max-embed-bytes");
      } else return usage("Unexpected option");
    }
  }
  if (q.from && q.to && *q.from > *q.to) return usage("--from must not exceed --to");
  if (!exporting && q.text.empty()) return usage("search requires text");
  if (exporting && opt.out.empty()) return usage("export requires --out PATH");
  if (opt.bom && opt.format != "csv") return usage("--bom requires CSV");
  if (opt.embed_media && opt.format != "html") return usage("--embed-media requires --format html");

  auto store = Store::open_readonly(dir / "store.db");
  if (!store) return emit_error(store.error(), json);
  using J = JsonValue;
  auto output = J::make_object();
  bool degraded = false;
  if (exporting) {
    const std::string warning = "Plaintext export may contain third-party private data.";
    if (!json) std::cerr << warning << "\n";
    opt.filter = q;
    auto report = Exporter::run(store.value(), opt);
    if (!report) return emit_error(report.error(), json);
    const auto& r = report.value();
    degraded = r.degraded;
    output.set("warning", J::make_string(warning));
    output.set("format", J::make_string(opt.format));
    output.set("out", J::make_string(path_to_utf8(opt.out)));
    output.set("manifest", J::make_string(path_to_utf8(r.manifest)));
    output.set("count", J::make_int(r.count));
    output.set("sha256", J::make_string(r.sha256));
    if (!json) std::cout << "count=" << r.count << " manifest=" << cell(path_to_utf8(r.manifest))
                         << " sha256=" << r.sha256 << "\n";
  } else {
    auto page = SearchIndex::search(store.value(), q);
    if (!page) return emit_error(page.error(), json);
    const auto& p = page.value();
    degraded = p.degraded;
    const auto mode = p.indexed ? "index" : "scan";
    const auto sort = p.indexed && !q.by_time ? "relevance" : "time";
    if (!json) std::cout << "mode=" << mode << " sort=" << sort << "\n";
    auto hits = J::make_array();
    for (const auto& h : p.hits) {
      const auto& m = h.message;
      if (!json) {
        std::cout << m.ts << "\t" << cell(m.conv_id) << "\t" << cell(h.sender_name)
                  << "\t" << cell(m.status) << "\t" << cell(h.snippet) << "\n";
        continue;
      }
      auto row = m.to_json();
      row.set("account_id", J::make_string(m.account_id));
      row.set("sender_name", J::make_string(h.sender_name));
      row.set("conv_name", J::make_string(h.conv_name));
      row.set("snippet", J::make_string(h.snippet));
      hits.push(std::move(row));
    }
    if (!json && !p.next_cursor.empty()) std::cout << "next_cursor=" << p.next_cursor << "\n";
    output.set("mode", J::make_string(mode));
    output.set("sort", J::make_string(sort));
    output.set("hits", std::move(hits));
    output.set("has_more", J::make_bool(!p.next_cursor.empty()));
    output.set("next_cursor", J::make_string(p.next_cursor));
  }
  const int code = degraded ? static_cast<int>(ExitCode::Degraded) : 0;
  output.set("degraded", J::make_bool(degraded));
  output.set("exit_code", J::make_int(code));
  if (json) std::cout << serialize_json(output, true);
  else if (degraded) std::cerr << "degraded: FTS5 trigram unavailable or index missing\n";
  return code;
}

int cmd_doctor(const std::vector<std::string>& args) {
  std::filesystem::path root_path;
  std::filesystem::path keystore_dir = default_config_dir();
  bool json_out = std::find(args.begin(), args.end(), "--json") != args.end();
  bool probe = false;
  std::filesystem::path out;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& a = args[i];
    if (is_forbidden_secret_flag(a)) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::ForbiddenCliSecret,
                "Passing key material via command-line arguments is forbidden"},
          json_out);
    }
    if (a == "--json") {
      json_out = true;
    } else if (a == "--probe") {
      probe = true;
    } else if (a == "--out") {
      if (++i == args.size() || args[i].empty() || args[i].rfind("--", 0) == 0) {
        return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, "--out requires a DIR"}, json_out);
      }
      out = utf8_to_path(args[i]);
    } else if (a == "--root") {
      if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].rfind("--", 0) == 0) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "--root requires a PATH"},
            json_out);
      }
      root_path = utf8_to_path(args[++i]);
    } else if (a == "--keystore") {
      if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].rfind("--", 0) == 0) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "--keystore requires a DIR"},
            json_out);
      }
      keystore_dir = utf8_to_path(args[++i]);
    } else if (a == "--help" || a == "-h") {
      print_usage(std::cout);
      return 0;
    } else {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                "Unknown option for 'doctor': " + a},
          json_out);
    }
  }

  if (probe) {
    return run_sync_service({root_path, out.empty() ? default_cache_dir() : out,
                             keystore_dir, false, true}, json_out);
  }
  if (!out.empty()) {
    return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, "--out requires --probe"}, json_out);
  }
  const bool sqlite_compiled = (WXDT_HAVE_SQLITE3 != 0);
  const std::string openssl_ver = OpenSSL_version(OPENSSL_VERSION);

  KeyStore ks(keystore_dir);
  std::error_code ec;
  const bool ks_file_exists = std::filesystem::exists(ks.storage_path(), ec);
  auto ks_perm = ks.check_permissions();
  auto ks_list = ks_perm ? ks.list() : Result<std::vector<KeySummary>>(ks_perm.error());

  const std::filesystem::path cache_dir = default_cache_dir();
  const bool cache_exists = std::filesystem::exists(cache_dir, ec);
  auto cache_perm = verify_private_permissions(cache_dir, true);
  const bool cache_ok = cache_perm.ok() || cache_perm.error().code == ErrorCode::FileNotFound;

  DiscoveryOptions disc_opts;
  disc_opts.explicit_root = root_path;
  auto disc_res = Discovery::discover(disc_opts);

  bool key_error = !ks_list.ok();
  bool unreadable = false;
  bool empty_account = false;

  JsonValue report = JsonValue::make_object();
  report.set("version", JsonValue::make_string(WXDT_VERSION));
  JsonValue env_obj = JsonValue::make_object();
  const bool fts = SearchIndex::available();
  env_obj.set("fts5_trigram", JsonValue::make_bool(fts));
  env_obj.set("search_degraded", JsonValue::make_bool(!fts));
  env_obj.set("ffmpeg", JsonValue::make_bool(is_ffmpeg_available()));
  env_obj.set("platform", JsonValue::make_string(current_platform_name()));
  env_obj.set("openssl", JsonValue::make_string(openssl_ver));
  env_obj.set("sqlite3_integrity_check", JsonValue::make_bool(sqlite_compiled));
  report.set("environment", std::move(env_obj));

  JsonValue ks_obj = JsonValue::make_object();
  ks_obj.set("storage_file", JsonValue::make_string(path_to_utf8(ks.storage_path().filename())));
  ks_obj.set("initialized", JsonValue::make_bool(ks_file_exists));
  ks_obj.set("permissions_ok", JsonValue::make_bool(ks_perm.ok()));
  if (!ks_perm.ok()) {
    ks_obj.set("permission_error", JsonValue::make_string(ks_perm.error().message));
  }
  if (ks_list.ok()) {
    ks_obj.set("stored_keys",
               JsonValue::make_int(static_cast<std::int64_t>(ks_list.value().size())));
  } else {
    ks_obj.set("error", JsonValue::make_string(ks_list.error().message));
  }
  report.set("keystore", std::move(ks_obj));

  JsonValue cache_obj = JsonValue::make_object();
  cache_obj.set("exists", JsonValue::make_bool(cache_exists));
  cache_obj.set("permissions_ok", JsonValue::make_bool(cache_ok));
  report.set("cache", std::move(cache_obj));

  if (!json_out) {
    std::cout << "=== wxdt doctor (redacted) ===\n"
              << "platform: " << current_platform_name() << "\n"
              << "openssl:  " << openssl_ver << "\n"
              << "FTS5 trigram: " << (fts ? "enabled" : "degraded (bounded scan only)") << "\n"
              << "sqlite3 integrity_check: " << (sqlite_compiled ? "enabled" : "disabled") << "\n"
              << "keystore: " << (ks_file_exists ? "initialized" : "not_initialized")
              << " | permissions=" << (ks_perm.ok() ? "ok" : "INSECURE");
    if (ks_list.ok()) {
      std::cout << " | stored_keys=" << ks_list.value().size();
    }
    std::cout << "\n";
    if (!ks_perm.ok()) {
      std::cout << "  keystore_warning: " << ks_perm.error().message << "\n";
    }
    if (ks_perm && !ks_list) {
      std::cout << "  keystore_error: " << ks_list.error().code_name() << "\n";
    }
    if (!disc_res.ok()) {
      std::cout << "discovery: FAILED (" << disc_res.error().code_name() << ") - "
                << disc_res.error().message << "\n";
    } else {
      std::cout << "discovery: found " << disc_res.value().size() << " account(s)\n";
    }
  }

  JsonValue accounts_arr = JsonValue::make_array();
  if (disc_res.ok()) {
    for (const auto& acct : disc_res.value()) {
      const std::string redacted_acct = Discovery::redact_account_id(acct.account_id);
      JsonValue a_obj = JsonValue::make_object();
      a_obj.set("account", JsonValue::make_string(redacted_acct));
      a_obj.set("root",
                JsonValue::make_string(Discovery::redact_path(acct.root_path, acct.account_id)));
      a_obj.set("db_count",
                JsonValue::make_int(static_cast<std::int64_t>(acct.db_files.size())));

      if (acct.db_files.empty()) empty_account = true;
      if (!json_out) {
        std::cout << "  account " << redacted_acct << " (dbs=" << acct.db_files.size() << "):\n";
      }

      JsonValue dbs_arr = JsonValue::make_array();
      if (ks_list.ok()) {
        auto v_res = ks.verify(acct.db_files);
        if (!v_res) {
          // Verification reloads the keystore, which can fail even after a successful list.
          key_error = true;
          a_obj.set("verification_error", JsonValue::make_string(v_res.error().code_name()));
          if (!json_out) {
            std::cout << "    verification_error: " << v_res.error().code_name() << "\n";
          }
        } else {
          const VerifyReport& vr = v_res.value();
          a_obj.set("matched_dbs", JsonValue::make_int(vr.matched_dbs));
          a_obj.set("missing_key_dbs", JsonValue::make_int(vr.missing_key_dbs));
          a_obj.set("hmac_failed_dbs", JsonValue::make_int(vr.hmac_failed_dbs));
          a_obj.set("unreadable_dbs", JsonValue::make_int(vr.unreadable_dbs));

          if (vr.missing_key_dbs > 0 || vr.hmac_failed_dbs > 0) key_error = true;
          if (vr.unreadable_dbs > 0) unreadable = true;

          for (std::size_t idx = 0; idx < vr.items.size(); ++idx) {
            const auto& item = vr.items[idx];
            JsonValue d_obj = JsonValue::make_object();
            d_obj.set("relative_path", JsonValue::make_string(item.relative_path));
            d_obj.set("kind", JsonValue::make_string(source_db_kind_name(item.kind)));
            d_obj.set("has_wal", JsonValue::make_bool(acct.db_files[idx].has_wal));
            d_obj.set("key_status", JsonValue::make_string(db_verify_status_name(item.status)));
            if (!item.key_id.empty()) {
              d_obj.set("key_id", JsonValue::make_string(item.key_id));
              d_obj.set("key_form", JsonValue::make_string(item.key_form));
            }
            dbs_arr.push(std::move(d_obj));
            if (!json_out) {
              std::cout << "    - " << item.relative_path
                        << " [kind=" << source_db_kind_name(item.kind)
                        << ", wal=" << (acct.db_files[idx].has_wal ? "yes" : "no")
                        << ", status=" << db_verify_status_name(item.status);
              if (!item.key_id.empty()) {
                std::cout << ", key=" << item.key_id << "(" << item.key_form << ")";
              }
              std::cout << "]\n";
            }
          }
        }
      }
      a_obj.set("databases", std::move(dbs_arr));
      accounts_arr.push(std::move(a_obj));
    }
    report.set("discovery_status", JsonValue::make_string("ok"));
  } else {
    report.set("discovery_status", JsonValue::make_string(disc_res.error().code_name()));
    report.set("discovery_message", JsonValue::make_string(disc_res.error().message));
  }
  report.set("accounts", std::move(accounts_arr));

  // Resolve once across all accounts. Optional capabilities must never mask failures.
  ExitCode final_code = ExitCode::Ok;
  if (key_error) {
    final_code = ExitCode::KeyError;
  } else if (!disc_res) {
    final_code = disc_res.error().exit_code();
  } else if (unreadable) {
    final_code = ExitCode::SourceUnreadable;
  } else if (!fts || empty_account) {
    final_code = ExitCode::Degraded;
  }

  if (json_out) {
    report.set("exit_code", JsonValue::make_int(static_cast<int>(final_code)));
    std::cout << serialize_json(report, true);
  }
  return static_cast<int>(final_code);
}

// Resolve only discovered paths. Never open a path supplied by the key file directly.
std::vector<SourceDb> wxkit_sources(const std::filesystem::path& root, std::string_view wxid) {
  std::error_code ec;
  if (std::filesystem::is_directory(root / "db_storage", ec)) {
    return Discovery::list_sources(root);
  }
  if (root.filename() == "db_storage") return Discovery::list_sources(root.parent_path());
  if (!wxid.empty()) {
    for (const auto& base : {root, root / "xwechat_files"}) {
      for (std::filesystem::directory_iterator it(base, ec), end; !ec && it != end;
           it.increment(ec)) {
        if (path_to_utf8(it->path().filename()) == wxid) {
          return Discovery::list_sources(it->path());
        }
      }
    }
    return {};
  }
  DiscoveryOptions options;
  options.explicit_root = root;
  auto accounts = Discovery::discover(options);
  if (!accounts || accounts.value().size() != 1) return {};
  return std::move(accounts.value().front().db_files);
}

int import_wxkit(KeyStore& store, const WxkitExport& batch,
                 const std::filesystem::path& root, bool json) {
  std::vector<SourceDb> sources;
  if (!root.empty()) sources = wxkit_sources(root, batch.wxid);
  auto report = store.import_wxkit(batch, root.empty() ? nullptr : &sources);
  if (!report) return emit_error(report.error(), json);

  std::int64_t imported = 0, failed = 0, skipped = 0;
  JsonValue results = JsonValue::make_array();
  for (const auto& item : report.value().results) {
    if (item.status == "failed") ++failed;
    else if (item.status == "skipped") ++skipped;
    else ++imported;

    if (json) {
      JsonValue row = JsonValue::make_object();
      row.set("rel_path", JsonValue::make_string(item.relative_path));
      row.set("mode", JsonValue::make_string(item.mode));
      row.set("status", JsonValue::make_string(item.status));
      row.set("reason", JsonValue::make_string(item.reason));
      results.push(std::move(row));
    } else {
      std::cout << item.relative_path << " mode=" << item.mode << " " << item.status
                << " (" << item.reason << ")\n";
    }
  }
  if (json) {
    JsonValue out = JsonValue::make_object();
    out.set("imported", JsonValue::make_int(imported));
    out.set("failed", JsonValue::make_int(failed));
    out.set("skipped", JsonValue::make_int(skipped));
    out.set("results", std::move(results));
    std::cout << serialize_json(out, true);
  } else {
    std::cout << "imported=" << imported << " failed=" << failed << " skipped=" << skipped << "\n";
  }
  if (!failed) return 0;
  return static_cast<int>(imported || skipped ? ExitCode::Degraded : ExitCode::KeyError);
}

int cmd_key(const std::vector<std::string>& args) {
  if (args.empty() || args[0] == "--help" || args[0] == "-h") {
    print_usage(std::cout);
    return args.empty() ? static_cast<int>(ExitCode::Usage) : 0;
  }

  const std::string sub = args[0];
  std::filesystem::path root_path;
  std::filesystem::path keystore_dir = default_config_dir();
  std::filesystem::path from_file_path;
  bool use_stdin = false;
  bool json_out = false;
  std::vector<std::string> positionals;

  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string& a = args[i];
    if (is_forbidden_secret_flag(a)) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::ForbiddenCliSecret,
                "Passing key material on the command line is forbidden; use --from-file <PATH> or --stdin"},
          json_out);
    }
    if (a == "--json") {
      json_out = true;
    } else if (a == "--stdin") {
      use_stdin = true;
    } else if (a == "--from-file" || a == "-f") {
      if (i + 1 >= args.size()) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                  "--from-file requires a file PATH"},
            json_out);
      }
      from_file_path = utf8_to_path(args[++i]);
    } else if (a == "--root") {
      if (i + 1 >= args.size() || args[i + 1].empty()) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "--root requires a PATH"},
            json_out);
      }
      root_path = utf8_to_path(args[++i]);
    } else if (a == "--keystore") {
      if (i + 1 >= args.size()) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "--keystore requires a DIR"},
            json_out);
      }
      keystore_dir = utf8_to_path(args[++i]);
    } else if (!a.empty() && a[0] == '-') {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                "Unknown option for 'key " + sub + "': " + a},
          json_out);
    } else {
      positionals.push_back(a);
    }
  }

  KeyStore ks(keystore_dir);

  if (sub == "import") {
    // Reject any positional arguments to `wxdt key import <secret>` to prevent CLI secret leakage!
    if (!positionals.empty()) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::ForbiddenCliSecret,
                "Positional key arguments are forbidden; pass key via --from-file <PATH> or --stdin"},
          json_out);
    }
    if (!from_file_path.empty() && use_stdin) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                "Specify either --from-file or --stdin, not both"},
          json_out);
    }
    if (from_file_path.empty() && !use_stdin) {
      if (!stdin_is_tty()) {
        use_stdin = true;
      } else {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                  "key import requires --from-file <PATH> or --stdin"},
            json_out);
      }
    }

    ImportProvider provider = use_stdin
                                  ? ImportProvider::from_stream(std::cin)
                                  : ImportProvider::from_file(from_file_path);
    auto input = provider.acquire();
    if (!input) return emit_error(input.error(), json_out);
    if (const auto* batch = std::get_if<WxkitExport>(&input.value())) {
      return import_wxkit(ks, *batch, root_path, json_out);
    }

    DiscoveryOptions disc_opts;
    disc_opts.explicit_root = root_path;
    auto disc_res = Discovery::discover(disc_opts);
    if (!disc_res.ok()) {
      return emit_error(disc_res.error(), json_out);
    }

    std::vector<SourceDb> all_dbs;
    for (const auto& acct : disc_res.value()) {
      for (const auto& db : acct.db_files) {
        all_dbs.push_back(db);
      }
    }

    auto imp_res = ks.import_materials(std::get<std::vector<KeyMaterial>>(input.value()), all_dbs);
    if (!imp_res.ok()) {
      return emit_error(imp_res.error(), json_out);
    }

    const ImportReport& rep = imp_res.value();
    if (json_out) {
      JsonValue out = JsonValue::make_object();
      JsonValue imported = JsonValue::make_array();
      for (const auto& k : rep.imported_keys) {
        JsonValue ko = JsonValue::make_object();
        ko.set("key_id", JsonValue::make_string(k.key_id));
        ko.set("form", JsonValue::make_string(key_form_name(k.form)));
        ko.set("matched_db_count",
               JsonValue::make_int(static_cast<std::int64_t>(k.matched_dbs.size())));
        imported.push(std::move(ko));
      }
      out.set("imported", std::move(imported));
      out.set("matched_dbs",
              JsonValue::make_int(static_cast<std::int64_t>(rep.matched_dbs.size())));
      out.set("unmatched_dbs",
              JsonValue::make_int(static_cast<std::int64_t>(rep.unmatched_dbs.size())));
      std::cout << serialize_json(out, true);
    } else {
      for (const auto& k : rep.imported_keys) {
        std::cout << "imported key_id=" << k.key_id
                  << " form=" << key_form_name(k.form)
                  << " matched_dbs=" << k.matched_dbs.size() << "\n";
      }
      std::cout << "summary: matched=" << rep.matched_dbs.size()
                << " unmatched=" << rep.unmatched_dbs.size() << "\n";
    }
    return 0;
  }

  if (sub == "list") {
    if (!positionals.empty()) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                "'key list' takes no positional arguments"},
          json_out);
    }
    auto list_res = ks.list();
    if (!list_res.ok()) {
      return emit_error(list_res.error(), json_out);
    }
    if (json_out) {
      JsonValue arr = JsonValue::make_array();
      for (const auto& s : list_res.value()) {
        JsonValue o = JsonValue::make_object();
        o.set("key_id", JsonValue::make_string(s.key_id));
        o.set("kind", JsonValue::make_string(s.kind));
        o.set("form", JsonValue::make_string(key_form_name(s.form)));
        o.set("matched_salts",
              JsonValue::make_int(static_cast<std::int64_t>(s.matched_salts)));
        o.set("created_at", JsonValue::make_string(s.created_at));
        o.set("source", JsonValue::make_string(s.source));
        arr.push(std::move(o));
      }
      std::cout << serialize_json(arr, true);
    } else {
      if (list_res.value().empty()) {
        std::cout << "(no keys stored)\n";
      } else {
        for (const auto& s : list_res.value()) {
          std::cout << s.key_id
                    << "  kind=" << s.kind
                    << "  form=" << key_form_name(s.form)
                    << "  salts=" << s.matched_salts
                    << "  source=" << s.source
                    << "  created_at=" << s.created_at << "\n";
        }
      }
    }
    return 0;
  }

  if (sub == "verify") {
    if (!positionals.empty()) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                "'key verify' takes no positional arguments"},
          json_out);
    }
    auto perm_res = ks.check_permissions();
    if (!perm_res.ok()) {
      return emit_error(perm_res.error(), json_out);
    }

    DiscoveryOptions disc_opts;
    disc_opts.explicit_root = root_path;
    auto disc_res = Discovery::discover(disc_opts);
    if (!disc_res.ok()) {
      return emit_error(disc_res.error(), json_out);
    }

    std::uint32_t total = 0;
    std::uint32_t matched = 0;
    std::uint32_t missing = 0;
    std::uint32_t hmac_failed = 0;
    std::uint32_t unreadable = 0;

    JsonValue acct_arr = JsonValue::make_array();
    for (const auto& acct : disc_res.value()) {
      auto vr_res = ks.verify(acct.db_files);
      if (!vr_res.ok()) {
        return emit_error(vr_res.error(), json_out);
      }
      const VerifyReport& vr = vr_res.value();
      total += vr.total_dbs;
      matched += vr.matched_dbs;
      missing += vr.missing_key_dbs;
      hmac_failed += vr.hmac_failed_dbs;
      unreadable += vr.unreadable_dbs;

      const std::string red_acct = Discovery::redact_account_id(acct.account_id);
      if (json_out) {
        JsonValue ao = JsonValue::make_object();
        ao.set("account", JsonValue::make_string(red_acct));
        JsonValue items_arr = JsonValue::make_array();
        for (const auto& it : vr.items) {
          JsonValue io = JsonValue::make_object();
          io.set("relative_path", JsonValue::make_string(it.relative_path));
          io.set("kind", JsonValue::make_string(source_db_kind_name(it.kind)));
          io.set("status", JsonValue::make_string(db_verify_status_name(it.status)));
          if (!it.key_id.empty()) {
            io.set("key_id", JsonValue::make_string(it.key_id));
            io.set("form", JsonValue::make_string(it.key_form));
          }
          items_arr.push(std::move(io));
        }
        ao.set("databases", std::move(items_arr));
        acct_arr.push(std::move(ao));
      } else {
        std::cout << "account " << red_acct << ":\n";
        for (const auto& it : vr.items) {
          std::cout << "  " << it.relative_path
                    << " -> " << db_verify_status_name(it.status);
          if (!it.key_id.empty()) {
            std::cout << " (" << it.key_id << ", " << it.key_form << ")";
          }
          std::cout << "\n";
        }
      }
    }

    if (json_out) {
      JsonValue root = JsonValue::make_object();
      root.set("total_dbs", JsonValue::make_int(total));
      root.set("matched_dbs", JsonValue::make_int(matched));
      root.set("missing_key_dbs", JsonValue::make_int(missing));
      root.set("hmac_failed_dbs", JsonValue::make_int(hmac_failed));
      root.set("unreadable_dbs", JsonValue::make_int(unreadable));
      root.set("accounts", std::move(acct_arr));
      std::cout << serialize_json(root, true);
    } else {
      std::cout << "verify summary: matched=" << matched << "/" << total
                << " missing_key=" << missing
                << " hmac_failed=" << hmac_failed
                << " unreadable=" << unreadable << "\n";
    }

    if (missing > 0 || hmac_failed > 0) {
      return static_cast<int>(ExitCode::KeyError);
    }
    if (unreadable > 0) {
      return static_cast<int>(ExitCode::SourceUnreadable);
    }
    if (total == 0) {
      return static_cast<int>(ExitCode::Degraded);
    }
    return 0;
  }

  if (sub == "remove") {
    if (positionals.size() != 1) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                "Usage: wxdt key remove <KEY_ID>"},
          json_out);
    }
    auto rm_res = ks.remove(positionals[0]);
    if (!rm_res.ok()) {
      return emit_error(rm_res.error(), json_out);
    }
    if (json_out) {
      JsonValue o = JsonValue::make_object();
      o.set("removed", JsonValue::make_string(positionals[0]));
      std::cout << serialize_json(o, true);
    } else {
      std::cout << "removed key_id=" << positionals[0] << "\n";
    }
    return 0;
  }

  return emit_error(
      Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
            "Unknown 'key' subcommand: " + sub + " (expected import|list|verify|remove)"},
      json_out);
}

std::filesystem::path build_mirror_output_path(
    const std::filesystem::path& out_root,
    std::string_view account_id,
    std::string_view relative_db_path) {
  std::filesystem::path rel = utf8_to_path(relative_db_path);
  const std::string stem = path_to_utf8(rel.stem());
  const std::filesystem::path parent = rel.parent_path();
  std::filesystem::path base = out_root / utf8_to_path(account_id);
  if (!parent.empty()) {
    base /= parent;
  }
  return base / utf8_to_path(stem + ".plain.db");
}

int cmd_sync(const std::vector<std::string>& args) {
  bool mirror_only = false;
  bool full = false;
  bool json_out = std::find(args.begin(), args.end(), "--json") != args.end();
  std::filesystem::path root_path;
  std::filesystem::path out_dir;
  std::filesystem::path keystore_dir = default_config_dir();

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& a = args[i];
    if (is_forbidden_secret_flag(a)) {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::ForbiddenCliSecret,
                "Passing key material via command-line arguments is forbidden"},
          json_out);
    }
    if (a == "--mirror-only") {
      mirror_only = true;
    } else if (a == "--full") {
      full = true;
    } else if (a == "--json") {
      json_out = true;
    } else if (a == "--root") {
      if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].rfind("--", 0) == 0) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "--root requires a PATH"},
            json_out);
      }
      root_path = utf8_to_path(args[++i]);
    } else if (a == "--out") {
      if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].rfind("--", 0) == 0) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "--out requires a DIR"},
            json_out);
      }
      out_dir = utf8_to_path(args[++i]);
    } else if (a == "--keystore") {
      if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].rfind("--", 0) == 0) {
        return emit_error(
            Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "--keystore requires a DIR"},
            json_out);
      }
      keystore_dir = utf8_to_path(args[++i]);
    } else if (a == "--help" || a == "-h") {
      print_usage(std::cout);
      return 0;
    } else {
      return emit_error(
          Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                "Unknown option for 'sync': " + a},
          json_out);
    }
  }

  if (!mirror_only) {
    if (root_path.empty()) {
      return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, "sync requires --root"}, json_out);
    }
    return run_sync_service({root_path, out_dir.empty() ? default_cache_dir() : out_dir,
                             keystore_dir, full, false}, json_out);
  }
  if (full) {
    return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument,
                       "--full and --mirror-only are mutually exclusive"}, json_out);
  }
  if (root_path.empty() || out_dir.empty()) {
    return emit_error(
        Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
              "'sync --mirror-only' requires both --root <PATH> and --out <DIR>"},
        json_out);
  }

  KeyStore ks(keystore_dir);
  auto perm_res = ks.check_permissions();
  if (!perm_res.ok()) {
    return emit_error(perm_res.error(), json_out);
  }

  DiscoveryOptions disc_opts;
  disc_opts.explicit_root = root_path;
  auto disc_res = Discovery::discover(disc_opts);
  if (!disc_res.ok()) {
    return emit_error(disc_res.error(), json_out);
  }

  auto dir_res = ensure_private_dir(out_dir, true);
  if (!dir_res.ok()) {
    return emit_error(dir_res.error(), json_out);
  }

  bool any_key_err = false;
  bool any_io_err = false;
  bool any_degraded = false;
  std::uint32_t total_dbs = 0;

  JsonValue results_arr = JsonValue::make_array();

  for (const auto& acct : disc_res.value()) {
    for (const auto& db : acct.db_files) {
      ++total_dbs;
      const std::filesystem::path mirror_path =
          build_mirror_output_path(out_dir, acct.account_id, db.relative_path);

      MirrorStats stats;
      std::string status = "ok";
      std::string err_detail;
      std::string integrity_status = "skipped";

      auto prefix_res = read_shared_file_prefix(db.path, CipherParams::kSaltSize, nullptr);
      if (!prefix_res.ok() || prefix_res.value().size() < CipherParams::kSaltSize) {
        status = "failed";
        err_detail = prefix_res.ok() ? "Database smaller than 16-byte salt"
                                     : prefix_res.error().message;
        any_io_err = true;
      } else {
        std::array<std::uint8_t, CipherParams::kSaltSize> salt{};
        std::memcpy(salt.data(), prefix_res.value().data(), CipherParams::kSaltSize);

        auto key_res = ks.resolve(salt);
        if (!key_res.ok()) {
          status = "failed";
          err_detail = key_res.error().message;
          any_key_err = true;
        } else {
          MirrorStats fail_stats;
          auto mat_res = MirrorWriter::materialize_full(
              db.path, key_res.value(), mirror_path, SnapshotOptions{}, nullptr, &fail_stats);
          key_res.value().clear();

          if (!mat_res.ok()) {
            stats = fail_stats;
            status = "failed";
            err_detail = mat_res.error().message;
            if (mat_res.error().code == ErrorCode::HmacMismatch) {
              any_key_err = true;
            } else {
              any_io_err = true;
            }
          } else {
            stats = std::move(mat_res.value());
            if (stats.wal_truncated) {
              status = "degraded";
              any_degraded = true;
            }
            auto integ_res = MirrorWriter::verify_mirror(mirror_path);
            if (!integ_res || !integ_res.value().ok) {
              status = "failed";
              integrity_status = "failed";
              err_detail = "SQLite integrity_check failed";
              any_io_err = true;
            } else {
              integrity_status = integ_res.value().status();
              if (integ_res.value().index_gaps) {
                if (!stats.wal_truncated) status = integrity_status;
                any_degraded = true;
              }
            }
          }
        }
      }

      if (json_out) {
        JsonValue item = JsonValue::make_object();
        item.set("account",
                 JsonValue::make_string(Discovery::redact_account_id(acct.account_id)));
        item.set("database", JsonValue::make_string(db.relative_path));
        item.set("kind", JsonValue::make_string(source_db_kind_name(db.kind)));
        item.set("pages", JsonValue::make_int(stats.output_pages));
        item.set("main_pages", JsonValue::make_int(stats.main_db_pages));
        item.set("effective_pages", JsonValue::make_int(stats.effective_pages));
        item.set("wal_frames", JsonValue::make_int(stats.wal_total_frames));
        item.set("wal_committed_frames", JsonValue::make_int(stats.wal_committed_frames));
        item.set("commit_pages", JsonValue::make_int(stats.commit_db_pages));
        item.set("hmac_failures", JsonValue::make_int(stats.hmac_failures));
        item.set("wal_truncated", JsonValue::make_bool(stats.wal_truncated));
        item.set("integrity_check", JsonValue::make_string(integrity_status));
        item.set("status", JsonValue::make_string(status));
        if (!err_detail.empty()) {
          item.set("detail", JsonValue::make_string(err_detail));
        }
        results_arr.push(std::move(item));
      } else {
        std::cout << "[" << Discovery::redact_account_id(acct.account_id) << "] "
                  << db.relative_path
                  << ": pages=" << stats.output_pages
                  << " main_pages=" << stats.main_db_pages
                  << " effective_pages=" << stats.effective_pages
                  << " wal_frames=" << stats.wal_total_frames
                  << " commit_pages=" << stats.commit_db_pages
                  << " hmac_failures=" << stats.hmac_failures
                  << " status=" << status;
        if (integrity_status != "skipped") {
          std::cout << " integrity=" << integrity_status;
        }
        if (!err_detail.empty()) {
          std::cout << " (" << err_detail << ")";
        }
        std::cout << "\n";
      }
    }
  }

  ExitCode exit_code = ExitCode::Ok;
  if (any_key_err) {
    exit_code = ExitCode::KeyError;
  } else if (any_io_err) {
    exit_code = ExitCode::SourceUnreadable;
  } else if (any_degraded || total_dbs == 0) {
    exit_code = ExitCode::Degraded;
  }

  if (json_out) {
    JsonValue root = JsonValue::make_object();
    root.set("total_dbs", JsonValue::make_int(total_dbs));
    root.set("exit_code", JsonValue::make_int(static_cast<int>(exit_code)));
    root.set("databases", std::move(results_arr));
    std::cout << serialize_json(root, true);
  }

  return static_cast<int>(exit_code);
}

std::atomic<bool> stop_requested{false};
static_assert(std::atomic<bool>::is_always_lock_free, "Signal handling requires lock-free flag");
#ifdef _WIN32
BOOL WINAPI console_stop(DWORD event) {
  if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT && event != CTRL_CLOSE_EVENT &&
      event != CTRL_LOGOFF_EVENT && event != CTRL_SHUTDOWN_EVENT) return FALSE;
  stop_requested.store(true);
  return TRUE;
}
#else
void request_stop(int) { stop_requested.store(true); }
#endif

int cmd_watch(bool serve, const std::vector<std::string>& args) {
  WatchOptions watch;
  HttpOptions http;
  auto invalid = [] {
    return emit_error({ErrorLayer::Usage,ErrorCode::InvalidArgument,"Invalid serve/watch arguments"},false);
  };
  std::set<std::string> seen;
  for (std::size_t i = 0; i < args.size(); i += 2) {
    const auto& name = args[i];
    if (i+1 >= args.size() || (name != "--account" && !seen.insert(name).second)) return invalid();
    const auto& v = args[i+1];
    if (v.empty() || v.rfind("--",0) == 0) return invalid();
    if (name == "--root") watch.sync.root = utf8_to_path(v);
    else if (name == "--out") watch.sync.out = utf8_to_path(v);
    else if (name == "--keystore") watch.sync.keystore = utf8_to_path(v);
    else if (name == "--account") watch.accounts.push_back(v);
    else if (serve && name == "--bind") http.bind = v;
    else if (serve && name == "--token-file") http.token_file = utf8_to_path(v);
    else {
      unsigned n = 0;
      auto end = v.data()+v.size();
      auto parsed = std::from_chars(v.data(),end,n);
      if (parsed.ec != std::errc{} || parsed.ptr != end) return invalid();
      if (serve && name == "--port" && n <= 65535) http.port = static_cast<std::uint16_t>(n);
      else if (name == "--poll-ms" && n) watch.poll = std::chrono::milliseconds(n);
      else if (name == "--debounce-ms") watch.quiet = std::chrono::milliseconds(n);
      else if (name == "--reconcile-ms" && n) watch.reconcile = std::chrono::milliseconds(n);
      else return invalid();
    }
  }
  if (watch.sync.root.empty()) return invalid();
  if (serve) {
    if (!seen.count("--token-file")) http.token_file = watch.sync.keystore / "serve.token";
    DiscoveryOptions opts;
    opts.explicit_root = std::filesystem::absolute(watch.sync.root);
    auto accounts = Discovery::discover(opts);
    if (!accounts) return emit_error(accounts.error(),false);
    if (auto r = SyncService::check_destination(http.token_file,accounts.value()); !r)
      return emit_error(r.error(),false);
  }
#ifdef _WIN32
  if (!SetConsoleCtrlHandler(console_stop,TRUE)) return 4;
#else
  std::signal(SIGINT,request_stop);
  std::signal(SIGTERM,request_stop);
#endif
  Watcher watcher(watch);
  if (auto r = watcher.prepare(); !r) return emit_error(r.error(),false);
  if (serve) {
    HttpServer server(watcher,http);
    auto port = server.start();
    if (!port) return emit_error(port.error(),false);
    watcher.start();
    std::cout << "wxdt listening on " << http.bind << " port=" << port.value() << std::endl;
    while (!stop_requested) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    server.stop();
  } else {
    auto store = Store::open_readonly(watcher.path());
    if (!store) return emit_error(store.error(),false);
    auto sub = watcher.bus().subscribe(store.value().db());
    if (!sub) return emit_error(sub.error(),false);
    auto cursor = sub.value()->boundary();
    watcher.start();
    while (!stop_requested && std::cout) {
      auto item = sub.value()->next(std::chrono::milliseconds(100));
      if (!item) continue;
      if (item->type == "stream.lag") {
        sub = watcher.bus().subscribe(store.value().db());
        if (!sub) return emit_error(sub.error(),false);
        while (cursor < sub.value()->boundary() && !stop_requested) {
          auto batch = read_events(store.value().db(),cursor,sub.value()->boundary());
          if (!batch) return emit_error(batch.error(),false);
          if (batch.value().empty()) break;
          for (const auto& e : batch.value()) {
            std::cout << e.data << '\n';
            cursor = e.cursor;
          }
          std::cout.flush();
        }
      } else {
        std::cout << item->data << std::endl;
        cursor = item->cursor;
      }
    }
  }
  watcher.stop();
  return 0;
}

int cmd_media_key(const std::vector<std::string>& args, bool json) {
  auto usage = [&](const char* message) {
    return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, message}, json);
  };
  if (args.size() < 2) return usage("Expected media key import, list or remove");
  const auto& action = args[1];
  if (action == "--help" || action == "-h") {
    print_usage(std::cout);
    return 0;
  }
  if (action != "import" && action != "list" && action != "remove")
    return usage("Expected media key import, list or remove");
  auto dir = default_config_dir();
  std::filesystem::path file;
  std::filesystem::path root;
  std::string account;
  std::set<std::string> seen;
  for (std::size_t i = 2; i < args.size(); ++i) {
    const auto& arg = args[i];
    if (arg.rfind("--", 0) == 0 && !seen.insert(arg).second)
      return usage("Duplicate media key option");
    if (arg == "--json" || (arg == "--stdin" && action == "import")) continue;
    if (arg == "--keystore" || (arg == "--account" && action != "list") ||
        (arg == "--root" && action == "import") ||
        (arg == "--from-file" && action == "import")) {
      if (++i == args.size() || args[i].empty() || args[i].rfind("--", 0) == 0)
        return usage("Missing media key option value");
      if (arg == "--keystore") dir = utf8_to_path(args[i]);
      else if (arg == "--account") account = args[i];
      else if (arg == "--root") root = utf8_to_path(args[i]);
      else file = utf8_to_path(args[i]);
    } else if (is_forbidden_secret_flag(arg)) {
      return emit_error({ErrorLayer::Usage, ErrorCode::ForbiddenCliSecret,
                         "Command-line keys are forbidden. Use --from-file or --stdin"}, json);
    } else {
      return usage("Unexpected media key argument");
    }
  }

  if (!root.empty()) {
    std::error_code ec;
    if (!std::filesystem::is_directory(root, ec))
      return usage("--root is not an existing directory");
    if (!account.empty() && !std::filesystem::is_directory(root / account, ec) &&
        !std::filesystem::is_directory(root / "xwechat_files" / account, ec))
      return usage("--account directory not found under --root");
  }

  KeyStore keys(dir);
  auto summary = [&](const ImageKeySummary& s) {
    JsonValue row = JsonValue::make_object();
    row.set("account", JsonValue::make_string(s.account));
    row.set("has_aes", JsonValue::make_bool(true));
    row.set("has_xor", JsonValue::make_bool(s.has_xor));
    row.set("imported_at", JsonValue::make_string(s.imported_at));
    if (!json) {
      std::cout << s.account << "\taes=yes\txor=" << (s.has_xor ? "yes" : "no")
                << "\t" << s.imported_at << "\n";
    }
    return row;
  };
  if (action == "list") {
    auto entries = keys.list_image_keys();
    if (!entries) return emit_error(entries.error(), json);
    JsonValue rows = JsonValue::make_array();
    for (const auto& entry : entries.value()) rows.push(summary(entry));
    if (json) std::cout << serialize_json(rows, true);
    else if (entries.value().empty()) std::cout << "No image keys\n";
    return 0;
  }
  if (action == "remove") {
    if (account.empty()) return usage("media key remove requires --account ID");
    auto removed = keys.remove_image_key(account);
    if (!removed) return emit_error(removed.error(), json);
    if (json) std::cout << "{\"removed\":true}\n";
    else std::cout << "Image key removed\n";
    return 0;
  }
  const bool use_stdin = seen.count("--stdin") != 0;
  if (use_stdin == !file.empty())
    return usage("Specify exactly one of --from-file PATH or --stdin");
  auto read_key = [&]() -> Result<ImageKeySummary> {
    if (!file.empty()) {
      auto input = read_shared_file_prefix(file, kMaxImageKeyInput + 1);
      if (!input) return Error{ErrorLayer::Platform, input.error().code, "Cannot read --from-file"};
      auto& bytes = input.value();
      if (bytes.empty()) return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "Missing aes"};
      auto result = keys.import_image_key(
          {reinterpret_cast<const char*>(bytes.data()), bytes.size()}, account);
      secure_zero(bytes.data(), bytes.size());
      return result;
    }
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
#endif
    SecureBuffer raw(kMaxImageKeyInput + 1);
    std::cin.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
    if (std::cin.bad() || (std::cin.fail() && !std::cin.eof()))
      return Error{ErrorLayer::Platform, ErrorCode::IoError, "Cannot read --stdin"};
    return keys.import_image_key(raw.as_string_view().substr(
        0, static_cast<std::size_t>(std::cin.gcount())), account);
  };
  auto imported = read_key();
  if (!imported) return emit_error(imported.error(), json);
  auto row = summary(imported.value());
  if (json) std::cout << serialize_json(row, true);
  return 0;
}

int cmd_media(const std::vector<std::string>& args) {
  const bool json = std::find(args.begin(), args.end(), "--json") != args.end();
  auto usage = [&](const char* msg) {
    return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, msg}, json);
  };
  if (args.empty() || args[0] == "--help" || args[0] == "-h") {
    print_usage(std::cout);
    return args.empty() ? static_cast<int>(ExitCode::Usage) : 0;
  }

  const std::string& sub = args[0];
  if (sub == "key") return cmd_media_key(args, json);
  std::filesystem::path store_dir = default_cache_dir();

  if (sub == "list") {
    MediaListFilter filter;
    for (std::size_t i = 1; i < args.size(); ++i) {
      const std::string& a = args[i];
      if (is_forbidden_secret_flag(a)) {
        return emit_error(
            {ErrorLayer::Usage, ErrorCode::ForbiddenCliSecret,
             "Passing key material via command-line arguments is forbidden"},
            json);
      }
      if (a == "--json") continue;
      if (a == "--help" || a == "-h") {
        print_usage(std::cout);
        return 0;
      }
      if (a == "--conv" || a == "--state" || a == "--kind" || a == "--variant" ||
          a == "--account" || a == "--limit" || a == "--store-dir" || a == "--out") {
        if (++i >= args.size() || args[i].empty() || args[i].rfind("--", 0) == 0) {
          return usage("Missing option value");
        }
        const std::string& v = args[i];
        if (a == "--conv") filter.conv_id = v;
        else if (a == "--state") filter.state = v;
        else if (a == "--kind") filter.kind = v;
        else if (a == "--variant") filter.variant = v;
        else if (a == "--account") filter.account_id = v;
        else if (a == "--store-dir" || a == "--out") store_dir = utf8_to_path(v);
        else {
          const auto end = v.data() + v.size();
          const auto parsed = std::from_chars(v.data(), end, filter.limit);
          if (parsed.ec != std::errc{} || parsed.ptr != end || filter.limit == 0 ||
              filter.limit >= static_cast<std::size_t>(INT64_MAX)) {
            return usage("Invalid positive integer for --limit");
          }
        }
      } else {
        return usage("Unexpected argument for 'media list'");
      }
    }

    if (!filter.state.empty() && !is_valid_media_state(filter.state)) {
      return usage("Invalid --state (expected available|thumbnail_only|missing|key_missing|unsupported|decode_failed)");
    }
    if (!filter.kind.empty() && !is_valid_media_kind(filter.kind)) {
      return usage("Invalid --kind (expected image|voice|video|file|sticker)");
    }
    if (!filter.variant.empty() && !is_valid_media_variant(filter.variant)) {
      return usage("Invalid --variant (expected original|thumbnail|hd)");
    }

    auto store = Store::open_readonly(store_dir / "store.db");
    if (!store) return emit_error(store.error(), json);
    auto list = store.value().list_media(filter);
    if (!list) return emit_error(list.error(), json);

    if (json) {
      JsonValue arr = JsonValue::make_array();
      for (const auto& r : list.value()) {
        arr.push(r.to_json(/*include_conv=*/true));
      }
      std::cout << serialize_json(arr, true);
    } else {
      for (const auto& r : list.value()) {
        std::cout << cell(r.media_id) << "\t"
                  << cell(r.kind) << "\t"
                  << cell(r.variant) << "\t"
                  << cell(r.state) << "\t"
                  << r.size << "\t"
                  << cell(r.mime) << "\t"
                  << cell(r.conv_id) << "\t"
                  << cell(r.msg_uid) << "\n";
      }
    }
    return 0;
  }

  if (sub == "extract") {
    std::string media_id;
    std::filesystem::path out_path;
    auto keystore = default_config_dir();
    std::string out_format = "raw";
    bool force = false;

    for (std::size_t i = 1; i < args.size(); ++i) {
      const std::string& a = args[i];
      if (is_forbidden_secret_flag(a)) {
        return emit_error(
            {ErrorLayer::Usage, ErrorCode::ForbiddenCliSecret,
             "Passing key material via command-line arguments is forbidden"},
            json);
      }
      if (a == "--json") continue;
      if (a == "--help" || a == "-h") {
        print_usage(std::cout);
        return 0;
      }
      if (a == "--force") {
        force = true;
      } else if (a == "--out" || a == "--store-dir" || a == "--keystore" || a == "--format") {
        if (++i >= args.size() || args[i].empty() || args[i].rfind("--", 0) == 0) {
          return usage("Missing option value");
        }
        const std::string& v = args[i];
        if (a == "--out") out_path = utf8_to_path(v);
        else if (a == "--keystore") keystore = utf8_to_path(v);
        else if (a == "--store-dir") store_dir = utf8_to_path(v);
        else {
          if (v != "raw" && v != "ogg" && v != "wav") {
            return usage("Invalid --format (expected raw|ogg|wav)");
          }
          out_format = v;
        }
      } else if (!a.empty() && a[0] != '-' && media_id.empty()) {
        media_id = a;
      } else {
        return usage("Unexpected argument for 'media extract'");
      }
    }

    if (media_id.empty() || out_path.empty() || out_path.filename().empty()) {
      return usage("Usage: wxdt media extract <MEDIA_ID> --out PATH [--force]");
    }

    auto store = Store::open_readonly(store_dir / "store.db");
    if (!store) return emit_error(store.error(), json);

    std::error_code ec;
    const auto st = std::filesystem::symlink_status(out_path, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
      return emit_error({ErrorLayer::Platform, ErrorCode::IoError, "Cannot inspect --out path"}, json);
    }
    if (std::filesystem::exists(st)) {
      if (!force) {
        return emit_error(
            {ErrorLayer::Platform, ErrorCode::IoError,
             "Output file already exists; pass --force to overwrite"},
            json);
      }
      if (!std::filesystem::is_regular_file(st) ||
          std::filesystem::equivalent(out_path, store.value().path(), ec) || ec) {
        return emit_error(
            {ErrorLayer::Platform, ErrorCode::IoError, "Unsafe --out destination"}, json);
      }
    }

    auto rec_res = store.value().get_media_by_id(media_id, /*respect_hidden=*/true);
    if (!rec_res) return emit_error(rec_res.error(), json);
    if (!rec_res.value().has_value()) {
      return emit_error(
          {ErrorLayer::Store, ErrorCode::FileNotFound, "Media ID not found: " + media_id},
          json);
    }
    const MediaRecord& rec = *rec_res.value();

    std::optional<VoiceTranscodeFormat> voice_tc;
    if (out_format == "ogg") {
      if (rec.kind != "voice") return usage("--format ogg is only valid for voice media");
      voice_tc = VoiceTranscodeFormat::OggOpus;
    } else if (out_format == "wav") {
      if (rec.kind != "voice") return usage("--format wav is only valid for voice media");
      voice_tc = VoiceTranscodeFormat::Wav;
    }

    auto acct_res = store.value().get_account(rec.account_id);
    if (!acct_res) return emit_error(acct_res.error(), json);
    if (!acct_res.value().has_value() || acct_res.value()->root_path.empty()) {
      return emit_error(
          {ErrorLayer::Store, ErrorCode::FileNotFound, "Account root path unavailable"},
          json);
    }
    const std::filesystem::path acct_root = utf8_to_path(acct_res.value()->root_path);

    // Ensure destination does not write inside the read-only source account root!
    Account acct_guard;
    acct_guard.account_id = rec.account_id;
    acct_guard.root_path = acct_root;
    const std::filesystem::path out_parent =
        out_path.parent_path().empty() ? std::filesystem::path(".") : out_path.parent_path();
    if (auto dest_ok = SyncService::check_destination(out_parent, {acct_guard}); !dest_ok) {
      return emit_error(dest_ok.error(), json);
    }

    const bool allow_raw_unsupported =
        (!voice_tc.has_value() && rec.kind != "image" && rec.kind != "sticker" &&
         rec.variant != "thumbnail");
    auto mat = materialize_media_for_read(
        rec, acct_root, store_dir, voice_tc, allow_raw_unsupported, nullptr, keystore);
    if (!mat) return emit_error(mat.error(), json);

    auto stage_res = private_staging_dir(out_parent);
    if (!stage_res) return emit_error(stage_res.error(), json);
    struct StageCleanup {
      std::filesystem::path dir;
      ~StageCleanup() {
        std::error_code cec;
        if (!dir.empty()) std::filesystem::remove_all(dir, cec);
      }
    } cleanup{stage_res.value()};

    const std::filesystem::path staged_file = cleanup.dir / "extracted";
    if (!mat.value().backing_file.empty()) {
      std::ofstream ofs(staged_file, std::ios::binary | std::ios::trunc);
      if (!ofs) {
        return emit_error(
            {ErrorLayer::Platform, ErrorCode::IoError, "Cannot open staging file for extract"},
            json);
      }
      std::uint64_t off = 0;
      std::uint64_t rem = mat.value().total_size;
      while (rem > 0) {
        const std::size_t chunk_sz =
            static_cast<std::size_t>(std::min<std::uint64_t>(rem, 1u << 20));
        auto chunk = read_shared_file_range(mat.value().backing_file, off, chunk_sz);
        if (!chunk || chunk.value().size() != chunk_sz) {
          return emit_error(
              {ErrorLayer::Platform, ErrorCode::IoError, "Failed reading media bytes"},
              json);
        }
        ofs.write(reinterpret_cast<const char*>(chunk.value().data()),
                  static_cast<std::streamsize>(chunk_sz));
        if (!ofs) {
          return emit_error(
              {ErrorLayer::Platform, ErrorCode::IoError, "Failed writing staged media bytes"},
              json);
        }
        off += chunk_sz;
        rem -= chunk_sz;
      }
      ofs.close();
      if (!ofs) {
        return emit_error(
            {ErrorLayer::Platform, ErrorCode::IoError, "Failed flushing staged media file"},
            json);
      }
      if (auto perm = ensure_private_file_permissions(staged_file); !perm) {
        return emit_error(perm.error(), json);
      }
    } else {
      if (auto wr = write_private_file_atomic(staged_file, mat.value().memory_bytes); !wr) {
        return emit_error(wr.error(), json);
      }
    }

    if (auto pub = publish_private_file(staged_file, out_path, force); !pub) {
      return emit_error(pub.error(), json);
    }
    if (auto perm = ensure_private_file_permissions(out_path); !perm) {
      return emit_error(perm.error(), json);
    }

    if (json) {
      JsonValue o = JsonValue::make_object();
      o.set("media_id", JsonValue::make_string(rec.media_id));
      o.set("kind", JsonValue::make_string(rec.kind));
      o.set("variant", JsonValue::make_string(rec.variant));
      o.set("state", JsonValue::make_string(rec.state));
      o.set("mime", JsonValue::make_string(mat.value().mime));
      o.set("size", JsonValue::make_int(static_cast<std::int64_t>(mat.value().total_size)));
      o.set("out", JsonValue::make_string(path_to_utf8(out_path)));
      std::cout << serialize_json(o, true);
    } else {
      std::cout << "media_id=" << cell(rec.media_id)
                << " mime=" << cell(mat.value().mime)
                << " size=" << mat.value().total_size
                << " out=" << cell(path_to_utf8(out_path)) << "\n";
    }
    return 0;
  }

  return usage("Unknown 'media' subcommand (expected key|list|extract)");
}

int cmd_purge(const std::vector<std::string>& args) {
  const bool json = std::find(args.begin(), args.end(), "--json") != args.end();
  auto usage = [&](const char* message) {
    return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, message}, json);
  };
  PurgeOptions options{default_cache_dir(), default_config_dir(),
                       utf8_to_path(get_env_utf8("WXDT_ROOT"))};
  std::set<std::string> seen;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto& arg = args[i];
    if (arg == "--help" || arg == "-h") {
      print_usage(std::cout);
      return 0;
    }
    if (!seen.insert(arg == "--store-dir" ? "--out" : arg).second)
      return usage("Duplicate purge option");
    if (arg == "--yes") options.execute = true;
    else if (arg == "--include-keys") options.include_keys = true;
    else if (arg == "--out" || arg == "--store-dir" || arg == "--keystore" || arg == "--root") {
      if (++i == args.size() || args[i].empty() || args[i].rfind("--", 0) == 0)
        return usage("Missing purge option value");
      const auto path = utf8_to_path(args[i]);
      if (arg == "--keystore") options.keystore = path;
      else if (arg == "--root") options.source = path;
      else options.cache = path;
    } else if (arg != "--json" && arg != "--dry-run") {
      return usage("Unknown purge option");
    }
  }
  if (options.execute && seen.count("--dry-run")) return usage("Use --dry-run or --yes");
  auto result = purge(options);
  if (!result) return emit_error(result.error(), json);
  const auto& report = result.value();
  auto targets = JsonValue::make_array();
  for (const auto& item : report.targets) {
    if (json) {
      auto row = JsonValue::make_object();
      row.set("path", JsonValue::make_string(path_to_utf8(item.path)));
      row.set("bytes", JsonValue::make_int(static_cast<std::int64_t>(item.bytes)));
      targets.push(std::move(row));
    } else {
      std::cout << (options.execute ? "deleted " : "would delete ") << cell(path_to_utf8(item.path))
                << " bytes=" << item.bytes << "\n";
    }
  }
  if (json) {
    auto output = JsonValue::make_object();
    output.set("dry_run", JsonValue::make_bool(!options.execute));
    output.set("targets", std::move(targets));
    output.set("total_bytes", JsonValue::make_int(static_cast<std::int64_t>(report.total_bytes)));
    output.set("freed_bytes", JsonValue::make_int(static_cast<std::int64_t>(report.freed_bytes)));
    std::cout << serialize_json(output, true);
  } else {
    if (!options.execute) std::cout << "dry-run (pass --yes to delete) ";
    std::cout << "total_bytes=" << report.total_bytes << " freed_bytes=" << report.freed_bytes << "\n";
  }
  return 0;
}

int run_cli(const std::vector<std::string>& argv_utf8) {
  disable_crash_dumps();

  if (argv_utf8.size() < 2) {
    print_usage(std::cerr);
    return static_cast<int>(ExitCode::Usage);
  }

  const std::string& cmd = argv_utf8[1];
  if (cmd == "--help" || cmd == "-h" || cmd == "help") {
    print_usage(std::cout);
    return 0;
  }
  if (cmd == "--version" || cmd == "-V" || cmd == "version") {
    const bool json = argv_utf8.size() == 3 && argv_utf8[2] == "--json";
    if (argv_utf8.size() != 2 && !json) {
      return emit_error({ErrorLayer::Usage, ErrorCode::InvalidArgument, "Usage: wxdt version [--json]"}, false);
    }
    if (json) {
      auto output = JsonValue::make_object();
      output.set("version", JsonValue::make_string(WXDT_VERSION));
      std::cout << serialize_json(output, true);
    } else {
      std::cout << "wxdt " WXDT_VERSION "\n";
    }
    return 0;
  }

  std::vector<std::string> rest(argv_utf8.begin() + 2, argv_utf8.end());
  if (cmd == "purge") return cmd_purge(rest);
  if (cmd == "serve" || cmd == "watch") return cmd_watch(cmd == "serve",rest);
  if (cmd == "contacts" || cmd == "sessions" || cmd == "show") {
    return cmd_query(cmd, rest);
  }
  if (cmd == "search" || cmd == "export") return cmd_search_export(cmd == "export", rest);
  if (cmd == "media") return cmd_media(rest);
  if (cmd == "doctor") {
    return cmd_doctor(rest);
  }
  if (cmd == "key") {
    return cmd_key(rest);
  }
  if (cmd == "sync") {
    return cmd_sync(rest);
  }

  std::cerr << "error [usage]: Unknown command '" << cmd << "'\n";
  print_usage(std::cerr);
  return static_cast<int>(ExitCode::Usage);
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> args;
#ifdef _WIN32
  SetConsoleOutputCP(CP_UTF8);
  int wargc = 0;
  LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
  if (wargv != nullptr && wargc > 0) {
    args.reserve(static_cast<std::size_t>(wargc));
    for (int i = 0; i < wargc; ++i) {
      const int ulen =
          WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
      if (ulen > 0) {
        std::string s(static_cast<std::size_t>(ulen), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, s.data(), ulen, nullptr, nullptr);
        s.pop_back();
        args.push_back(std::move(s));
      } else {
        args.emplace_back();
      }
    }
    LocalFree(wargv);
  }
#endif
  if (args.empty() && argc > 0) {
    args.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }
  return run_cli(args);
}
