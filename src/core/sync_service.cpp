#include "core/sync_service.h"
#include "core/events.h"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <map>
#include <set>

namespace wxdt {
namespace {
namespace fs = std::filesystem;

struct ProbeDirectory {
  fs::path path;
  ~ProbeDirectory() {
    std::error_code ec;
    if (!path.empty()) fs::remove_all(path, ec);
  }
};

Result<MirrorStats> materialize(const KeyStore& keys, const SourceDb& source,
                                const fs::path& path, MirrorCheckpoint* checkpoint) {
  std::array<std::uint8_t, CipherParams::kSaltSize> salt{};
  if (auto dir = ensure_private_dir(path.parent_path()); !dir) return dir.error();
  auto prefix = read_shared_file_prefix(source.path, salt.size());
  if (!prefix) return prefix.error();
  if (prefix.value().size() != salt.size()) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat, "Truncated database"};
  }
  std::copy(prefix.value().begin(), prefix.value().end(), salt.begin());
  auto key = keys.resolve(salt);
  if (!key) return key.error();
  if (checkpoint && checkpoint->output_pages && checkpoint->fingerprint.db_salt == salt) {
    auto delta = MirrorWriter::apply_incremental(source.path, key.value(), *checkpoint, path);
    key.value().clear();
    if (!delta) return delta.error();
    *checkpoint = std::move(delta.value().checkpoint);
    return std::move(delta.value().stats);
  }
  auto result = MirrorWriter::materialize_full(source.path, key.value(), path, {}, checkpoint);
  key.value().clear();
  return result;
}

void degrade(ProbeReport& probe, SourceDbKind kind, std::string warning) {
  probe.profile_match = "degraded";
  if (kind == SourceDbKind::Message) probe.message_degraded = true;
  if (kind == SourceDbKind::Contact) probe.contact_degraded = true;
  if (kind == SourceDbKind::Session) probe.session_degraded = true;
  probe.warnings.push_back(std::move(warning));
}

struct Shard {
  SqliteDb db;
  std::map<std::int64_t, std::string> senders;
};

Result<void> sync_messages(Store& store, const SchemaAdapter& adapter,
                           const std::vector<MirrorDbInput>& inputs,
                           const AccountRecord& account, const DomainNormalizer& normalizer,
                           const std::set<std::string>& names, bool full,
                           AccountMediaResolver& media_resolver,
                           std::set<std::string>& touched_media_msgs,
                           AccountSyncResult& result) {
  const auto& id = account.account_id;
  std::vector<std::string> warnings;
  auto routes = adapter.build_conversation_routes(inputs, names, &warnings);
  if (!routes) return routes.error();
  if (!warnings.empty()) {
    degrade(result.probe, SourceDbKind::Message, "Incomplete shard or MD5 lookup");
  }

  // Reuse a single connection and Name2Id map per shard, across all its tables.
  std::map<std::string, Shard> shards;
  for (const auto& route : routes.value()) {
    if (adapter.profile().is_official(route.conv_id)) continue;
    auto recovered = store.resolve_orphan(id, route);
    if (!recovered) return recovered.error();
    for (const auto& ref : route.shards) {
      const auto& source = ref.shard_relative_path;
      auto [it, first] = shards.try_emplace(source);
      auto& shard = it->second;
      if (first) {
        auto db = SqliteDb::open_readonly(ref.mirror_path);
        if (!db) {
          degrade(result.probe, SourceDbKind::Message, source + ": mirror unreadable");
          continue;
        }
        shard.db = std::move(db.value());
        auto senders = adapter.read_name2id(shard.db);
        if (senders) shard.senders = std::move(senders.value());
        else degrade(result.probe, SourceDbKind::Message, source + ": sender map unreadable");
      }
      if (!shard.db.is_open()) continue;

      TableSyncCheckpoint cp;
      if (!full && !recovered.value()) {
        auto loaded = store.load_table_checkpoint(id, source, ref.table_name);
        if (!loaded) return loaded.error();
        cp = std::move(loaded.value());
      }
      TableIncrementalSpec spec;
      spec.incremental = cp.exists;
      spec.prev_max_local_id = cp.max_local_id;
      spec.prev_window_hashes = &cp.window_hashes;
      auto read = adapter.read_shard_messages(shard.db, ref, route.conv_id, route.is_orphan,
                                               shard.senders, spec);
      if (!read || read.value().table_degraded) {
        degrade(result.probe, SourceDbKind::Message, source + ": message table skipped");
        continue;
      }
      const auto& batch = read.value();
      result.new_rows += batch.new_rows_read;
      result.window_checked += batch.window_rows_checked;
      result.window_changed += batch.window_rows_changed;

      struct PendingMedia {
        std::size_t msg_idx = 0;
        ExtractedMediaRef ref;
        bool is_new_message = false;
        std::vector<MediaRecord> prev_records;
      };
      std::vector<Message> messages;
      std::vector<PendingMedia> pending_media;
      messages.reserve(batch.rows_to_upsert.size());
      for (const auto& raw : batch.rows_to_upsert) {
        auto m = normalizer.normalize_message(id, account.self_username, raw);
        if (m.type == "unknown") ++result.unknown_types;
        if (m.was_compressed) ++result.compressed;
        if (m.parse_status.rfind("xml_", 0) == 0) ++result.xml_errors;
        if (auto mref = extract_media_ref_from_message(m, &raw)) {
          auto ex_msg = store.get_message_by_uid(id, m.msg_uid);
          if (!ex_msg) return ex_msg.error();
          auto ex_med = store.list_message_media(id, m.msg_uid);
          if (!ex_med) return ex_med.error();
          pending_media.push_back(PendingMedia{
              messages.size(),
              std::move(*mref),
              !ex_msg.value().has_value() && ex_med.value().empty(),
              std::move(ex_med.value())});
        }
        messages.push_back(std::move(m));
      }
      auto written = store.upsert_messages(messages);
      if (!written) return written.error();
      const auto& stats = written.value();
      result.messages.inserted += stats.inserted;
      result.messages.updated += stats.updated;
      result.messages.unchanged += stats.unchanged;
      result.messages.deduplicated += stats.deduplicated;
      result.messages.possible_duplicates += stats.possible_duplicates;
      result.messages.revoked_by_notice += stats.revoked_by_notice;

      for (const auto& pm : pending_media) {
        const auto& m = messages[pm.msg_idx];
        touched_media_msgs.insert(m.msg_uid);
        auto resolved = media_resolver.resolve_for_message(id, m.msg_uid, m.conv_id, pm.ref,
                                                           pm.prev_records);
        auto mwritten = store.upsert_media(resolved, pm.is_new_message);
        if (!mwritten) return mwritten.error();
        result.media.inserted += mwritten.value().inserted;
        result.media.updated += mwritten.value().updated;
        result.media.unchanged += mwritten.value().unchanged;
      }

      auto saved = store.save_table_checkpoint(id, source, ref.table_name,
                                                batch.next_max_local_id, batch.next_window_hashes);
      if (!saved) return saved.error();
    }
  }
  return {};
}

Result<void> import_account(Store& store, const SchemaAdapter& adapter, const Account& account,
                            const DomainNormalizer& normalizer,
                            const std::vector<MirrorDbInput>& inputs, bool full,
                            const KeyStore& keys, AccountSyncResult& result) {
  const auto& id = account.account_id;
  AccountRecord record;
  record.account_id = id;
  record.root_path = path_to_utf8(account.root_path);
  record.platform = account.platform;
  record.schema_fingerprint = result.probe.schema_fingerprint;

  std::set<std::string> names;
  std::map<std::string, Contact> contacts;
  std::map<std::string, Chatroom> rooms;
  for (const auto& input : inputs) {
    if (!input.available || input.kind != SourceDbKind::Contact) continue;
    auto read = adapter.read_contacts_and_chatrooms(input.mirror_path);
    if (!read) {
      degrade(result.probe, input.kind, "Failed to read contacts");
      continue;
    }
    std::vector<Contact> batch;
    for (const auto& row : read.value().contacts) {
      batch.push_back(normalizer.normalize_contact(id, row));
      const auto& c = batch.back();
      contacts.emplace(c.username, c);
      names.insert(c.username);
    }
    if (auto r = store.upsert_contacts(batch); !r) return r;
    result.contacts += batch.size();
    auto groups = normalizer.normalize_chatrooms(id, read.value().chatrooms,
                                                  read.value().chatroom_members, contacts);
    for (const auto& group : groups) {
      rooms.emplace(group.username, group);
      names.insert(group.username);
    }
    if (auto r = store.upsert_chatrooms(groups); !r) return r;
    result.chatrooms += groups.size();
  }

  std::map<std::string, Conversation> sessions;
  for (const auto& input : inputs) {
    if (!input.available || input.kind != SourceDbKind::Session) continue;
    auto read = adapter.read_sessions(input.mirror_path);
    if (!read) {
      degrade(result.probe, input.kind, "Failed to read sessions");
      continue;
    }
    for (const auto& row : read.value().sessions) {
      names.insert(row.username);
      if (!adapter.profile().is_official(row.username)) {
        sessions[row.username] = normalizer.normalize_session(id, row, contacts, rooms);
      }
    }
    result.sessions += sessions.size();
  }

  // Keep existing routes when a metadata source is temporarily unavailable.
  auto previous = store.known_usernames(id);
  if (!previous) return previous.error();
  names.insert(previous.value().begin(), previous.value().end());

  auto image_key = keys.resolve_image_key(id);
  if (!image_key) return image_key.error();
  AccountMediaResolver media_resolver(account.root_path, MediaProfile::wechat4_default(),
                                      std::move(image_key.value()));
  std::set<std::string> touched_media_msgs;
  auto imported = sync_messages(store, adapter, inputs, record, normalizer, names, full,
                                media_resolver, touched_media_msgs, result);
  if (!imported) return imported;

  // Refresh local file states for previously indexed media of unchanged messages (stat + header only).
  auto existing_media = store.list_account_media_for_refresh(id);
  if (!existing_media) return existing_media.error();
  std::size_t idx = 0;
  const auto& rows = existing_media.value();
  while (idx < rows.size()) {
    const std::string& muid = rows[idx].msg_uid;
    std::size_t end = idx + 1;
    while (end < rows.size() && rows[end].msg_uid == muid) ++end;
    if (touched_media_msgs.find(muid) == touched_media_msgs.end()) {
      std::vector<MediaRecord> group(rows.begin() + static_cast<std::ptrdiff_t>(idx),
                                     rows.begin() + static_cast<std::ptrdiff_t>(end));
      auto refreshed =
          media_resolver.refresh_for_message(id, muid, group.front().conv_id, group);
      auto mwritten = store.upsert_media(refreshed, /*is_new_message=*/false);
      if (!mwritten) return mwritten.error();
      result.media.inserted += mwritten.value().inserted;
      result.media.updated += mwritten.value().updated;
      result.media.unchanged += mwritten.value().unchanged;
    }
    idx = end;
  }

  if (auto r = store.consolidate_conversations(id, adapter.profile(), std::move(sessions)); !r) return r;
  record.status = result.probe.sync_status();
  return store.upsert_account(record);
}

}  // namespace

Result<void> SyncService::check_destination(const fs::path& path, const std::vector<Account>& accounts) {
  std::error_code ec;
  auto out = fs::absolute(path, ec);
  if (!ec) out = fs::weakly_canonical(out, ec);
  if (ec || out.empty()) return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument, "Invalid destination"};
  for (const auto& account : accounts) {
    if (account.account_id.empty() || account.account_id == "." || account.account_id == "..") {
      return Error{ErrorLayer::Service, ErrorCode::InvalidArgument, "Invalid account directory name"};
    }
    const auto root = fs::canonical(account.root_path, ec);
    if (ec) return Error{ErrorLayer::Service, ErrorCode::IoError, "Cannot resolve account path"};
    for (auto dir = out; !dir.empty(); dir = dir.parent_path()) {
      if (fs::equivalent(dir, root, ec)) {
        return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                     "Choose a private output directory outside the source account"};
      }
      if (dir == dir.root_path()) break;
    }
  }
  return {};
}

Result<SyncReport> SyncService::run(const SyncOptions& options) {
  SchemaAdapter adapter;
  std::size_t limit = DomainNormalizer::kDefaultDecompressedBytes;
  const auto setting = get_env_utf8("WXDT_MAX_DECOMPRESSED_BYTES");
  if (!options.probe_only && !setting.empty()) {
    const auto end = setting.data() + setting.size();
    const auto parsed = std::from_chars(setting.data(), end, limit);
    if (parsed.ec != std::errc{} || parsed.ptr != end || limit == 0 || limit > 1024 * 1024 * 1024) {
      return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,
                   "WXDT_MAX_DECOMPRESSED_BYTES must be between 1 and 1073741824"};
    }
  }
  DomainNormalizer normalizer(adapter.profile(), limit);

  DiscoveryOptions discovery;
  discovery.explicit_root = options.root;
  std::error_code ec;
  if (!discovery.explicit_root.empty()) {
    discovery.explicit_root = fs::absolute(discovery.explicit_root, ec);
    if (ec) return Error{ErrorLayer::Service, ErrorCode::IoError, "Invalid root path"};
  }
  auto accounts = Discovery::discover(discovery);
  if (!accounts) return accounts.error();
  KeyStore keys(options.keystore);
  if (auto r = keys.check_permissions(); !r) return r.error();

  auto out = fs::absolute(options.out, ec);
  if (!ec) out = fs::weakly_canonical(out, ec);
  if (ec || out.empty()) return Error{ErrorLayer::Service, ErrorCode::IoError, "Invalid cache path"};
  if (auto r = check_destination(out, accounts.value()); !r) return r.error();
  if (auto r = ensure_private_dir(out, true); !r) return r.error();

  ProbeDirectory temporary;
  Store store;
  fs::path mirror_root = out / "mirror";
  if (options.probe_only) {
    std::array<std::uint8_t, 16> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) {
      return Error{ErrorLayer::Service, ErrorCode::CryptoError, "Cannot allocate probe directory"};
    }
    mirror_root = out / ("probe-" + bytes_to_hex(random));
    if (fs::exists(mirror_root, ec) || ec) {
      return Error{ErrorLayer::Service, ErrorCode::IoError, "Probe directory unavailable"};
    }
    temporary.path = mirror_root;
  } else {
    auto opened = Store::open_readwrite(out / "store.db");
    if (!opened) return opened.error();
    store = std::move(opened.value());
    if (options.stopping) {
      sqlite3_progress_handler(store.db().raw(), 1000, [](void* flag) -> int {
        return static_cast<std::atomic<bool>*>(flag)->load() ? 1 : 0;
      }, options.stopping);
    }
  }
  if (auto r = ensure_private_dir(mirror_root); !r) return r.error();

  SyncReport report;
  bool key_error = false, io_error = false, integrity_failed = false;
  std::size_t readable = 0;
  for (const auto& account : accounts.value()) {
    std::map<std::string, MirrorCheckpoint> checkpoints;
    const auto account_dir = mirror_root / utf8_to_path(account.account_id);
    if (auto r = ensure_private_dir(account_dir); !r) return r.error();
    std::vector<MirrorDbInput> inputs;
    std::vector<std::string> truncated;
    for (const auto& source : account.db_files) {
      if (options.stopping && options.stopping->load())
        return Error{ErrorLayer::Service, ErrorCode::IoError, "Watch stopped"};
      if (!adapter.profile().accepts(source)) continue;
      const auto rel = utf8_to_path(source.relative_path);
      auto path = account_dir / rel;
      path.replace_extension(".plain.db");
      MirrorDbInput input{source.kind, source.relative_path, path, false, {}, "skipped"};
      MirrorCheckpoint cp;
      if (options.incremental_mirrors && !options.full && !options.probe_only) {
        auto prev = store.load_db_checkpoint(account.account_id, source.relative_path);
        if (!prev) return prev.error();
        // Only patch a complete, private base. A lost or truncated mirror needs
        // all its pages even when the encrypted source fingerprint is unchanged.
        if (prev.value() && !prev.value()->integrity_status.empty() &&
            verify_private_permissions(path, false) &&
            fs::file_size(path, ec) == std::uintmax_t(prev.value()->output_pages) * CipherParams::kPageSize &&
            !ec) {
          cp = std::move(*prev.value());
          auto fp = SnapshotReader::read_fingerprint(source.path);
          if (fp && fp.value() == cp.fingerprint) {
            // Unchanged shards still participate in routing and metadata lookup.
            input.integrity_status = cp.integrity_status;
            input.available = true;
            ++readable;
            inputs.push_back(std::move(input));
            continue;
          }
        }
      }
      auto stats = materialize(keys, source, path, options.probe_only ? nullptr : &cp);
      if (!stats) {
        input.error_detail = stats.error().code_name();
        if (stats.error().exit_code() == ExitCode::KeyError) key_error = true;
        else io_error = true;
      } else {
        auto verified = MirrorWriter::verify_mirror(path);
        if (!verified || !verified.value().ok) {
          input.integrity_status = "failed";
          input.error_detail = "IntegrityCheckFailed";
          integrity_failed = true;
          inputs.push_back(std::move(input));
          continue;
        }
        cp.integrity_status = verified.value().status();
        input.integrity_status = cp.integrity_status;
        input.available = true;
        ++readable;
        if (stats.value().wal_truncated) truncated.push_back(source.relative_path);
        if (!options.probe_only) {
          checkpoints.emplace(source.relative_path, std::move(cp));
        }
      }
      inputs.push_back(std::move(input));
    }

    AccountSyncResult result;
    result.probe = adapter.probe_account(account.account_id, inputs, options.probe_only);
    for (const auto& path : truncated) {
      for (auto& db : result.probe.databases) {
        if (db.relative_path != path) continue;
        db.degraded = true;
        degrade(result.probe, db.kind, path + ": WAL tail truncated");
      }
    }
    if (!options.probe_only) {
      // Only the store mutation phase needs SQLite's single writer lock.
      auto tx = SqliteTransaction::begin(store.db());
      if (!tx) return tx.error();
      for (const auto& entry : checkpoints) {
        auto saved = store.save_db_checkpoint(account.account_id, entry.first, entry.second);
        if (!saved) return saved.error();
      }
      auto imported = import_account(store, adapter, account, normalizer, inputs,
                                     options.full, keys, result);
      if (!imported) return imported.error();
      // Bound large initial imports immediately. Watch also prunes idle stores.
      if (options.full || !options.incremental_mirrors) {
        if (auto r = prune_events(store.db()); !r) return r.error();
      }
      if (auto r = tx.value().commit(); !r) return r.error();
    }
    if (result.probe.any_degraded()) report.exit_code = ExitCode::Degraded;
    report.accounts.push_back(std::move(result));
  }
  if (integrity_failed) {
    report.exit_code = ExitCode::SourceUnreadable;
  } else if (!readable && (key_error || io_error)) {
    report.exit_code = key_error ? ExitCode::KeyError : ExitCode::SourceUnreadable;
  }
  return report;
}

}  // namespace wxdt
