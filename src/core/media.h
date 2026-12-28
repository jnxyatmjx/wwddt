#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/adapter.h"
#include "core/domain.h"
#include "core/error.h"
#include "core/json_min.h"
#include "core/image_key.h"
#include "core/platform.h"
#include "core/span.h"

namespace wxdt {

// --- Media State Machine & Kind Constants (DESIGN.md 4.6, 5.1, P5 spec) ---

bool is_valid_media_state(std::string_view state) noexcept;
bool is_valid_media_kind(std::string_view kind) noexcept;
bool is_valid_media_variant(std::string_view variant) noexcept;

// Maps normalized Message::type ("image", "voice", "video", "app.file", "emoji")
// to media.kind ("image", "voice", "video", "file", "sticker"), or "" if non-media.
std::string message_type_to_media_kind(std::string_view message_type);

// Deterministic 128-bit (32 lowercase hex) media_id from (account_id, msg_uid, kind, variant).
std::string compute_media_id(
    std::string_view account_id,
    std::string_view msg_uid,
    std::string_view kind,
    std::string_view variant);

// --- Centralized Declarative Media Assumptions (【需探查】) ---

struct MediaProfile {
  std::string name;

  // Windows community report 【需探查】. Month uses the local calendar.
  std::string image_root = "msg/attach";
  std::string image_subdir = "Img";
  std::string image_suffix = ".dat";
  std::string image_thumb_suffix = "_t.dat";
  std::string image_hd_suffix = "_h.dat";
  std::size_t max_packed_hashes = 16;

  // 【需探查】 Candidate media subdirectories relative to <account_root>, ordered per media kind.
  // Observed / community candidates include msg/attach, msg/video, msg/file, msg/voice,
  // msg/emoji, business, and FileStorage/* layouts.
  std::map<std::string, std::vector<std::string>> candidate_dirs_by_kind;

  // 【需探查】 Candidate original filename extensions when resolving bare stems / MD5 tokens.
  std::map<std::string, std::vector<std::string>> original_exts_by_kind;

  // 【需探查】 Candidate thumbnail filename suffixes and prefixes alongside or under candidate dirs.
  std::vector<std::string> thumbnail_suffixes;
  std::vector<std::string> thumbnail_prefixes;

  // WeChat 4.x encrypted containers. V1 has a fixed-key prefix.
  std::vector<std::vector<std::uint8_t>> v4_aes_dat_magics;

  // 【需探查】 Voice container magic headers:
  // - SILK: standard "#!SILK_V3" and WeChat 0x02-prefixed "\x02#!SILK_V3" (.aud / .silk)
  // - AMR:  "#!AMR\n", "#!AMR-WB\n" (and optional 0x02-prefixed variants)
  std::vector<std::string> silk_magics;
  std::vector<std::string> amr_magics;

  // 【需探查】 Candidate XML attribute / child tag names on <img>, <voicemsg>, <videomsg>,
  // <emoji>, and <appmsg>/<appattach>.
  std::vector<std::string> xml_orig_path_keys;
  std::vector<std::string> xml_thumb_path_keys;
  std::vector<std::string> local_hash_columns;
  std::vector<std::string> xml_filename_keys;
  std::vector<std::string> xml_duration_ms_keys;
  std::vector<std::string> xml_duration_sec_keys;

  // Bounded header/tail read sizes during sync (never full-reads large media files).
  std::size_t probe_head_bytes = 64 * 1024;
  std::size_t probe_tail_bytes = 4 * 1024;
  std::size_t max_dir_scan_depth = 4;
  std::size_t max_dir_scan_entries = 16384;

  static const MediaProfile& wechat4_default();
};

// --- Normalized Media Record (store.db `media` table) ---

struct MediaRecord {
  std::string media_id;
  std::string account_id;
  std::string msg_uid;
  std::string conv_id;  // Populated on joined queries / event emission
  // "image", "voice", "video", "file", "sticker"
  std::string kind;
  // "original", "thumbnail" or "hd"
  std::string variant = "original";
  // Forward-slash path relative to account root directory (empty when missing / rejected)
  std::string local_path;
  // "available", "thumbnail_only", "missing", "key_missing", "unsupported", "decode_failed"
  std::string state = "missing";
  std::int64_t size = 0;
  std::string mime;
  std::optional<std::int64_t> width;
  std::optional<std::int64_t> height;
  std::optional<std::int64_t> duration_ms;
  std::string content_hash;
  std::string updated_at;

  // Internal metadata persisted for O(1) incremental stat refresh & missing->available re-probing.
  std::uint64_t mtime_ns = 0;
  std::string ref_json = "{}";

  JsonValue to_json(bool include_conv = false) const;
};

struct MediaListFilter {
  std::string account_id;
  std::string conv_id;
  std::string state;
  std::string kind;
  std::string variant;
  std::size_t limit = 0;  // 0 = unlimited
};

// --- Extracted Message Media Reference ---

struct ExtractedMediaRef {
  std::string kind;
  std::vector<std::string> orig_paths;
  std::vector<std::string> thumb_paths;
  std::vector<std::string> packed_hashes;
  std::vector<std::string> local_hashes;
  std::string image_month;
  std::string file_name;
  std::optional<std::int64_t> duration_ms;

  JsonValue to_json() const;
  static ExtractedMediaRef from_json(const JsonValue& obj, std::string_view fallback_kind);
};

// Extracts media references (paths, filenames, local hashes, voice/video duration) from a normalized
// Message and optional RawMessageRow without touching the filesystem.
std::optional<ExtractedMediaRef> extract_media_ref_from_message(
    const Message& msg,
    const RawMessageRow* raw = nullptr,
    const MediaProfile& profile = MediaProfile::wechat4_default());

// --- Safe Path Normalization & Anti-Traversal / Anti-Symlink-Escape ---

struct ResolvedMediaFile {
  std::string normalized_rel_path;
  std::filesystem::path full_path;
};

// Lexical validation & normalization to forward-slash relative path.
// Rejects empty paths, leading '/' or '\', ':', control bytes, Windows device names, and any '..'.
Result<std::string> normalize_relative_media_path(std::string_view raw_rel_path);

// Verifies that `raw_rel_path` normalizes safely AND resolves to an existing regular file
// strictly inside `account_root` without escaping via '..' or symbolic links / reparse points.
Result<ResolvedMediaFile> resolve_account_media_path(
    const std::filesystem::path& account_root,
    std::string_view raw_rel_path);

// --- Media Format Probes & Decoders ---

struct DatImageProbe {
  // "available", "key_missing", "unsupported", or "decode_failed"
  std::string state = "unsupported";
  bool needs_xor = false;
  std::uint8_t xor_key = 0;
  std::string mime;
  std::optional<std::int64_t> width;
  std::optional<std::int64_t> height;
  std::string detail;
};

struct DatDecodeResult {
  DatImageProbe probe;
  std::vector<std::uint8_t> bytes;
};

// Inspects head (and tail when total_size > head.size()) of an image or .dat file.
// V1 and V2 need the encrypted prefix and up to 32 additional bytes in head.
// Only V2 uses image_key. A missing or mismatched key leaves it locked.
DatImageProbe inspect_dat_image(
    Span<const std::uint8_t> head,
    Span<const std::uint8_t> tail,
    std::uint64_t total_size,
    const MediaProfile& profile = MediaProfile::wechat4_default(),
    const ImageKey* image_key = nullptr);

// Decodes a complete image / .dat buffer in memory and validates its full structure.
DatDecodeResult decode_dat_image(
    Span<const std::uint8_t> raw_bytes,
    const MediaProfile& profile = MediaProfile::wechat4_default(),
    const ImageKey* image_key = nullptr);

// Decodes with an explicit XOR byte and validates magic & structure (returns decode_failed on mismatch).
DatDecodeResult decode_dat_image_with_xor(
    Span<const std::uint8_t> raw_bytes,
    std::uint8_t xor_key);

struct VoiceProbeResult {
  bool recognized = false;
  bool is_silk = false;
  bool is_amr = false;
  bool has_wechat_stx_prefix = false;
  std::string mime;
};

VoiceProbeResult probe_voice_header(
    Span<const std::uint8_t> head,
    const MediaProfile& profile = MediaProfile::wechat4_default());

enum class VoiceTranscodeFormat {
  OggOpus,
  Wav,
};

// Detects whether system `ffmpeg` is executable (honors WXDT_DISABLE_FFMPEG=1 and WXDT_FFMPEG_PATH).
bool is_ffmpeg_available();

// Optional voice transcoding via system `ffmpeg` subprocess with timeout and 0700/0600 private staging.
// Never uses shell interpolation.
Result<std::vector<std::uint8_t>> transcode_voice_ffmpeg(
    const std::filesystem::path& input_file,
    VoiceTranscodeFormat target_format,
    const std::filesystem::path& private_temp_parent,
    std::chrono::milliseconds timeout = std::chrono::milliseconds(10000));

struct Mp4ProbeResult {
  bool is_mp4 = false;
  std::string mime;
  std::optional<std::int64_t> duration_ms;
  std::optional<std::int64_t> width;
  std::optional<std::int64_t> height;
};

// Bounds-checked minimal ISOBMFF / MP4 box parser (ftyp / moov / mvhd / trak / tkhd).
Mp4ProbeResult parse_mp4_boxes(Span<const std::uint8_t> data) noexcept;

// Probes an MP4 file on disk, hopping top-level boxes (e.g. skipping large mdat to reach trailing moov)
// without reading video payload bytes.
Mp4ProbeResult probe_mp4_file(
    const std::filesystem::path& safe_file_path,
    std::uint64_t file_size);

// Computes bounded content hash: full SHA-256 when total_size <= head.size(),
// or fast SHA-256 over (total_size, head, tail) for large files.
std::string compute_media_content_hash(
    std::uint64_t total_size,
    Span<const std::uint8_t> head,
    Span<const std::uint8_t> tail);

// RFC 4648 standard Base64 encoder (for HTML --embed-media data: URIs).
std::string base64_encode(Span<const std::uint8_t> data);

// --- Per-Account Media Resolver & On-Demand Materializer ---

class AccountMediaResolver {
 public:
  explicit AccountMediaResolver(
      std::filesystem::path account_root,
      const MediaProfile& profile = MediaProfile::wechat4_default(),
      std::optional<ImageKey> image_key = std::nullopt);

  // Resolves & probes `original` (and optional `thumbnail` and `hd`) MediaRecord rows for one message.
  // Only stats and reads bounded headers/tails.
  std::vector<MediaRecord> resolve_for_message(
      std::string_view account_id,
      std::string_view msg_uid,
      std::string_view conv_id,
      const ExtractedMediaRef& ref,
      const std::vector<MediaRecord>& previous = {});

  // Fast incremental refresh of an existing message's media records:
  // reuses cached stats when local file size & mtime_ns are unchanged.
  std::vector<MediaRecord> refresh_for_message(
      std::string_view account_id,
      std::string_view msg_uid,
      std::string_view conv_id,
      const std::vector<MediaRecord>& existing_rows);

 private:
  void ensure_dir_index_built();
  std::optional<ResolvedMediaFile> find_candidate_file(
      const ExtractedMediaRef& ref,
      const std::vector<std::string>& tokens,
      std::string_view variant);

  MediaRecord probe_resolved_file(
      std::string_view account_id,
      std::string_view msg_uid,
      std::string_view conv_id,
      std::string_view kind,
      std::string_view variant,
      const ExtractedMediaRef& ref,
      const ResolvedMediaFile& file,
      const MediaRecord* prev_same_variant = nullptr);

  std::filesystem::path account_root_;
  const MediaProfile& profile_;
  std::optional<ImageKey> image_key_;
  bool dir_index_built_ = false;
  // lowercase filename -> list of account-relative forward-slash paths
  std::map<std::string, std::vector<std::string>> filename_index_;
  bool ffmpeg_checked_ = false;
  bool ffmpeg_ok_ = false;
};

struct MaterializedMedia {
  std::string mime;
  std::uint64_t total_size = 0;
  std::string etag_token;
  // Either backed by a verified on-disk file (`backing_file`, e.g. cached decoded .dat or raw mp4/file)
  // or by `memory_bytes` when no writable cache dir is supplied.
  std::filesystem::path backing_file;
  std::vector<std::uint8_t> memory_bytes;
};

// Materializes a media record for REST serving, CLI `media extract`, or HTML `--embed-media`:
// - Re-validates `local_path` against `account_root` (anti-traversal & anti-symlink-escape).
// - Decodes `.dat` images on demand and caches decoded bytes under `<cache_dir>/media_cache/<content_hash>` (0600)
//   when `cache_dir` is non-empty and writable. V2 always rechecks the current key in memory.
// - Optionally transcodes voice via `ffmpeg` when `voice_transcode` is set.
// - If `allow_raw_unsupported` is true (for `wxdt media extract` without transcode), allows raw extraction
//   of `unsupported` files that exist locally (such as SILK/AMR when ffmpeg is absent).
Result<MaterializedMedia> materialize_media_for_read(
    const MediaRecord& record,
    const std::filesystem::path& account_root,
    const std::filesystem::path& cache_dir = {},
    std::optional<VoiceTranscodeFormat> voice_transcode = std::nullopt,
    bool allow_raw_unsupported = false,
    std::string* out_failure_state = nullptr,
    const std::filesystem::path& keystore = default_config_dir());

}  // namespace wxdt
