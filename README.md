# wxdt — WeChat 4.x Local Data Tool

`wxdt` is a strictly local, read-only C++17 engine and CLI for inspecting and materializing encrypted SQLCipher 4 databases (including WAL replay) and local media from a local desktop WeChat 4.x installation (`xwechat_files`).

## 快速开始

目标是在 10 分钟内完成下载、解包、导入和首次同步。请使用自己有权访问的本机微信 4.x 账号。首次同步会写入**明文**镜像和查询库，建议使用加密磁盘，预留足够空间，避免云同步目录。下载时间、账号规模和磁盘速度都会影响总耗时。

从 [wxdt 发布页](https://github.com/jnxyatmjx/wwddt/releases) 选择对应系统的 x64 压缩包。包内 `bin` 下只有一个程序，手册和许可在 `share/doc/wxdt`。另按 [wxkit 的安装说明](https://github.com/liusheng22/wxkit#安装与-agent-接入) 安装其 CLI。保持微信登录，在 wxkit 中选定自己的账号，按[数据库密钥导入说明](#import-database-keys)准备该账号的 `keys.json`，确认状态为 `ready` 或 `valid`。请勿分享密钥文件或查询输出。只查看文本时无需图片密钥或 ffmpeg。

### Windows · PowerShell

在下载目录打开 PowerShell。示例假定目录中只有一个匹配的 zip。将账号目录名替换为实际值，微信数据迁移过时也要调整 `$root`。

```powershell
$zip = Get-Item .\wxdt-*-Windows-*.zip
Expand-Archive -LiteralPath $zip.FullName -DestinationPath .
$wxdt = Join-Path $zip.BaseName 'bin\wxdt.exe'
& $wxdt --version
wxkit accounts --json
$id = '替换为账号目录名'
$root = "$env:USERPROFILE\Documents\xwechat_files\$id"
$keys = "$env:LOCALAPPDATA\wxkit\accounts\$id\keys.json"
& $wxdt key import --from-file $keys --root $root --json
& $wxdt sync --root $root
& $wxdt sessions --limit 10
& $wxdt show '替换为第三列会话ID' --account $id --limit 20
```

### Linux · Bash

在下载目录打开终端，保留一个匹配的 tar.gz。示例使用 `~/Documents/xwechat_files`。根据本机微信数据位置和 wxkit 导出位置修改变量。

```bash
tar -xzf wxdt-*-Linux-*.tar.gz
cd wxdt-*-Linux-*/bin
./wxdt --version
wxkit accounts --json
id='替换为账号目录名'
root="$HOME/Documents/xwechat_files/$id"
keys='/替换为该账号的私有导出路径/keys.json'
./wxdt key import --from-file "$keys" --root "$root" --json
./wxdt sync --root "$root"
./wxdt sessions --limit 10
./wxdt show '替换为第三列会话ID' --account "$id" --limit 20
```

检查导入报告的 `failed` 是否为 0。重复导入会计入 `skipped`。同步后，`sessions` 第一列是账号，第三列是会话 ID。遇到错误先运行 `wxdt doctor --root PATH --json`，查看顶层 `version`、`discovery_status` 和 `exit_code`。下文的 `wxdt` 指解包得到的程序，也可将其所在的 `bin` 加入 PATH。单独查询版本可用 `wxdt --version` 或 `wxdt version --json`。

## 升级说明

1. 停止 `watch`、`serve` 和正在进行的同步。需要回退或保留已从源端删除的历史时，先在受保护的位置备份整个缓存和密钥目录。解包新版本并核对版本号。
2. P6 沿用 P5 的密钥和缓存格式。使用原来的系统用户、`--keystore` 和 `--out` 路径即可。Windows 的 DPAPI 密钥绑定当前用户，不能直接拿到 Linux 使用。源库更换密钥后重新导入对应文件，再运行 `wxdt key verify --root PATH`。
3. 通常执行 `wxdt sync --root PATH`。从旧解析器升级后需要补解析历史消息、发现每表最近 200 行之前的修改，或怀疑检查点过期时，运行 `wxdt sync --root PATH --full`。全量同步会重读源行并更新归档，仍保留已有历史。若缓存损坏，先备份，再换空的 `--out` 目录重建。

## 清理本地缓存 · purge

先停止所有使用该缓存的 wxdt 进程。默认只预览，核对路径与字节数后再加 `--yes`。使用自定义路径时，预览和执行必须传入相同的 `--out` 和 `--keystore`。

```bash
wxdt purge
wxdt purge --yes
wxdt purge --include-keys --json
wxdt purge --include-keys --yes
```

- 清理范围覆盖缓存中**所有账号**的 `store.db`、WAL、SHM、回滚日志、`mirror/` 和 `media_cache/`。搜索索引和事件表随库删除。源端已删除的历史可能无法重建，SSE 客户端应重置游标。单独导出的文件、`sync --mirror-only` 指定的独立输出和 wxkit 原始文件由用户另行管理。
- 默认保留数据库和图片密钥。加 `--include-keys --yes` 才删除所选密钥库里的两类密钥，之后需要重新导入。Linux 默认配置在 `~/.config/wxdt`，缓存在 `~/.cache/wxdt`，遵循 XDG。Windows 分别使用 `%APPDATA%\wxdt` 和 `%LOCALAPPDATA%\wxdt`。也可用 `WXDT_CONFIG_DIR`、`WXDT_CACHE_DIR` 覆盖。
- 命令拒绝源账号目录、指向其他位置的链接和 Windows 重解析点。可用 `--root PATH` 额外保护指定源目录。`--json` 返回 `targets`、`total_bytes` 和 `freed_bytes`，按已删除文件的逻辑长度统计，实际可用空间受硬链接、快照和文件系统影响。删除无法保证物理擦除，尤其在 SSD 上。

## Current Scope (P0–P6)

- **Foundation (`wxdt_core`)**:
  - Account & source database discovery (`db_storage/{message,contact,session}` validation, candidate roots + `--root`).
  - Secure key import, automatic form discrimination (`passphrase` 256,000-round PBKDF2-HMAC-SHA512 vs `raw` 32-byte key), and per-salt key storage:
    - **Linux**: `$XDG_CONFIG_HOME/wxdt/keys.json` (enforces `0700` directory / `0600` file; rejects overly permissive modes).
    - **Windows**: `%APPDATA%\wxdt\keys.bin` encrypted with DPAPI (current-user scope, `CryptProtectData`) and current-user-only DACL. Private path checks reject reparse points, including junctions and symbolic links, on the file or directory being checked.
- **Decryption Engine (`wxdt_core`)**:
  - SQLCipher 4 `PageCodec`: 4096-byte pages, HMAC-SHA512 verification (with little-endian page number), AES-256-CBC decryption, Page 1 SQLite header restoration, 80-byte reserve zeroing. SQLite reserves the page at byte offset `0x40000000` (page 262145). Only an entirely zero-filled page at that position passes through unchanged. Nonzero lock pages and all other pages require a valid HMAC. The same rule applies to committed WAL frames and incremental patches.
  - `WalReplayer`: SQLite WAL parsing (both `0x377f0682` and `0x377f0683` checksum endianness), salt generation checks, cumulative checksum verification, commit-boundary replay, latest-page deduplication, and non-fatal truncation of torn/corrupted tails.
  - `SnapshotReader`: shared read-only file access (`FILE_SHARE_READ|WRITE|DELETE` on Windows; never opens source DBs with SQLite), pre/post fingerprint verification, and exponential backoff retry.
  - `MirrorWriter`: atomic full mirror materialization with commit page-count truncation, minimal HMAC-diff incremental page patching, and SQLite3 `PRAGMA integrity_check` verification.
- **P2** adds schema probing, contact and group normalization, cross-shard message timelines, revisions, recalls and per-table checkpoints.
- **P3** adds offline full-text search and streaming exports in four formats.
- **P4** adds incremental watch, a durable event log and a local HTTP/1.1 API with SSE.
- **P5** adds offline media indexing, a 6-state media state machine (`media.updated` events), single-byte XOR, fixed-key V1 and user-key V2 image decoding, SILK/AMR header detection with optional system `ffmpeg` voice transcoding, minimal MP4 metadata parsing (`mvhd`/`tkhd`), `GET/HEAD /api/v1/media/{id}`, `wxdt media list/extract`, and real media state / optional HTML `--embed-media` exports.
- **P6** adds version reporting, cache cleanup, install rules and static-dependency packages for Windows and Linux.
- **P1 commands**
  - `wxdt doctor [--root PATH] [--keystore DIR] [--json]`
  - `wxdt key import (--from-file PATH | --stdin) [--root PATH] [--keystore DIR] [--json]`
  - `wxdt key list [--keystore DIR] [--json]`
  - `wxdt key verify [--root PATH] [--keystore DIR] [--json]`
  - `wxdt key remove <KEY_ID> [--keystore DIR] [--json]`
  - `wxdt sync --mirror-only --root PATH --out DIR [--keystore DIR] [--json]`

---

## Import database keys

Use `--from-file PATH` or pipe the file into `--stdin`. Both accept up to 4 MiB and 1024 entries. Keep key files private and never put a key on the command line.

- **Single key**. A text file containing a 64-digit hex key uses the existing automatic form detection and Page 1 HMAC check. Use `--root` to select the source, or let wxdt discover it.
- **wxkit**. Import `%LOCALAPPDATA%\wxkit\accounts\<wxid>\keys.json` directly. A top-level `keys` object selects this format. Each member name is a path relative to `db_storage`. Each entry needs a 64-digit `key_hex`, a 32-digit `salt_hex` and a case-sensitive `mode`. wxdt decodes the key into 32 bytes and uses those bytes as the PBKDF2 input for `passphrase` or the encryption key for `raw`.

In Windows Command Prompt, replace `<wxid>` with the account directory name and adjust the source path.

```bat
wxdt key import --from-file "%LOCALAPPDATA%\wxkit\accounts\<wxid>\keys.json" --root "%USERPROFILE%\Documents\xwechat_files" --json
```

To obtain the database keys with [wxkit](https://github.com/liusheng22/wxkit) first (keep WeChat signed in; add `--wxid <账号目录名>` when multiple accounts exist):

```bat
wxkit accounts --json
wxkit keys sync --json
wxkit keys status --json
```

`keys sync` collects the keys and saves them to `%LOCALAPPDATA%\wxkit\accounts\<wxid>\keys.json` on Windows; `keys status` should report every database `valid` / `ready`. Then import that file with `wxdt key import` as above. Do not share `keys.json`.

With `--root`, wxdt uses the export's `wxid` under `xwechat_files` or the account directory you select directly. It checks the salt and Page 1 HMAC for each listed database, including duplicates. A missing database, invalid field or failed check affects only that entry. Without `--root`, wxdt imports valid wxkit entries as `unverified` without opening any databases. Run `wxdt key verify --root PATH` later to check them.

The wxkit `--json` report counts newly stored salt bindings in `imported`, errors in `failed` and identical bindings in `skipped`. A conflicting key for an existing salt fails without replacing the stored key. Multiple salts for one passphrase in the export share a key ID. The `results` array gives each entry's `rel_path`, `mode`, `status` and `reason`. Exit code 0 includes repeat imports with no errors, 5 means some entries failed and 3 means all failed or the input was invalid.

## Local sync and queries

Import your own key through the existing file or stdin flow. The commands below use the same cache directory. Replace the paths and conversation ID with local values.

```bash
wxdt key import --from-file /private/key.txt --root /path/to/xwechat_files
wxdt doctor --probe --root /path/to/xwechat_files --json
wxdt sync --root /path/to/xwechat_files --out /private/wxdt --full --json
wxdt sessions --out /private/wxdt --limit 20 --json
wxdt contacts --out /private/wxdt --search Alice --json
wxdt show example_id --out /private/wxdt --limit 50 --json
wxdt show example_id --out /private/wxdt --before CURSOR --json
wxdt sync --root /path/to/xwechat_files --out /private/wxdt
```

- **Storage.** The default cache is `$XDG_CACHE_HOME/wxdt` or `~/.cache/wxdt` on Linux and `%LOCALAPPDATA%\wxdt` on Windows. Override with `WXDT_CACHE_DIR` or `--out DIR` on sync and P2 query commands. Use a dedicated directory outside the source account. Both `store.db` and `mirror/<account>/...` contain **plaintext**. Use private permissions (0700 directories and 0600 files on Linux, current-user ACLs on Windows), full-disk encryption and backup exclusions. Keep query output private.
- **Probe.** `doctor --probe [--root PATH] [--keystore DIR] [--out DIR]` always emits structural JSON. It uses temporary private mirrors, removes them on normal return and leaves the store untouched. It reports redacted accounts, schema fingerprints, candidate bindings, missing and unknown columns, table and index patterns, row-count ranges, type histograms and format counts. No message bodies or raw prefixes appear in the report. See the [Windows verification checklist](P2-PROFILE.md). The tested Windows profile covers one installation. Other builds can differ.
- **Sync.** `sync --root PATH [--out DIR] [--keystore DIR] [--full] [--json]` processes contact, session and both numbered message shard families (`message/message_N.db` and `message/biz_message_N.db`, decimal N). The default profile prefers the column names reported by the Windows community, including `packed_info_data`. Verify optional fields against your local build. It rebuilds plaintext snapshots with P1 on every run. At the row level, first sync and `--full` read all rows. Other runs refresh metadata and read new message IDs plus the last 200 prior rows per table. Only new or changed rows go through normalization. Use `--full` for older edits. This is an upsert archive, so existing history survives source deletions. Store writes and checkpoints commit together per account. Unavailable sources and incompatible tables are skipped and reported. `--mirror-only` retains the P1 output layout.
- **Queries.** All three commands use the read-only store, support `--json`, `--out DIR` and `--account ID`, and need no key. `sessions [--limit N]` returns most recent conversations first. `contacts [--search TEXT]` uses literal substring matching. Both return JSON arrays. `show <conv_id> [--limit N] [--before CURSOR]` returns the newest page in chronological order. Use `next_cursor` while `has_more` is true. Default page size is 50. Specify the account ID from sessions if multiple accounts have the same conversation. Revoked messages retain previously synced content.
- **Limits.** Unmatched tables appear as `orphan:<hash>` until metadata resolves them. XML is limited to 256 KiB, depth 32 and 4096 elements. Failed XML parsing keeps the original text.

### Compressed messages

**Run `wxdt sync --full` once after upgrading**, using the same root, output directory and keystore. This reprocesses source rows previously marked `compressed_unsupported` and refreshes the search index. Incremental sync skips unchanged rows. Recovery needs the original source row.

wxdt decodes standard zstd frames (`28 b5 2f fd`) in `message_content`. When that column is empty, blank or contains only a group sender prefix, wxdt checks `compress_content`. Decoded text follows the usual group sender and XML parsing rules. Use `show --json` or NDJSON export for structured fields such as `content.quote.content` and `content.record_text` from merged chat histories.

The default output limit is **16 MiB per message**. Set `WXDT_MAX_DECOMPRESSED_BYTES` to a decimal byte count from 1 to 1073741824 before sync, watch or serve. For example, `8388608` sets an 8 MiB limit. Run a full sync after changing the limit. A frame with no size field can use the entire configured buffer. The XML limits apply separately after decompression.

- Successful messages have `parse_status=ok` unless the normal parser reports an XML or type error.
- Invalid, truncated or oversized zstd frames retain the message with `decompress_failed`, the compressed byte count and a diagnostic in `content.parse_error`. Partial output is discarded.
- Other compression formats, including gzip, LZ4 and zstd skippable frames, retain `compressed_unsupported`. The sync counter `compressed` includes both successful and unsuccessful compressed messages.

### Mirror integrity

`doctor --probe`, `sync` and `sync --mirror-only` check plaintext mirrors. The message index files `message_fts.db` and `biz_message_fts.db` participate in verification only. Ordinary mirrors receive a whole-database `PRAGMA integrity_check` regardless of filename.

If the schema declares an FTS5 virtual table with `MMFtsTokenizer`, wxdt runs a separate `PRAGMA integrity_check(table)` for every physical table, including FTS5 shadow tables. This requires SQLite 3.33 or later. A successful check yields `complete_with_index_gaps` (exit 5). The virtual index, cross-table page ownership and freelist remain unverified. A failed physical check yields `failed` (exit 4) and excludes that source from ingestion. Other readable sources can still sync.

Check `accounts[].databases[].integrity_check` in `doctor --probe` or `databases[].integrity_check` in `sync --mirror-only --json`. The account status also appears in `sync --json` and `/api/v1/status` under `watch[].status`. Watch counts an index gap alone as a completed sync and keeps processing changes. The separate wxdt search index has its own `search_degraded` flag.

## Local media indexing, decoding and extraction

`wxdt` is strictly offline: it **never** fetches missing media from WeChat servers or CDNs. During `sync` (and `watch` / `serve`), `wxdt` extracts media references from message XML/fields, safely resolves candidate paths inside the account directory (rejecting `..` traversal and symlinks/reparse points escaping the account root), and inspects only `stat` metadata plus bounded file headers/tails without full-reading large files.

Run `sync --full` once after upgrading to rebuild older media references from the source rows. Subsequent syncs check indexed paths even when the message text is unchanged. If only a media file changes, `watch` and `serve` pick it up on the next database-triggered sync or periodic reconciliation. Run `sync` to refresh immediately.

An ordinary `sync` rechecks `key_missing` images when a key is available, even if file sizes and timestamps are unchanged. A successfully decoded image becomes `available`. If only the thumbnail is present and decodes successfully, the original row becomes `thumbnail_only`. Each changed row emits a `media.updated` event. Repeating the sync with unchanged files emits no duplicate events.

For images, wxdt first tries `msg/attach/<md5(username)>/<YYYY-MM>/Img/<hash>.dat`, using the UTF-8 conversation username and the message month in local time. The siblings `<hash>_t.dat` and `<hash>_h.dat` have separate `thumbnail` and `hd` IDs. The provisional parser looks for up to 16 distinct runs of exactly 32 ASCII hex digits in the binary `packed_info_data` and matches them against local filenames. The XML `md5` is a CDN content digest and is ignored for local lookup. The binary structure and month boundaries still need local verification.

If no candidate matches, wxdt tries local paths, filenames and bounded directory lookup. The directory and filename rules in `MediaProfile::wechat4_default()` are provisional. They cover candidates such as `msg/attach`, `msg/video`, `msg/file`, `msg/voice`, `msg/emoji`, `business` and `FileStorage/*`. Fallback filename lookup scans up to four levels and 16,384 entries per account. A `missing` result can also mean the layout is unknown or the scan limit was reached.

For files larger than the default 64 KiB header window, the cache key and ETag use the size, header, last 4 KiB, account, relative path and modification time. An edit that preserves all these values can go undetected. The decoded files in `media_cache/` contain plaintext and need the same protection as `store.db`.

```bash
wxdt media list --store-dir /private/wxdt --json
wxdt media list --variant hd --store-dir /private/wxdt --json
wxdt media list --conv example_id --state available --store-dir /private/wxdt --json
wxdt media extract <MEDIA_ID> --out /private/photo.jpg --store-dir /private/wxdt
wxdt media extract <VOICE_MEDIA_ID> --format wav --out /private/clip.wav --store-dir /private/wxdt --force
```

### Import a V2 image key

Use a key you supply yourself. The image key is independent of the database keys. Pass exactly one of `--from-file PATH` or `--stdin`. Both accept up to 64 KiB. Keep input files private. The CLI rejects inline keys.

```bash
wxdt media key import --from-file /private/image_key.json --account example_id --json
wxdt media key import --stdin < /private/image-key.txt
wxdt media key list --json
wxdt sync --root /path/to/xwechat_files --out /private/wxdt
wxdt media extract <MEDIA_ID> --store-dir /private/wxdt --out /private/photo.png
wxdt media key remove --account example_id
wxdt media key remove --account :default
```

All three `media key` commands accept `--keystore DIR` and `--json`. If you choose a custom keystore, pass the same directory to `sync`, `watch`, `serve`, `media extract` and `export --embed-media`. Use `--store-dir` to select the separate directory containing `store.db`.

To obtain the V2 image key with [wxkit](https://github.com/liusheng22/wxkit) first (add `--wxid <账号目录名>` when multiple accounts exist):

```bat
wxkit media key derive --json
wxkit media key status --json
```

`media key derive` derives the account's V2 image key from local data, verifies it against a V2 sample image (auto-found, or pass `--sample <V2_DAT>`), and saves it as `image_key.json` under wxkit's per-account data directory (`accounts\<wxid>\image_key.json`). Import that file unchanged:

```bat
wxdt media key import --from-file "%LOCALAPPDATA%\wxkit\accounts\<wxid>\image_key.json" --account <wxid> --json
wxdt sync --root "<xwechat_files路径>"
wxdt media list --limit 20
```

Alternatively set the environment variable `WXKIT_IMAGE_AES_KEY` (16 ASCII characters or 32 hex digits); wxdt reads it directly without importing. Do not share `image_key.json`.

- A single text line supplies the AES key as 16 ASCII characters or 32 hexadecimal digits.
- JSON accepts the same strings in `aes` or an array of 16 integers from 0 to 255, as in wxkit's `image_key.json`. The optional `xor` field accepts an integer from 0 to 255, two hex digits with an optional `0x` prefix, or `null`. Zero is a valid XOR byte.
- A JSON `account` names the account directory and must agree with `--account` if both are present. Omit both to import a shared key. The list shows this entry as `:default` so an account named `default` remains isolated. Importing again replaces the entry for that scope.
- The optional wxkit `checksum` requires `sample_sha256` and `updated_at`. wxdt compares it with the lowercase SHA-256 hex digest of the 16 AES bytes, the optional XOR byte, the ASCII text of `sample_sha256` and the unsigned 64-bit timestamp in little-endian order, concatenated without separators. Without a checksum, the metadata may be omitted. Invalid input exits with 2. A checksum mismatch exits with 3 and leaves the store unchanged.

Example JSON with synthetic values

```json
{"account":"example_id","aes":"0123456789abcdef","xor":"0xa7"}
```

The account entry takes priority over the shared entry. If neither exists, wxdt reads `WXDT_IMAGE_AES_KEY`, then `WXKIT_IMAGE_AES_KEY`, using the same ASCII or hex format. Environment keys stay in memory and do not appear in `list`. The list only reports the account, AES and XOR presence, and import time.

Linux stores imported keys in `image_keys.json` with mode `0600` inside the private keystore directory. Windows protects `image_keys.bin` with current-user DPAPI and a private DACL. V2 reads use the current key and keep decoded bytes out of the disk cache. Removing a key leaves previously extracted files and HTML exports intact.

Run a normal `sync` after importing, replacing or removing a key. Unchanged source files are rechecked. Without a matching AES key or a required XOR byte, V2 stays `key_missing`.

### Media states

Each indexed item in `store.db` (`media` table, with `kind` in `image|voice|video|file|sticker` and `variant` in `original|thumbnail|hd`) tracks one of six explicit states. State transitions when local files appear, disappear or change on subsequent syncs emit `media.updated` events to the durable event log and SSE stream:

| State | Meaning |
|---|---|
| `available` | Local file exists and header/structure validation (or transcoding support) succeeded |
| `thumbnail_only` | Only a usable `thumbnail` exists locally |
| `missing` | No local file exists under the account directory (never fetched over the network) |
| `key_missing` | The encrypted file was located but a required key is unavailable. This includes V2 with a missing or mismatched key and V1 with an XOR suffix. |
| `unsupported` | Unrecognized container format, or SILK/AMR voice when system `ffmpeg` is unavailable |
| `decode_failed` | An image failed structural checks, or the V1/V2 container exceeded a size limit |

### Formats and optional `ffmpeg`

- **Images**. wxdt recognizes JPEG, PNG, GIF, WebP and BMP in plaintext, legacy single-byte XOR files, V1 `.dat` files without an XOR suffix and V2 files with a supplied key. It checks the signature and basic structure and reads dimensions where available. Thumbnails come from existing files on disk.
- **V1 and V2**. OpenSSL EVP decrypts the AES-128-ECB prefix. V1 uses a fixed key. V2 uses the selected image key and applies its XOR byte only to the declared tail. The decoder checks PKCS#7 padding and accepts aligned prefixes with or without an extra padding block. The declared prefix is limited to 1 MiB and the source file to 64 MiB. Sync may extend the header read to cover the encrypted prefix plus up to 47 bytes for the header, padding and following data. The index records the source size. CLI extraction, HTTP responses and HTML embedding use the same decoder and the decoded byte count, including for HTTP ranges and the HTML size limit.
- **Unavailable keys**. wxdt does not scan `kvcomm` or recover missing tail keys. For `key_missing` images, extraction exits with code 3, the HTTP endpoint returns 409 and HTML shows a placeholder.
- **Voice (`SILK` / `AMR`) & optional `ffmpeg`**: Detects `#!SILK_V3` (including WeChat `\x02#!SILK_V3`) and `#!AMR` / `#!AMR-WB` headers; duration prefers message XML fields (`voicelength`). System `ffmpeg` is **optional** (reported by `wxdt doctor --json` as `environment.ffmpeg`, overrideable via `WXDT_FFMPEG_PATH` or disabled via `WXDT_DISABLE_FFMPEG=1`):
  - When `ffmpeg` is available, `wxdt` can invoke it as a non-shell subprocess (with timeout and `0700`/`0600` private temporary staging) for OGG/Opus preview (`?transcode=ogg` or `--format ogg`) or WAV export (`--format wav`).
  - Sync marks SILK/AMR as `unsupported` when `ffmpeg` is absent. If the executable is present, codec support is checked at conversion time. A failed conversion returns `unsupported` without changing the indexed state. Raw files remain extractable via `wxdt media extract <MEDIA_ID> --out raw.silk` (mode `0600`).
- **Video & files**: Indexes file size and content hash without decoding; MP4 files undergo a bounds-checked minimal box scan (`ftyp`/`moov`/`mvhd`/`tkhd`, hopping across `mdat`) to extract `duration_ms` and `width`/`height`.

## Search and export

Both commands read the normalized store locally. Run `sync` once after upgrading a P2 store to populate the index for existing messages. Use `--store-dir DIR` to select the directory containing `store.db` or set `WXDT_CACHE_DIR`. Search also accepts the P2 spelling `--out DIR`. For export, `--out PATH` names the destination file.

```bash
wxdt search '项目计划' --store-dir /private/wxdt --limit 25 --json
wxdt search '项目计划' --store-dir /private/wxdt --limit 25 --cursor CURSOR --json
wxdt search '计划' --conv example_id --sender Alice --sort time --store-dir /private/wxdt
wxdt search 'report' --type app.file --from 2025-01-01T00:00:00 --to 1767225599

wxdt export --format ndjson --out backup.ndjson --store-dir /private/wxdt --conv example_id --include-raw --json
wxdt export --format html --out timeline.html --conv example_id --embed-media --max-embed-bytes 2097152
wxdt export --format md --out notes.md --from 2025-01-01 --to 2025-01-31T23:59:59
wxdt export --format csv --out hits.csv --search '项目计划' --conv example_id --bom
```

Shared filters are `--account ID`, `--conv ID`, `--sender NAME` (exact username or display name), `--type TYPE` (normalized type), `--from TS` and `--to TS`. Both time bounds are inclusive. Use Unix seconds or local `YYYY-MM-DD[THH:MM[:SS]]` with no zone suffix. A date alone means local midnight. Omitted account filters cover all accounts. Hidden conversations are excluded. Archived originals remain searchable and exportable with `status=revoked`. Use `--exclude-revoked` to skip those rows.

### Search semantics

- `wxdt search TEXT [--sort relevance|time] [--limit N] [--cursor C] [filters] [--json]` treats the whole query as literal text. Search covers the body, extracted XML title, description, filename, quoted content and merged history text, sender display name and conversation name. The default limit is 50. Index results use BM25 by default. Time order is newest first. Pass `next_cursor` with the same query, filters and sort until `has_more` is false. Cursors are for an unchanged store, since a sync can change scores and ordering.
- SQLite needs FTS5 with the trigram tokenizer for indexed searches of three or more Unicode characters. Check `wxdt doctor --json` for `environment.fts5_trigram` and `environment.search_degraded`, including on Windows with vcpkg. The probe creates a virtual table in memory. The external-content FTS5 table uses a view over P2 data, keeping one copy of the message body and allowing SQLite to generate snippets. Store writer triggers update the index in the same transaction, including display-name changes. Use wxdt for writes. The index never reads the source WeChat FTS database.
- One or two characters use a bounded literal scan. Supply at least one of `--conv`, `--from` or `--to`. The same requirement applies to all text queries when FTS5/trigram is absent or the index needs rebuilding. Scans use time order and SQLite's default ASCII case folding. JSON includes `hits`, `mode` (`index` or `scan`), `sort`, `degraded`, `exit_code` and pagination fields. Only `snippet` has escaped HTML with generated `<mark>` tags. Treat every other string as plain untrusted data.
- A normal short query succeeds with code 0. A missing index or tokenizer gives `degraded=true` and code 5 for a completed search or search-based export. Missing scan scope or invalid times give code 2. Set `WXDT_DISABLE_FTS=1` to exercise fallback. A write session in fallback mode invalidates the index. The next FTS-capable sync rebuilds it.

### Export files

`wxdt export --format ndjson|html|md|csv --out PATH [--search TEXT] [filters] [--include-raw] [--bom] [--embed-media] [--max-embed-bytes N] [--force] [--json]` streams matching messages oldest first. Without filters it exports all visible messages. A search export includes all matches across pages. NDJSON is the default and retains normalized structured content plus a `media` array (`id`, `media_id`, `kind`, `variant`, `state`, `mime`, `size`, and optional dimensions/duration). HTML is self-contained and script-free; pass `--embed-media` on HTML exports to inline `available` images (including decoded `.dat` images, or `thumbnail_only` thumbnails) as `data:image/...;base64,...` URIs up to `--max-embed-bytes` (default 2 MiB; larger or unavailable media degrade to status placeholders). Markdown groups by local day and includes real media states. CSV uses CRLF, quoted fields and apostrophe prefixes for potential formulas. Use `--bom` for CSV only. The raw extension is opt-in. Unsynced stores without indexed `media` rows fall back to `unsupported` placeholders. No remote media is ever downloaded.

Each export creates `PATH.manifest.json` with tool version, UTC timestamp, redacted account IDs, scope, count and the data file's SHA-256. Both files are **plaintext** and may include third-party data. The manifest also contains filter values, including search text. Use a private directory. Files are staged privately and published with mode 0600 on Linux or a current-user DACL on Windows. Existing data or manifest files cause an error (code 4) unless `--force` is supplied. Each file is published atomically, but the pair is not a single filesystem transaction. Check the manifest hash after an interruption.

## Watch and local HTTP service

Import keys first. Use a dedicated cache and run one writer per account. The following examples use the same private cache as the sync example above.

```bash
wxdt watch --root /path/to/xwechat_files --out /private/wxdt
wxdt serve --root /path/to/xwechat_files --out /private/wxdt --port 0
wxdt serve --root /path/to/xwechat_files --account first --account second --poll-ms 500 --token-file /private/serve.token
```

Both commands select the account whose supported database or WAL has the newest modification time. Repeat `--account ID` to select multiple accounts. Selection controls synchronization. The authenticated API can read **all accounts in the cache**. Use separate cache directories for separate access boundaries. Both commands accept `--keystore DIR`, `--out DIR`, `--poll-ms 1000`, `--debounce-ms 200` and `--reconcile-ms 3600000`.

Each account runs a full reconciliation on startup and every hour. Between reconciliations, wxdt polls the database and WAL fingerprints, waits for a quiet interval, reuses unchanged mirrors, updates changed pages and checks new rows and the recent window. Persistent read failures trigger exponential retries up to 30 seconds apart. A full reconciliation can take time on large databases. The status endpoint shows when an account first completes synchronization. The store uses SQLite WAL mode. Protect its sidecars just like the plaintext database.

`watch` prints new events as NDJSON, including changes found during startup. Keep the output private. It opens no HTTP socket. Stop either command with Ctrl+C or SIGTERM on Linux, or Ctrl+C / Ctrl+Break on Windows.

### Authentication and requests

The default listener uses `127.0.0.1` and port `0`. Read the actual `port=N` from stdout. `--bind ADDR` accepts a numeric IPv4 or IPv6 address. **There is no TLS. A non-loopback bind can expose the bearer token and plaintext chats.** Keep the loopback default.

The first `serve` generates a 256-bit random token in `serve.token` in the keystore directory, or at `--token-file PATH`. The file is owner-only (0600 on Linux, private DACL on Windows). An existing private file is reused. To rotate, stop the service, remove the dedicated token file and restart. Pass its single line in the HTTP header `Authorization: Bearer TOKEN`. Never place the token in a URL. Use a streaming client that can send headers for SSE.

Use HTTP/1.1 GET with the actual host and port, for example `Host: 127.0.0.1:PORT`. Foreign origins are rejected. The server allows 32 simultaneous connections, 16 KiB of request headers and a 10-second request-header or write deadline. GET bodies and transfer encoding are rejected. JSON responses include Content-Length and support keep-alive. Only `GET /healthz` is public and returns `alive` and `version`. API errors use `{"error":{"code":"bad_request","message":"Invalid request or parameters"}}`. Missing or invalid credentials give 401, invalid parameters 400 and unknown routes 404.

| GET path | Query parameters | Result |
|---|---|---|
| `/api/v1/accounts` | None | `accounts` with IDs, platform, status and update time |
| `/api/v1/sessions` | `limit`, `cursor` | `sessions` in descending last activity order |
| `/api/v1/contacts` | `search`, `limit`, `cursor` | `contacts` in display name order |
| `/api/v1/conversations/{id}/messages` | `limit`, `before`, `account` | `messages` in chronological order within each page. Supply `account` for ambiguous IDs |
| `/api/v1/search` | Required `q`, optional `conv`, `sender`, `from`, `to`, `type`, `limit`, `cursor` | `hits`, snippets, `mode`, `degraded`. Same time and short-query restrictions as CLI search |
| `/api/v1/media/{id}` | Optional `transcode=ogg\|wav` (voice) | Supports `GET` and `HEAD`, `Range` (`206` / `416`), `ETag` / `If-None-Match` (`304`), real `Content-Type` (V2 decoded in memory, other `.dat` images cached in `<cache>/media_cache/<content_hash>`). Returns `404` (`missing` / `thumbnail_only`) or `409` (`key_missing` / `unsupported` / `decode_failed`) JSON when unavailable |
| `/api/v1/status` | None | `watch` with per-account status, sync times, counters and errors, `min_cursor`, `max_cursor`, `degraded`, `search_degraded` |
| `/api/v1/events` | Optional integer `cursor` | SSE stream |

URL-encode path segments and parameter values. Paginated JSON results carry `has_more` and `next_cursor`. Pass the opaque value back as `cursor` or as `before` for a timeline. Keep filters unchanged. The default page size is 50 and the allowed range is 1 through 1000.

### Event delivery

Each changed entity and its event commit together. Inserts produce `message.created`, content revisions produce `message.updated`, and recalls produce `message.revoked` while preserving the archived original. Session changes produce `conversation.updated`, and local media state or file changes across syncs produce `media.updated`. Unchanged upserts produce no event. Events carry compact references. Fetch bodies through REST. The following is an example frame.

```text
id: 42
event: message.updated
data: {"v":1,"cursor":42,"type":"message.updated","account_id":"a","conv_id":"c","msg_uid":"m","revision":2,"ts":1700000000,"key":"m#2","payload":{"status":"normal"}}

```

A new stream without a cursor starts at the current end. Send `Last-Event-ID: 42` or `?cursor=42` to replay committed events strictly after 42 in batches of up to 500 and continue live. Persist the last processed ID and deduplicate by global cursor. A fresh log accepts cursor 0. Idle streams receive a comment heartbeat every 15 seconds.

The log retains up to seven days or one million entries, whichever limit is reached first. Cleanup runs at startup, on full sync and periodically while watching. An expired cursor yields `sync.reset` and closes the stream. Fetch a full REST snapshot and reconnect from the reset cursor. A subscriber with more than 1000 waiting live events receives `stream.lag` with `resume_from` and disconnects. If the transport fails before the notification arrives, reconnect from the last processed ID.

## Prerequisites & Build Instructions

Requirements:
- C++17 compiler: GCC ≥ 9 / Clang ≥ 10 on Linux, or MSVC (Visual Studio 2019/2022) on Windows
- CMake ≥ 3.20
- **OpenSSL (`libcrypto`)** — **required**
- **SQLite3** — **required** for probing, storage and tests (use a recent release with `SQLITE_FCNTL_RESERVE_BYTES`)
- **zstd** (libzstd ≥ 1.3.0, BSD license) — **required** for message decompression
- **`ffmpeg` CLI** — **optional** runtime subprocess for SILK/AMR voice transcoding to OGG/Opus or WAV (degrades gracefully to `unsupported` with raw extraction preserved when absent)

CMake checks the zstd config package (shared target first, then static), pkg-config (`libzstd`), then the header and library paths. Install the development package when possible. A Linux runtime-only installation with `libzstd.so.1` also works. When `zstd.h` is unavailable, wxdt uses minimal stable C API declarations in `src/core/zstd_api.h`. The library is always required.

### Linux (Debian / Ubuntu)

Install the build tools and development packages.

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake libssl-dev libsqlite3-dev libzstd-dev
```

Configure, build, and run tests:

```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### Windows (MSVC + vcpkg)

Install `openssl`, `sqlite3` and `zstd` via [vcpkg](https://github.com/microsoft/vcpkg):

```powershell
vcpkg install openssl "sqlite3[fts5]" zstd --triplet x64-windows
```

Configure with `CMAKE_TOOLCHAIN_FILE`, build, and run tests:

```powershell
cmake -S . -B build `
  -DCMAKE_TOOLCHAIN_FILE="C:/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build --config Release -j
ctest --test-dir build -C Release --output-on-failure
```

### 静态依赖、安装和发布包

`WXDT_STATIC_DEPS` 默认关闭。开启后 OpenSSL libcrypto、SQLite3 和 zstd 必须有静态开发库。Linux 仍使用系统 libc、libstdc++ 等运行库，请在兼容的发行版上运行。Windows 使用 vcpkg 静态 triplet 和 MSVC 的 /MT（Debug 用 /MTd）。切换 triplet 请新建构建目录。发布包保留[第三方许可声明](THIRD_PARTY.md)。

Linux 在装好上述开发包后执行

```bash
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DWXDT_STATIC_DEPS=ON
cmake --build build-release -j
ctest --test-dir build-release --output-on-failure
cmake --install build-release --prefix "$PWD/build-release/stage"
(cd build-release && cpack -C Release)
```

Windows 在 PowerShell 中执行，`VCPKG_ROOT` 指向本机 vcpkg 目录

```powershell
vcpkg install openssl "sqlite3[fts5]" zstd --triplet x64-windows-static
cmake -S . -B build-release -A x64 -DWXDT_STATIC_DEPS=ON `
  "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build-release --config Release -j
ctest --test-dir build-release -C Release --output-on-failure
cmake --install build-release --config Release --prefix build-release/stage
Push-Location build-release
cpack -C Release
Pop-Location
```

CPack 在构建目录生成 `wxdt-<版本>-<系统>-<架构>.tar.gz` 或 `.zip`。发布前先更新 `CMakeLists.txt` 的项目版本。推送匹配 `v*` 的标签会运行两平台静态构建、测试和打包，将压缩包上传为 Actions artifacts。维护者核对标签、版本和文件后手动发布。

可选的性能冒烟测试使用临时合成账号。执行 `cmake --build build-release --config Release --target wxdt_sync_smoke`，再运行 Linux 的 `./build-release/wxdt_sync_smoke` 或 Windows 的 `.\build-release\Release\wxdt_sync_smoke.exe`。输出包含 10 万条文本消息的首次同步和无变化重复同步耗时，不含构造样本和导入密钥的时间。

---

## Running Tests

Run the full synthetic test suite via CTest (uses zero real user data):

```bash
ctest --test-dir build --output-on-failure
```

Or run the test runner binary directly (all suites, or a single suite such as `wal`, `page_codec`, `kdf`, `full_db`, `keystore`, `discovery`, `cli`, `sqlite_integrity`, `p2_domain`, `p2_sync`, `p2_cli`, `zstd`, `p3_search`, `p3_export`, `p3_cli`, `p4_events`, `p4_watch`, `p4_http`, `p4_sse`, `image_keys`, `p5_dat`, `p5_formats`, `p5_state`, `p5_media`, `p6_version`, `p6_purge`):

```bash
./build/wxdt_tests
./build/wxdt_tests wal
```

---

## CLI Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `2` | CLI usage error (including forbidden command-line key arguments) |
| `3` | Key / KeyStore error (no match, missing key, HMAC failure, insecure keystore permissions) |
| `4` | Source unreadable (root/account not found, permission denied, unstable snapshot, unsupported format or failed mirror integrity check) |
| `5` | Completed with degradation (e.g., partial source failure, missing required fields, WAL tail truncation or `complete_with_index_gaps`) |

For `doctor` without `--probe`, key or keystore errors (3) take priority over unreadable sources (4) across all accounts. An empty account or missing FTS5 trigram support gives 5 only when there are no such errors. A missing keystore is left uninitialized. Each readable database without a matching key reports `missing_key` and causes exit 3.
