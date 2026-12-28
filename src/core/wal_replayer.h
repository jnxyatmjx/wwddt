#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "core/error.h"
#include "core/kdf.h"
#include "core/span.h"

namespace wxdt {

inline constexpr std::size_t kWalHeaderSize = 32;
inline constexpr std::size_t kWalFrameHeaderSize = 24;
inline constexpr std::uint32_t kWalMagicLittleEndian = 0x377f0682u;
inline constexpr std::uint32_t kWalMagicBigEndian = 0x377f0683u;

struct WalHeaderInfo {
  bool present = false;
  std::uint32_t magic = 0;
  std::uint32_t version = 0;
  std::uint32_t page_size = 0;
  std::uint32_t checkpoint_seq = 0;
  std::uint32_t salt1 = 0;
  std::uint32_t salt2 = 0;
  std::uint32_t checksum1 = 0;
  std::uint32_t checksum2 = 0;

  bool uses_big_endian_checksum() const noexcept {
    return magic == kWalMagicBigEndian;
  }
};

struct WalIndex {
  WalHeaderInfo header;
  // Latest committed frame's encrypted page offset in wal_bytes for each 1-based page_no.
  std::map<std::uint32_t, std::size_t> committed_page_offsets;
  // Database page count declared by the last valid commit frame (0 if no committed frames).
  std::uint32_t commit_db_pages = 0;

  std::uint32_t total_valid_frames = 0;
  std::uint32_t committed_frame_count = 0;
  std::uint32_t commit_count = 0;
  std::uint32_t uncommitted_frames_discarded = 0;

  bool truncated_tail = false;
  bool torn_tail_frame = false;
  bool checksum_broken = false;
  bool stopped_on_salt_mismatch = false;
  std::string warning;
};

struct WalReplayResult {
  WalIndex index;
  // Decrypted 4096-byte pages keyed by 1-based page_no, up to the last commit frame.
  std::map<std::uint32_t, std::vector<std::uint8_t>> pages;
  // Trailing 64-byte encrypted page HMACs for each replayed page (used for incremental checkpoints).
  std::map<std::uint32_t, std::array<std::uint8_t, CipherParams::kHmacSize>> page_hmacs;

  std::uint32_t commit_db_pages() const noexcept { return index.commit_db_pages; }
};

// SQLite WAL cumulative checksum over an 8-byte-aligned byte slice.
std::pair<std::uint32_t, std::uint32_t> wal_checksum_bytes(
    Span<const std::uint8_t> data,
    std::uint32_t s1,
    std::uint32_t s2,
    bool big_endian_words) noexcept;

class WalReplayer {
 public:
  // Parses and validates the WAL header, salt generation, and cumulative checksum chain
  // on ciphertext without decrypting pages. Non-fatally truncates at torn trailing frames,
  // checksum breaks, stale salt frames, or uncommitted trailing transactions.
  // When materializing a dense mirror, supply the physical source length to bound growth.
  static Result<WalIndex> index_frames(Span<const std::uint8_t> wal_bytes,
                                       std::uint32_t physical_pages = 0);

  // Indexes committed WAL frames and decrypts the winning latest frame for each committed page.
  static Result<WalReplayResult> replay(
      Span<const std::uint8_t> wal_bytes,
      const DerivedKey& key);
};

}  // namespace wxdt
