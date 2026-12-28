#include "core/wal_replayer.h"

#include "core/page_codec.h"

namespace wxdt {

std::pair<std::uint32_t, std::uint32_t> wal_checksum_bytes(
    Span<const std::uint8_t> data,
    std::uint32_t s1,
    std::uint32_t s2,
    bool big_endian_words) noexcept {
  const std::size_t aligned_len = data.size() - (data.size() % 8);
  for (std::size_t i = 0; i < aligned_len; i += 8) {
    const std::uint32_t x0 =
        big_endian_words ? read_be32(data.data() + i) : read_le32(data.data() + i);
    const std::uint32_t x1 =
        big_endian_words ? read_be32(data.data() + i + 4) : read_le32(data.data() + i + 4);
    s1 += x0 + s2;
    s2 += x1 + s1;
  }
  return {s1, s2};
}

Result<WalIndex> WalReplayer::index_frames(Span<const std::uint8_t> wal_bytes,
                                           std::uint32_t physical_pages) {
  WalIndex out;
  if (wal_bytes.empty()) {
    return out;
  }

  if (wal_bytes.size() < kWalHeaderSize) {
    out.truncated_tail = true;
    out.torn_tail_frame = true;
    out.warning = "WAL shorter than 32-byte header; truncated to 0 frames";
    return out;
  }

  const std::uint8_t* hdr = wal_bytes.data();
  const std::uint32_t magic = read_be32(hdr + 0);
  if (magic != kWalMagicLittleEndian && magic != kWalMagicBigEndian) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                 "Unsupported WAL header magic"};
  }

  const std::uint32_t version = read_be32(hdr + 4);
  const std::uint32_t page_size = read_be32(hdr + 8);
  if (page_size != CipherParams::kPageSize) {
    return Error{ErrorLayer::Engine, ErrorCode::UnsupportedFormat,
                 "Unsupported WAL page size: " + std::to_string(page_size)};
  }

  out.header.present = true;
  out.header.magic = magic;
  out.header.version = version;
  out.header.page_size = page_size;
  out.header.checkpoint_seq = read_be32(hdr + 12);
  out.header.salt1 = read_be32(hdr + 16);
  out.header.salt2 = read_be32(hdr + 20);
  out.header.checksum1 = read_be32(hdr + 24);
  out.header.checksum2 = read_be32(hdr + 28);

  const bool big_endian_words = out.header.uses_big_endian_checksum();
  auto [s1, s2] = wal_checksum_bytes(wal_bytes.subspan(0, 24), 0, 0, big_endian_words);
  if (s1 != out.header.checksum1 || s2 != out.header.checksum2) {
    out.header.present = false;
    out.checksum_broken = true;
    out.truncated_tail = true;
    out.warning = "WAL header checksum mismatch; ignoring WAL frames";
    return out;
  }

  struct PendingFrame {
    std::uint32_t page_no;
    std::size_t page_data_offset;
  };
  std::vector<PendingFrame> pending;

  const std::size_t frame_stride = kWalFrameHeaderSize + CipherParams::kPageSize;
  // Only pages past the physical file need growth allowance. SQLite may skip
  // the lock-byte page when crossing it. Standalone sparse replay has no base.
  std::uint64_t limit = std::uint64_t(physical_pages) +
                        (wal_bytes.size() - kWalHeaderSize) / frame_stride;
  if (physical_pages < kLockBytePage && limit >= kLockBytePage) ++limit;
  std::size_t offset = kWalHeaderSize;

  while (offset < wal_bytes.size()) {
    if (wal_bytes.size() - offset < frame_stride) {
      out.torn_tail_frame = true;
      out.truncated_tail = true;
      out.warning = "WAL ends with partial torn frame; truncated to last commit";
      break;
    }

    const std::uint8_t* fhdr = wal_bytes.data() + offset;
    const std::uint32_t page_no = read_be32(fhdr + 0);
    const std::uint32_t db_size_after_commit = read_be32(fhdr + 4);
    const std::uint32_t f_salt1 = read_be32(fhdr + 8);
    const std::uint32_t f_salt2 = read_be32(fhdr + 12);
    const std::uint32_t f_cksum1 = read_be32(fhdr + 16);
    const std::uint32_t f_cksum2 = read_be32(fhdr + 20);

    // Frames from an older WAL generation (left over after a checkpoint reset) carry a different salt.
    if (f_salt1 != out.header.salt1 || f_salt2 != out.header.salt2) {
      out.stopped_on_salt_mismatch = true;
      break;
    }

    if (page_no == 0) {
      out.truncated_tail = true;
      out.warning = "WAL frame has invalid page_no 0; truncated to last commit";
      break;
    }

    auto c_hdr = wal_checksum_bytes(
        wal_bytes.subspan(offset, 8), s1, s2, big_endian_words);
    auto c_full = wal_checksum_bytes(
        wal_bytes.subspan(offset + kWalFrameHeaderSize, CipherParams::kPageSize),
        c_hdr.first,
        c_hdr.second,
        big_endian_words);
    if (c_full.first != f_cksum1 || c_full.second != f_cksum2) {
      out.checksum_broken = true;
      out.truncated_tail = true;
      out.warning = "WAL cumulative checksum chain broken; truncated to last commit";
      break;
    }

    if (physical_pages && (page_no > limit || db_size_after_commit > limit)) {
      return Error{ErrorLayer::Engine, ErrorCode::WalCorrupt,
                   "WAL page number or commit size exceeds source and WAL capacity"};
    }
    s1 = c_full.first;
    s2 = c_full.second;
    ++out.total_valid_frames;

    pending.push_back(PendingFrame{page_no, offset + kWalFrameHeaderSize});

    if (db_size_after_commit > 0) {
      ++out.commit_count;
      out.committed_frame_count += static_cast<std::uint32_t>(pending.size());
      for (const auto& pf : pending) {
        out.committed_page_offsets[pf.page_no] = pf.page_data_offset;
      }
      pending.clear();
      out.commit_db_pages = db_size_after_commit;

      // Drop any previously committed pages beyond the new committed database page count.
      auto it = out.committed_page_offsets.upper_bound(db_size_after_commit);
      out.committed_page_offsets.erase(it, out.committed_page_offsets.end());
    }

    offset += frame_stride;
  }

  out.uncommitted_frames_discarded = static_cast<std::uint32_t>(pending.size());
  return out;
}

Result<WalReplayResult> WalReplayer::replay(
    Span<const std::uint8_t> wal_bytes,
    const DerivedKey& key) {
  auto idx_res = index_frames(wal_bytes);
  if (!idx_res.ok()) {
    return idx_res.error();
  }

  WalReplayResult out;
  out.index = std::move(idx_res.value());

  for (const auto& [page_no, data_offset] : out.index.committed_page_offsets) {
    Span<const std::uint8_t> enc_page =
        wal_bytes.subspan(data_offset, CipherParams::kPageSize);

    auto hmac_res = PageCodec::extract_page_hmac(enc_page);
    if (!hmac_res.ok()) {
      return hmac_res.error();
    }

    std::vector<std::uint8_t> plain_page(CipherParams::kPageSize, 0);
    auto dec_res = PageCodec::decrypt_page(page_no, enc_page, key, plain_page);
    if (!dec_res.ok()) {
      return dec_res.error();
    }

    out.page_hmacs[page_no] = hmac_res.value();
    out.pages[page_no] = std::move(plain_page);
  }

  return out;
}

}  // namespace wxdt
