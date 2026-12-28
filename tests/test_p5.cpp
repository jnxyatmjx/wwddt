#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <cstdlib>
#include <cstring>
#include <memory>
#include <openssl/evp.h>
#include <sstream>

#include "core/exporter.h"
#include "core/http_server.h"
#include "core/media.h"
#include "core/rest.h"
#include "sync_fixture.h"

namespace wxdt::test {
namespace {

namespace fs = std::filesystem;
using J = JsonValue;

// --- Synthetic Media Payload Builders (Zero Real Data) ---

Bytes make_synthetic_jpeg(std::uint16_t width = 64, std::uint16_t height = 48) {
  Bytes b = {
      0xFFu, 0xD8u,                                      // SOI
      0xFFu, 0xE0u, 0x00u, 0x10u,                        // APP0 len=16
      'J',   'F',   'I',   'F',   0x00u, 0x01u, 0x01u,   // JFIF 1.1
      0x00u, 0x00u, 0x01u, 0x00u, 0x01u, 0x00u, 0x00u,
      0xFFu, 0xC0u, 0x00u, 0x0Bu, 0x08u,                 // SOF0 len=11, 8-bit
      static_cast<std::uint8_t>(height >> 8),
      static_cast<std::uint8_t>(height & 0xFFu),
      static_cast<std::uint8_t>(width >> 8),
      static_cast<std::uint8_t>(width & 0xFFu),
      0x01u, 0x01u, 0x11u, 0x00u,
      0xFFu, 0xDAu, 0x00u, 0x08u, 0x01u, 0x01u, 0x00u,   // SOS len=8
      0x00u, 0x3Fu, 0x00u,
      0x7Au, 0x3Bu, 0x9Cu, 0x1Du,                        // synthetic scan bytes
      0xFFu, 0xD9u                                       // EOI
  };
  return b;
}

Bytes make_synthetic_png(std::uint32_t width = 120, std::uint32_t height = 80, std::size_t idat_len = 8) {
  Bytes b = {0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au};
  auto append_chunk = [&](const char type[4], const Bytes& payload) {
    std::uint8_t len_be[4];
    write_be32(len_be, static_cast<std::uint32_t>(payload.size()));
    b.insert(b.end(), len_be, len_be + 4);
    b.insert(b.end(), reinterpret_cast<const std::uint8_t*>(type),
             reinterpret_cast<const std::uint8_t*>(type) + 4);
    b.insert(b.end(), payload.begin(), payload.end());
    const std::uint8_t dummy_crc[4] = {0x12u, 0x34u, 0x56u, 0x78u};
    b.insert(b.end(), dummy_crc, dummy_crc + 4);
  };

  Bytes ihdr(13, 0);
  write_be32(ihdr.data(), width);
  write_be32(ihdr.data() + 4, height);
  ihdr[8] = 8;   // bit depth
  ihdr[9] = 2;   // RGB truecolor
  ihdr[10] = 0;  // deflate
  ihdr[11] = 0;  // filter
  ihdr[12] = 0;  // non-interlaced
  append_chunk("IHDR", ihdr);

  Bytes idat(idat_len, 0x42u);
  append_chunk("IDAT", idat);
  append_chunk("IEND", {});
  return b;
}

Bytes make_synthetic_gif(bool gif87 = false, std::uint16_t width = 32, std::uint16_t height = 16) {
  const char* hdr = gif87 ? "GIF87a" : "GIF89a";
  Bytes b(reinterpret_cast<const std::uint8_t*>(hdr),
          reinterpret_cast<const std::uint8_t*>(hdr) + 6);
  // Logical Screen Descriptor (7 bytes): width LE, height LE, packed=0 (no GCT), bg=0, aspect=0
  b.push_back(static_cast<std::uint8_t>(width & 0xFFu));
  b.push_back(static_cast<std::uint8_t>(width >> 8));
  b.push_back(static_cast<std::uint8_t>(height & 0xFFu));
  b.push_back(static_cast<std::uint8_t>(height >> 8));
  b.push_back(0x00u);
  b.push_back(0x00u);
  b.push_back(0x00u);
  // Minimal comment extension + trailer ';'
  b.push_back(0x21u);
  b.push_back(0xFEu);
  b.push_back(0x00u);
  b.push_back(0x3Bu);
  return b;
}

Bytes make_synthetic_webp(std::uint32_t width = 200, std::uint32_t height = 100) {
  // RIFF (4) + size (4) + WEBP (4) + VP8X (4) + chunk_size=10 (4) + flags(4) + (w-1:3) + (h-1:3) = 30 bytes
  Bytes b(30, 0);
  std::memcpy(b.data(), "RIFF", 4);
  write_le32(b.data() + 4, 22u);  // 30 - 8
  std::memcpy(b.data() + 8, "WEBP", 4);
  std::memcpy(b.data() + 12, "VP8X", 4);
  write_le32(b.data() + 16, 10u);
  const std::uint32_t wm1 = width - 1;
  const std::uint32_t hm1 = height - 1;
  b[24] = static_cast<std::uint8_t>(wm1 & 0xFFu);
  b[25] = static_cast<std::uint8_t>((wm1 >> 8) & 0xFFu);
  b[26] = static_cast<std::uint8_t>((wm1 >> 16) & 0xFFu);
  b[27] = static_cast<std::uint8_t>(hm1 & 0xFFu);
  b[28] = static_cast<std::uint8_t>((hm1 >> 8) & 0xFFu);
  b[29] = static_cast<std::uint8_t>((hm1 >> 16) & 0xFFu);
  return b;
}

Bytes make_synthetic_bmp(std::int32_t width = 40, std::int32_t height = 30) {
  // 14-byte BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER + 16-byte pixel payload = 70 bytes
  Bytes b(70, 0);
  b[0] = 'B';
  b[1] = 'M';
  write_le32(b.data() + 2, 70u);   // bfSize
  write_le32(b.data() + 10, 54u);  // bfOffBits
  write_le32(b.data() + 14, 40u);  // biSize = BITMAPINFOHEADER
  write_le32(b.data() + 18, static_cast<std::uint32_t>(width));
  write_le32(b.data() + 22, static_cast<std::uint32_t>(height));
  b[26] = 1;   // biPlanes = 1
  b[28] = 24;  // biBitCount = 24
  for (std::size_t i = 54; i < b.size(); ++i) {
    b[i] = static_cast<std::uint8_t>(i);
  }
  return b;
}

Bytes xor_encode(const Bytes& src, std::uint8_t key) {
  Bytes out(src.size());
  for (std::size_t i = 0; i < src.size(); ++i) {
    out[i] = static_cast<std::uint8_t>(src[i] ^ key);
  }
  return out;
}

constexpr char v1_fixture_key[] = "cfcd208495d565ef";

Bytes make_v1(const Bytes& image, std::size_t prefix, bool padding = true,
              const char* aes = v1_fixture_key) {
  WXDT_CHECK(prefix <= image.size());
  Bytes file(15 + prefix + 32, 0);
  std::memcpy(file.data(), "\x07\x08V1\x08\x07", 6);
  write_le32(file.data() + 6, static_cast<std::uint32_t>(prefix));
  file[14] = 0x81;
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
      EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
  WXDT_CHECK(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ecb(), nullptr,
      reinterpret_cast<const unsigned char*>(aes), nullptr) == 1);
  WXDT_CHECK(EVP_CIPHER_CTX_set_padding(ctx.get(), padding ? 1 : 0) == 1);
  int count = 0, extra = 0;
  WXDT_CHECK(EVP_EncryptUpdate(ctx.get(), file.data() + 15, &count, image.data(),
                               static_cast<int>(prefix)) == 1);
  WXDT_CHECK(EVP_EncryptFinal_ex(ctx.get(), file.data() + 15 + count, &extra) == 1);
  file.resize(15 + static_cast<std::size_t>(count + extra));
  file.insert(file.end(), image.data() + prefix, image.data() + image.size());
  return file;
}

void append_mp4_box(Bytes& dst, const char type[4], const Bytes& payload) {
  std::uint8_t hdr[8];
  write_be32(hdr, static_cast<std::uint32_t>(8 + payload.size()));
  std::memcpy(hdr + 4, type, 4);
  dst.insert(dst.end(), hdr, hdr + 8);
  dst.insert(dst.end(), payload.begin(), payload.end());
}

Bytes make_synthetic_mp4(
    std::uint32_t timescale = 1000,
    std::uint32_t duration = 12500,
    std::uint16_t width = 1920,
    std::uint16_t height = 1080,
    std::size_t mdat_before_moov_bytes = 0) {
  Bytes file;
  Bytes ftyp = {'i', 's', 'o', 'm', 0, 0, 2, 0, 'i', 's', 'o', 'm', 'm', 'p', '4', '2'};
  append_mp4_box(file, "ftyp", ftyp);

  if (mdat_before_moov_bytes > 0) {
    Bytes mdat(mdat_before_moov_bytes, 0xAAu);
    append_mp4_box(file, "mdat", mdat);
  }

  // mvhd v0 (100 bytes payload)
  Bytes mvhd(100, 0);
  mvhd[0] = 0;  // version 0
  write_be32(mvhd.data() + 12, timescale);
  write_be32(mvhd.data() + 16, duration);

  // Audio trak with 0x0 tkhd (should be skipped in favor of video tkhd!)
  Bytes audio_tkhd(84, 0);
  Bytes audio_trak;
  append_mp4_box(audio_trak, "tkhd", audio_tkhd);

  // Video trak with width/height in 16.16 fixed point
  Bytes video_tkhd(84, 0);
  write_be32(video_tkhd.data() + 40, 0x00010000u);  // identity matrix a=1.0
  write_be32(video_tkhd.data() + 56, 0x00010000u);  // identity matrix d=1.0
  write_be32(video_tkhd.data() + 76, static_cast<std::uint32_t>(width) << 16);
  write_be32(video_tkhd.data() + 80, static_cast<std::uint32_t>(height) << 16);
  Bytes video_trak;
  append_mp4_box(video_trak, "tkhd", video_tkhd);

  Bytes moov;
  append_mp4_box(moov, "mvhd", mvhd);
  append_mp4_box(moov, "trak", audio_trak);
  append_mp4_box(moov, "trak", video_trak);
  append_mp4_box(file, "moov", moov);

  if (mdat_before_moov_bytes == 0) {
    Bytes mdat(32, 0x55u);
    append_mp4_box(file, "mdat", mdat);
  }
  return file;
}

Bytes make_synthetic_wav_pcm(std::uint32_t sample_rate = 8000, std::uint32_t num_samples = 800) {
  const std::uint32_t data_bytes = num_samples * 2;
  Bytes wav(44 + data_bytes, 0);
  std::memcpy(wav.data(), "RIFF", 4);
  write_le32(wav.data() + 4, 36u + data_bytes);
  std::memcpy(wav.data() + 8, "WAVEfmt ", 8);
  write_le32(wav.data() + 16, 16u);          // PCM fmt chunk size
  wav[20] = 1;                               // PCM = 1
  wav[22] = 1;                               // mono = 1
  write_le32(wav.data() + 24, sample_rate);  // sample rate
  write_le32(wav.data() + 28, sample_rate * 2);
  wav[32] = 2;                               // block align
  wav[34] = 16;                              // bits per sample
  std::memcpy(wav.data() + 36, "data", 4);
  write_le32(wav.data() + 40, data_bytes);
  return wav;
}

struct ScopedEnv {
  std::string name;
  std::string old_val;
  ScopedEnv(const char* key, const char* value) : name(key), old_val(get_env_utf8(key)) {
    set(value);
  }
  ~ScopedEnv() { set(old_val.c_str()); }
  void set(const char* val) const {
#ifdef _WIN32
    _putenv_s(name.c_str(), val);
#else
    if (val == nullptr || *val == '\0') {
      unsetenv(name.c_str());
    } else {
      setenv(name.c_str(), val, 1);
    }
#endif
  }
};

constexpr char image_secret[] = "TestImageKey1234";
constexpr char image_hex[] = "54657374496d6167654b657931323334";

Bytes make_v2(const Bytes& image, std::size_t prefix, bool padding, std::size_t suffix) {
  WXDT_CHECK(prefix + suffix <= image.size());
  auto file = make_v1(image, prefix, padding, image_secret);
  file[3] = '2';
  write_le32(file.data() + 10, static_cast<std::uint32_t>(suffix));
  for (std::size_t i = file.size() - suffix; i < file.size(); ++i) file[i] ^= 0xa7;
  return file;
}

void test_image_key_cli() {
  TempDir temp("wxdt_image_keys_");
  const auto dir = temp.path() / "private";
  const auto input = temp.path() / "input";
  auto write = [&](const std::string& text) {
    write_raw_file(input, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
  };
  auto cli = [&](std::vector<std::string> args, int code = 0) {
    args.insert(args.begin(), {"media", "key"});
    args.insert(args.end(), {"--keystore", path_to_utf8(dir)});
    auto run = run_wxdt_cli(args, temp.path() / "capture", input);
    WXDT_CHECK(run.output.find(image_secret) == std::string::npos);
    WXDT_CHECK(run.output.find(image_hex) == std::string::npos);
    WXDT_CHECK(run.output.find("0001020304050607") == std::string::npos);
    WXDT_CHECK(run.output.find("7929f52d") == std::string::npos);
    WXDT_CHECK_MSG(run.exit_code == code, run.output);
    return run.output;
  };
  KeyStore keys(dir);
  const std::vector<std::string> from_file{"import", "--from-file", path_to_utf8(input), "--json"};
  write(std::string(image_secret) + "\r\n");
  cli({"import", image_secret, "--json"}, 2);
  cli({"import", std::string("--aes=") + image_secret}, 2);
  cli({"import", "--key", image_secret}, 2);
  cli({"import", "--stdin", "--from-file", path_to_utf8(input)}, 2);
  cli({"remove"}, 2);
  cli(from_file);
  WXDT_CHECK(bytes_to_hex(checked(keys.resolve_image_key("other"))->aes) == image_hex);
  write(image_hex);
  cli({"import", "--stdin", "--account", "second"});
  WXDT_CHECK(bytes_to_hex(checked(keys.resolve_image_key("second"))->aes) == image_hex);
  const std::string wxkit =
      R"({"account":"first","aes":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],)"
      R"("sample_sha256":"AbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAb",)";
  write(wxkit + R"("xor":null,"updated_at":1700000000,)"
        R"("checksum":"2729c7185f6a15e7b332dfe387363f383d8c506652bc00c526461bf48b69e011"})");
  cli(from_file);
  WXDT_CHECK(!checked(keys.resolve_image_key("first"))->has_xor);
  write(wxkit + R"("xor":0,"updated_at":18446744073709551615,)"
        R"("checksum":"8416bb86740e0fb7bc1fc5d0cf1acd14770172de15994d6a5ab8303b623111de"})");
  cli(from_file);
  WXDT_CHECK(checked(keys.resolve_image_key("first"))->has_xor);
  const auto valid = wxkit + R"("xor":167,"updated_at":1700000000,)"
      R"("checksum":"7929f52dcfc392e6a2022b6fef5fcd54236d9bd3ff73f0979abb85157a0589db"})";
  write(valid);
  cli({"import", "--stdin", "--account", "second"}, 2);
  cli({"import", "--stdin", "--account", "first"});
  write(valid.substr(0, valid.size() - 3) + "a\"}");
  WXDT_CHECK(cli(from_file, 3).find("checksum") != std::string::npos);
  auto first = checked(keys.resolve_image_key("first"));
  WXDT_CHECK(first && first->has_xor && first->xor_byte == 167 && first->aes.back() == 15);
  auto list = checked(parse_json(cli({"list", "--json"})));
  WXDT_CHECK(list.is_array() && list.as_array().size() == 3);
  for (const auto& row : list.as_array()) {
    WXDT_CHECK(row.as_object().size() == 4 && row.get("account") && row.get("has_aes") &&
               row.get("has_xor") && row.get("imported_at"));
    WXDT_CHECK(row.get("has_aes")->as_bool() && !row.get("imported_at")->as_string().empty());
    WXDT_CHECK(row.get("has_xor")->as_bool() == (row.get("account")->as_string() == "first"));
  }
  cli({"list"});
  WXDT_CHECK(checked(keys.list()).empty());
#ifdef _WIN32
  const auto storage = dir / "image_keys.bin";
  const auto bytes = checked(read_shared_file_all(storage));
  WXDT_CHECK(std::string(bytes.begin(), bytes.end()).find(image_hex) == std::string::npos);
#else
  const auto storage = dir / "image_keys.json";
  struct stat st{};
  WXDT_CHECK(stat(storage.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
  WXDT_CHECK(chmod(storage.c_str(), 0644) == 0);
  cli({"list"}, 3);
  WXDT_CHECK(chmod(storage.c_str(), 0600) == 0);
#endif
  WXDT_CHECK(verify_private_permissions(storage, false));
  for (const auto* bad : {"256", "-1", "1.5", "true", "\"0x0\"", "\"xx\""}) {
    write(std::string(R"({"aes":"TestImageKey1234","xor":)") + bad + "}");
    WXDT_CHECK(cli(from_file, 2).find("xor") != std::string::npos);
  }
  for (const auto* bad : {"short", "TestImageKey1234\nsecond", R"({"aes":[1,2,3]})",
                          R"({"aes":"TestImageKey1234","aes":"TestImageKey1234"})",
                          R"({"aes":"TestImageKey1234","account":"../bad"})",
                          R"({"aes":"TestImageKey1234","updated_at":-1})"}) {
    write(bad);
    cli(from_file, 2);
  }
  std::string full = R"({"aes":"54657374496d6167654b657931323334","xor":"a7"})";
  full.resize(kMaxImageKeyInput, ' ');
  write(full);
  cli(from_file);
  write(full + " ");
  cli(from_file, 2);
  cli({"import", "--stdin"}, 2);
  cli({"remove", "--account", "first", "--json"});
  WXDT_CHECK(bytes_to_hex(checked(keys.resolve_image_key("first"))->aes) == image_hex);
  cli({"remove", "--account", ":default"});
  cli({"remove", "--account", "second"});
  WXDT_CHECK(checked(keys.list_image_keys()).empty());
}

void test_v2_decoder() {
  ImageKey key;
  std::memcpy(key.aes.data(), image_secret, 16);
  key.has_xor = true;
  key.xor_byte = 0xa7;
  ImageKey wrong = key;
  wrong.aes[0] ^= 1;
  const auto& profile = MediaProfile::wechat4_default();
  const auto png = make_synthetic_png(32, 28, 256);
  for (bool padding : {false, true}) {
    for (std::size_t suffix : {0u, 12u, 240u}) {
      const auto file = make_v2(png, 32, padding, suffix);
      WXDT_CHECK(decode_dat_image(file).probe.state == "key_missing");
      WXDT_CHECK(decode_dat_image(file, profile, &wrong).probe.state == "key_missing");
      auto ok = decode_dat_image(file, profile, &key);
      WXDT_CHECK(ok.probe.state == "available" && ok.bytes == png && !ok.probe.needs_xor);
      ImageKey no_tail = key;
      no_tail.has_xor = false;
      auto locked = decode_dat_image(file, profile, &no_tail);
      if (suffix) WXDT_CHECK(locked.bytes.empty() && locked.probe.state == "key_missing");
      else WXDT_CHECK(locked.bytes == png);
    }
  }
  auto file = make_v2(make_synthetic_jpeg(), 19, true, 8);
  WXDT_CHECK(decode_dat_image(file, profile, &key).bytes == make_synthetic_jpeg());
  ImageKey wrong_tail = key;
  wrong_tail.xor_byte ^= 1;
  WXDT_CHECK(decode_dat_image(file, profile, &wrong_tail).probe.state == "key_missing");
  write_le32(file.data() + 10, UINT32_MAX);
  WXDT_CHECK(decode_dat_image(file, profile, &key).probe.state == "decode_failed");
  write_le32(file.data() + 6, UINT32_MAX);
  WXDT_CHECK(decode_dat_image(file).probe.state == "key_missing");
  WXDT_CHECK(decode_dat_image(file, profile, &key).bytes.empty());
}

void test_image_key_env() {
  TempDir temp("wxdt_env_");
  const auto dir = temp.path() / "keys";
  KeyStore keys(dir);
  ScopedEnv wxkit("WXKIT_IMAGE_AES_KEY", image_hex), wxdt("WXDT_IMAGE_AES_KEY", "");
  WXDT_CHECK(bytes_to_hex(checked(keys.resolve_image_key(account))->aes) == image_hex);
  wxdt.set("priority12345678");
  WXDT_CHECK(checked(keys.resolve_image_key(account))->aes.front() == 'p');
  WXDT_CHECK(checked(keys.list_image_keys()).empty() && !fs::exists(dir));
  checked(keys.import_image_key(image_secret, ""));
  WXDT_CHECK(checked(keys.resolve_image_key(account))->aes.front() == 'T');
  checked(keys.import_image_key("isolated12345678", "default"));
  WXDT_CHECK(checked(keys.resolve_image_key("default"))->aes.front() == 'i');
  checked(keys.import_image_key("account123456789", account));
  WXDT_CHECK(checked(keys.resolve_image_key(account))->aes.front() == 'a');
  WXDT_CHECK(checked(keys.resolve_image_key("other"))->aes.front() == 'T');
}

void test_v2_sync_and_consumers() {
  ScopedEnv wxkit("WXKIT_IMAGE_AES_KEY", ""), wxdt("WXDT_IMAGE_AES_KEY", "");
  Fixture f;
  f.import_key();
  const auto dir = f.root / account / "msg/attach";
  const auto png = make_synthetic_png(137, 99, 128 * 1024);
  const auto jpeg = make_synthetic_jpeg();
  write_raw_file(dir / "photo.png", make_v2(png, 80 * 1024, true, 48 * 1024));
  write_raw_file(dir / "only_t.dat", make_v2(jpeg, 16, false, 0));
  f.publish(f.shard0, f.initial + f.insert +
      "(10,411,3,411,0,NULL,NULL,0,'<img path=\"msg/attach/photo.png\"/>',NULL),"
      "(11,412,3,412,0,NULL,NULL,0,'<img path=\"msg/attach/only.dat\"/>',NULL);", 3);
  f.sync(true);
  const auto uid = f.message(411).msg_uid;
  const auto thumb_uid = f.message(412).msg_uid;
  auto rows = [&](const std::string& msg) {
    return checked(checked(Store::open_readonly(f.store_path)).list_message_media(account, msg));
  };
  auto locked = rows(uid);
  WXDT_CHECK(locked.size() == 1 && locked.front().state == "key_missing");
  const auto mid = locked.front().media_id;
  const auto url = "/api/v1/media/" + mid;
  WatchOptions options;
  options.sync = {f.root, f.out, f.keys};
  Watcher watcher(options);
  std::atomic<bool> stopping{false};
  auto get = [&]() { return route(watcher, "GET", url, {}, stopping); };
  WXDT_CHECK(get().status == 409);
  auto cli = [&](std::vector<std::string> args, int expected = 0) {
    args.insert(args.end(), {"--keystore", path_to_utf8(f.keys), "--json"});
    auto result = run_wxdt_cli(args, f.base / "capture");
    WXDT_CHECK_MSG(result.exit_code == expected, result.output);
    WXDT_CHECK(result.output.find(image_secret) == std::string::npos);
    WXDT_CHECK(result.output.find(image_hex) == std::string::npos);
  };
  const auto key_file = f.base / "image_key.json";
  const std::string key_json = R"({"aes":"TestImageKey1234","xor":"0xA7"})";
  write_raw_file(key_file, {reinterpret_cast<const std::uint8_t*>(key_json.data()), key_json.size()});
  cli({"media", "key", "import", "--from-file", path_to_utf8(key_file)});
  // A mismatched account-specific key must not fall back to a matching default.
  KeyStore keys(f.keys);
  checked(keys.import_image_key("WrongKey12345678", account));
  WXDT_CHECK(f.sync().media.updated == 0);
  WXDT_CHECK(rows(uid).front().state == "key_missing");
  cli({"media", "key", "remove", "--account", account});
  auto cursor = checked(event_range(checked(Store::open_readonly(f.store_path)).db())).last;
  WXDT_CHECK(f.sync().media.updated == 3);
  auto photo = rows(uid).front();
  WXDT_CHECK(photo.state == "available" && photo.width == 137 && photo.height == 99);
  auto thumbs = rows(thumb_uid);
  WXDT_CHECK(thumbs.size() == 2 && thumbs[0].state == "thumbnail_only" && thumbs[1].state == "available");
  WXDT_CHECK(f.sync().media.updated == 0);
  auto events = checked(read_events(checked(Store::open_readonly(f.store_path)).db(), cursor));
  WXDT_CHECK(events.size() == 3);
  for (const auto& event : events) {
    WXDT_CHECK(event.type == "media.updated" && event.data.find(image_secret) == std::string::npos &&
               event.data.find(image_hex) == std::string::npos);
    const auto json = checked(parse_json(event.data));
    const auto* payload = json.get("payload");
    WXDT_CHECK(payload && payload->get("prev_state") && payload->get("state"));
    const auto& before = payload->get("prev_state")->as_string();
    const auto& after = payload->get("state")->as_string();
    WXDT_CHECK((before == "key_missing" && after == "available") ||
               (before == "missing" && after == "thumbnail_only"));
  }
  auto response = get();
  WXDT_CHECK(response.status == 200 && Bytes(response.body.begin(), response.body.end()) == png);
  auto range = route(watcher, "GET", url, {{"range", "bytes=81916-81924"}}, stopping);
  WXDT_CHECK(range.status == 206 &&
             Bytes(range.body.begin(), range.body.end()) == Bytes(png.begin() + 81916, png.begin() + 81925));
  const auto out = f.base / "extracted.png";
  auto extract = [&](int code) {
    cli({"media", "extract", mid, "--store-dir", path_to_utf8(f.out), "--out", path_to_utf8(out),
         "--force"}, code);
  };
  extract(0);
  WXDT_CHECK(checked(read_shared_file_all(out)) == png);
  auto html_path = f.base / "timeline.html";
  cli({"export", "--format", "html", "--embed-media", "--store-dir", path_to_utf8(f.out),
       "--out", path_to_utf8(html_path)});
  const auto bytes = checked(read_shared_file_all(html_path));
  const std::string html(bytes.begin(), bytes.end());
  WXDT_CHECK(html.find("data:image/png;base64," + base64_encode(png)) != std::string::npos);
  WXDT_CHECK(html.find("data:image/jpeg;base64," + base64_encode(jpeg)) != std::string::npos);
  WXDT_CHECK(html.find(image_secret) == std::string::npos && html.find(image_hex) == std::string::npos);
  WXDT_CHECK(!fs::exists(f.out / "media_cache" / photo.content_hash));
  cli({"media", "key", "remove", "--account", ":default"});
  WXDT_CHECK(get().status == 409);
  extract(3);
  WXDT_CHECK(f.sync().media.updated == 3 && rows(uid).front().state == "key_missing");
  WXDT_CHECK(f.sync().media.updated == 0);
  wxkit.set(image_hex);
  WXDT_CHECK(f.sync().media.updated == 2 && rows(thumb_uid).front().state == "thumbnail_only");
  WXDT_CHECK(rows(uid).front().state == "key_missing");
  wxdt.set("WrongKey12345678");
  WXDT_CHECK(f.sync().media.updated == 2 && rows(thumb_uid).back().state == "key_missing");
}

// --- Suite 1: p5_dat (.dat XOR round-trip, plaintext, corrupt/truncated, V4 AES, unknown) ---

void test_dat_decoders() {
  struct Case {
    const char* label;
    Bytes plain;
    const char* mime;
    std::int64_t w;
    std::int64_t h;
  };
  const std::vector<Case> formats = {
      {"jpeg", make_synthetic_jpeg(64, 48), "image/jpeg", 64, 48},
      {"png", make_synthetic_png(120, 80), "image/png", 120, 80},
      {"gif89a", make_synthetic_gif(false, 32, 16), "image/gif", 32, 16},
      {"gif87a", make_synthetic_gif(true, 24, 12), "image/gif", 24, 12},
      {"webp", make_synthetic_webp(200, 100), "image/webp", 200, 100},
      {"bmp", make_synthetic_bmp(40, 30), "image/bmp", 40, 30},
  };

  for (const auto& c : formats) {
    // 1) Plaintext passthrough (xor_key == 0x00)
    auto plain_res = decode_dat_image(c.plain);
    WXDT_CHECK_MSG(plain_res.probe.state == "available",
                   std::string(c.label) + ": " + plain_res.probe.detail);
    WXDT_CHECK(!plain_res.probe.needs_xor && plain_res.probe.xor_key == 0);
    WXDT_CHECK_EQ(plain_res.probe.mime, std::string(c.mime));
    WXDT_CHECK(plain_res.probe.width == c.w && plain_res.probe.height == c.h);
    WXDT_CHECK(plain_res.bytes == c.plain);

    // 2) Single-byte XOR round-trip across multiple keys
    for (std::uint8_t k : {std::uint8_t(0x5Au), std::uint8_t(0xA3u), std::uint8_t(0xFFu)}) {
      const Bytes xored = xor_encode(c.plain, k);
      auto dec = decode_dat_image(xored);
      WXDT_CHECK_MSG(dec.probe.state == "available",
                     std::string(c.label) + ": " + dec.probe.detail);
      WXDT_CHECK(dec.probe.needs_xor && dec.probe.xor_key == k);
      WXDT_CHECK_EQ(dec.probe.mime, std::string(c.mime));
      WXDT_CHECK(dec.probe.width == c.w && dec.probe.height == c.h);
      WXDT_CHECK(dec.bytes == c.plain);

      // 3) Explicit wrong XOR key -> decode_failed
      auto wrong = decode_dat_image_with_xor(xored, static_cast<std::uint8_t>(k ^ 0x11u));
      WXDT_CHECK_EQ(wrong.probe.state, std::string("decode_failed"));
      WXDT_CHECK(wrong.bytes.empty());

      // 4) Corrupted body XOR (header uses k, tail/body uses different XOR) -> decode_failed
      Bytes mixed = xored;
      for (std::size_t i = mixed.size() / 2; i < mixed.size(); ++i) {
        mixed[i] ^= 0x3Cu;
      }
      auto mixed_dec = decode_dat_image(mixed);
      WXDT_CHECK_EQ(mixed_dec.probe.state, std::string("decode_failed"));

      // 5) Truncated .dat -> decode_failed
      const Bytes truncated(xored.begin(),
                            xored.begin() + static_cast<std::ptrdiff_t>(xored.size() - 3));
      auto trunc_dec = decode_dat_image(truncated);
      WXDT_CHECK_EQ(trunc_dec.probe.state, std::string("decode_failed"));
    }
  }

  // 6) Empty buffer -> decode_failed
  WXDT_CHECK_EQ(decode_dat_image({}).probe.state, std::string("decode_failed"));

  // 7) Encrypted containers without a key stay locked.
  for (const char* ver : {"2", "3", "4"}) {
    Bytes v4 = {0x07u, 0x08u, 'V', static_cast<std::uint8_t>(ver[0]), 0x08u, 0x07u};
    v4.resize(64, 0x9Eu);
    auto res = decode_dat_image(v4);
    WXDT_CHECK_EQ(res.probe.state, std::string("key_missing"));
    WXDT_CHECK(res.bytes.empty());
  }

  // 8) Unknown / unsupported binary formats -> unsupported
  for (const Bytes& unk : std::vector<Bytes>{
           {'w', 'x', 'g', 'f', 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u},
           {0xDEu, 0xADu, 0xBEu, 0xEFu, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u},
           {'U', 'N', 'K', 'N', 'O', 'W', 'N', '_', 'B', 'L', 'O', 'B'}}) {
    auto res = decode_dat_image(unk);
    WXDT_CHECK_EQ(res.probe.state, std::string("unsupported"));
    WXDT_CHECK(res.bytes.empty());
  }
}

void test_v1_images() {
  for (const auto& image : {make_synthetic_jpeg(), make_synthetic_png(), make_synthetic_gif(),
                            make_synthetic_webp(), make_synthetic_bmp(), make_synthetic_png(8, 9, 7)}) {
    const auto expected = decode_dat_image(image).probe;
    for (std::size_t prefix = 1; prefix <= image.size(); ++prefix) {
      for (bool padding : {true, false}) {
        if (!padding && prefix % 16 != 0) continue;
        const auto file = make_v1(image, prefix, padding);
        const auto decoded = decode_dat_image(file);
        WXDT_CHECK(decoded.probe.state == "available" && decoded.bytes == image);
        WXDT_CHECK(decoded.probe.mime == expected.mime && decoded.probe.width == expected.width &&
                   decoded.probe.height == expected.height && decoded.probe.detail.empty());
      }
    }
  }

  auto image = make_synthetic_png();
  auto valid = make_v1(image, 19);
  WXDT_CHECK(valid.size() >= 14);  // Header length fields occupy bytes 6 through 13.
  auto failed = [](const Bytes& data) {
    auto decoded = decode_dat_image(data);
    WXDT_CHECK(decoded.probe.state == "decode_failed" && decoded.bytes.empty());
    WXDT_CHECK(decoded.probe.detail.find(v1_fixture_key) == std::string::npos);
  };
  for (std::size_t n = 6; n < valid.size(); ++n) failed(Bytes(valid.data(), valid.data() + n));
  for (auto value : {0u, 1024u * 1024u + 1u, 0xfffffff1u, 0xffffffffu}) {
    auto bad = valid;
    write_le32(bad.data() + 6, value);
    failed(bad);
  }
  auto bad = valid;
  write_le32(bad.data() + 10, 0xffffffffu);
  failed(bad);
  bad = valid;
  write_le32(bad.data() + 6, 18);  // Expected padding length disagrees with the plaintext.
  failed(bad);
  image[0] = 0;
  failed(make_v1(image, 16));
  image = make_synthetic_png();
  image[image.size() - 8] ^= 1;
  failed(make_v1(image, 16, false));
  WXDT_CHECK(inspect_dat_image(valid, {}, UINT64_MAX).state == "decode_failed");

  write_le32(valid.data() + 10, 12);
  for (auto i = valid.size() - 12; i < valid.size(); ++i) valid[i] ^= 0x5au;
  const auto locked = decode_dat_image(valid);
  WXDT_CHECK(locked.probe.state == "key_missing" && locked.bytes.empty());
}

// --- Suite 2: p5_formats (SILK/AMR recognition, no-ffmpeg fallback, MP4 boxes & malformed) ---

void test_voice_and_mp4() {
  // 1) SILK & AMR header detection
  {
    const std::string silk_std = "#!SILK_V3\x02\x00synthetic";
    auto p1 = probe_voice_header({reinterpret_cast<const std::uint8_t*>(silk_std.data()), silk_std.size()});
    WXDT_CHECK(p1.recognized && p1.is_silk && !p1.has_wechat_stx_prefix && p1.mime == "audio/silk");

    const std::string silk_wx("\x02#!SILK_V3\x02\x00synthetic", 21);
    auto p2 = probe_voice_header({reinterpret_cast<const std::uint8_t*>(silk_wx.data()), silk_wx.size()});
    WXDT_CHECK(p2.recognized && p2.is_silk && p2.has_wechat_stx_prefix && p2.mime == "audio/silk");

    const std::string amr_nb = "#!AMR\n\x3c\x00\x01\x02";
    auto p3 = probe_voice_header({reinterpret_cast<const std::uint8_t*>(amr_nb.data()), amr_nb.size()});
    WXDT_CHECK(p3.recognized && p3.is_amr && p3.mime == "audio/amr");

    const std::string amr_wb = "#!AMR-WB\n\x3c\x00\x01";
    auto p4 = probe_voice_header({reinterpret_cast<const std::uint8_t*>(amr_wb.data()), amr_wb.size()});
    WXDT_CHECK(p4.recognized && p4.is_amr && p4.mime == "audio/amr");

    const std::string junk = "NOT_AUDIO_DATA";
    auto p5 = probe_voice_header({reinterpret_cast<const std::uint8_t*>(junk.data()), junk.size()});
    WXDT_CHECK(!p5.recognized);
  }

  // 2) Simulated missing ffmpeg degradation & optional real ffmpeg transcoding
  TempDir tmp("wxdt_p5_fmt_");
  const fs::path wav_in = tmp.path() / "sample.wav";
  write_raw_file(wav_in, make_synthetic_wav_pcm(8000, 400));
  {
    ScopedEnv disable_ff("WXDT_DISABLE_FFMPEG", "1");
    WXDT_CHECK(!is_ffmpeg_available());
    auto degraded_ogg = transcode_voice_ffmpeg(wav_in, VoiceTranscodeFormat::OggOpus, tmp.path());
    WXDT_CHECK(!degraded_ogg.ok() && degraded_ogg.error().code == ErrorCode::UnsupportedFormat);
    auto degraded_wav = transcode_voice_ffmpeg(wav_in, VoiceTranscodeFormat::Wav, tmp.path());
    WXDT_CHECK(!degraded_wav.ok() && degraded_wav.error().code == ErrorCode::UnsupportedFormat);
  }
  {
    ScopedEnv bad_ff("WXDT_FFMPEG_PATH", "/nonexistent_wxdt_dir/no_such_ffmpeg");
    WXDT_CHECK(!is_ffmpeg_available());
    auto degraded = transcode_voice_ffmpeg(wav_in, VoiceTranscodeFormat::Wav, tmp.path());
    WXDT_CHECK(!degraded.ok());
  }
  if (is_ffmpeg_available()) {
    auto ogg_res = transcode_voice_ffmpeg(wav_in, VoiceTranscodeFormat::OggOpus, tmp.path());
    WXDT_CHECK_MSG(ogg_res.ok(), ogg_res.error().message);
    WXDT_CHECK(ogg_res.value().size() >= 4 &&
               std::memcmp(ogg_res.value().data(), "OggS", 4) == 0);

    auto wav_res = transcode_voice_ffmpeg(wav_in, VoiceTranscodeFormat::Wav, tmp.path());
    WXDT_CHECK_MSG(wav_res.ok(), wav_res.error().message);
    WXDT_CHECK(wav_res.value().size() >= 12 &&
               std::memcmp(wav_res.value().data(), "RIFF", 4) == 0 &&
               std::memcmp(wav_res.value().data() + 8, "WAVE", 4) == 0);
  }

  // 3) MP4 box parsing (in-memory & trailing-moov hopping on disk)
  {
    const Bytes mp4 = make_synthetic_mp4(1000, 12500, 1920, 1080);
    const Mp4ProbeResult parsed = parse_mp4_boxes(mp4);
    WXDT_CHECK(parsed.is_mp4 && parsed.mime == "video/mp4");
    WXDT_CHECK(parsed.duration_ms == 12500);
    WXDT_CHECK(parsed.width == 1920 && parsed.height == 1080);

    // Non-faststart MP4 with 128 KiB mdat before moov (exceeds 64 KiB head window!)
    const Bytes trailing_moov_mp4 = make_synthetic_mp4(600, 9300, 720, 1280, 130 * 1024);
    const fs::path mp4_file = tmp.path() / "trailing_moov.mp4";
    write_raw_file(mp4_file, trailing_moov_mp4);
    const Mp4ProbeResult hopped = probe_mp4_file(mp4_file, trailing_moov_mp4.size());
    WXDT_CHECK(hopped.is_mp4 && hopped.duration_ms == 15500);
    WXDT_CHECK(hopped.width == 720 && hopped.height == 1280);
  }

  // 4) Malformed / adversarial MP4 boxes must never crash or read out of bounds
  {
    // Box size < 8 (size = 3)
    const Bytes bad_small = {0, 0, 0, 3, 'f', 't', 'y', 'p', 0, 0, 0, 0};
    WXDT_CHECK(!parse_mp4_boxes(bad_small).is_mp4);

    // Box size = 0xFFFFFFFF exceeding buffer
    const Bytes bad_huge = {
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 'm', 'o', 'o', 'v',
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 'm', 'v', 'h', 'd', 0, 0, 0};
    const auto p_huge = parse_mp4_boxes(bad_huge);
    WXDT_CHECK(p_huge.is_mp4 && !p_huge.duration_ms.has_value());

    // 64-bit largesize overflow (size == 1, largesize == UINT64_MAX) and largesize < 16
    const Bytes bad_large64 = {
        0, 0, 0, 1, 'm', 'o', 'o', 'v',
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    (void)parse_mp4_boxes(bad_large64);

    const Bytes bad_large_small = {
        0, 0, 0, 1, 'f', 't', 'y', 'p', 0, 0, 0, 0, 0, 0, 0, 8};
    WXDT_CHECK(!parse_mp4_boxes(bad_large_small).is_mp4);

    // mvhd with timescale == 0 (must not divide by zero!)
    const Bytes zero_ts = make_synthetic_mp4(0, 5000, 320, 240);
    const auto p_zero = parse_mp4_boxes(zero_ts);
    WXDT_CHECK(p_zero.is_mp4 && !p_zero.duration_ms.has_value() && p_zero.width == 320);

    // Deeply nested moov bomb (20 levels)
    Bytes nested = {0, 0, 0, 8, 'm', 'v', 'h', 'd'};
    for (int d = 0; d < 20; ++d) {
      Bytes wrap;
      append_mp4_box(wrap, "moov", nested);
      nested = std::move(wrap);
    }
    (void)parse_mp4_boxes(nested);
  }
}

// --- Suite 3: p5_state (Path traversal, symlink escape, state machine & media.updated events) ---

void test_packed_image_variants() {
  Fixture f;
  const auto root = f.root / account;
  const std::string hash = "abcdef0123456789abcdef0123456789";
  const std::string cdn = "99999999999999999999999999999999";
  const std::string dir = "msg/attach/" + checked(compute_md5_hex(room)) + "/2023-11/Img/";
  const std::string base = dir + hash;
  const auto image = make_synthetic_jpeg();
  write_raw_file(root / (base + ".dat"), image);
  write_raw_file(root / (base + "_t.dat"), image);
  write_raw_file(root / (base + "_h.dat"), image);
  write_raw_file(root / ("msg/attach/" + hash + ".dat"), image);
  write_raw_file(root / (dir + cdn + ".dat"), image);
  write_raw_file(root / "FileStorage/Image/nested/legacy.dat", image);

  const std::string shard = "message/biz_message_12.db";
  f.publish(shard, f.schema + f.insert +
      "(1,401,3,1700000000,0,NULL,NULL,0,'<img md5=\"" + cdn + "\"/>',NULL),"
      "(2,402,3,1700000000,0,NULL,NULL,0,'<img md5=\"" + cdn + "\"/>',NULL),"
      "(3,403,3,1700000000,0,NULL,NULL,0,'<img filename=\"legacy.dat\"/>',NULL);"
      "ALTER TABLE " + f.table + " ADD COLUMN extra_buf BLOB;"
      "ALTER TABLE " + f.table + " ADD COLUMN packed_info_data BLOB;"
      "UPDATE " + f.table + " SET extra_buf=CAST('" + cdn + "' AS BLOB),"
      "packed_info_data=CAST(X'0A20'||'00000000000000000000000000000000'||X'00FF20'||"
      "'ABCDEF0123456789ABCDEF0123456789'||X'00' AS BLOB) WHERE server_id=401;"
      "UPDATE " + f.table + " SET packed_info_data=CAST('" + cdn + "0' AS BLOB) WHERE server_id=402;", 5);
  f.import_key();
  f.sync(true);
  WXDT_CHECK(f.message(401).source_shard == shard && f.message(401).shard_order == 12);
  auto media = [&](int id) {
    auto store = checked(Store::open_readonly(f.store_path));
    return checked(store.list_message_media(account, compute_msg_uid_by_server_id(account, room, id)));
  };
  auto rows = media(401);
  WXDT_CHECK(rows.size() == 3);
  for (const auto& row : rows) {
    WXDT_CHECK(row.state == "available");
    WXDT_CHECK(row.local_path == base + (row.variant == "original" ? ".dat" :
                                        row.variant == "thumbnail" ? "_t.dat" : "_h.dat"));
  }
  WXDT_CHECK(media(402).front().state == "missing");
  WXDT_CHECK(media(403).front().local_path == "FileStorage/Image/nested/legacy.dat");
  const auto hd = compute_media_id(account, f.message(401).msg_uid, "image", "hd");
  auto cli = run_wxdt_cli({"media","list","--variant","hd","--store-dir",path_to_utf8(f.out),
                           "--json"}, f.base / "capture");
  WXDT_CHECK(cli.exit_code == 0 && cli.output.find(hd) != std::string::npos);

  WXDT_CHECK(fs::remove(root / (base + "_h.dat")));
  f.sync();
  auto hd_state = [&] {
    for (const auto& row : media(401)) if (row.media_id == hd) return row.state;
    return std::string{};
  };
  WXDT_CHECK(hd_state() == "missing");
  write_raw_file(root / (base + "_h.dat"), image);
  f.sync();
  WXDT_CHECK(hd_state() == "available");

  // HD alone retains its own ID. Neither the colliding basename in the
  // fallback directory nor the HD file can masquerade as the original.
  WXDT_CHECK(fs::remove(root / (base + ".dat")));
  WXDT_CHECK(fs::remove(root / (base + "_t.dat")));
  f.sync(true);
  WXDT_CHECK(media(401).front().state == "missing" && hd_state() == "available");
}

void test_v1_legacy_refresh() {
  Fixture f;
  f.import_key();
  const auto root = f.root / account;
  const auto large = make_synthetic_png(128, 128, 128 * 1024);
  const auto file = make_v1(large, 80 * 1024);
  write_raw_file(root / "msg/attach/photo.png", file);
  write_raw_file(root / "msg/attach/only_t.dat", make_v1(make_synthetic_jpeg(), 27));
  f.publish(f.shard0, f.initial + f.insert +
      "(10,411,3,411,0,NULL,NULL,0,'<img path=\"msg/attach/photo.png\"/>',NULL),"
      "(11,412,3,412,0,NULL,NULL,0,'<img path=\"msg/attach/only.dat\"/>',NULL);", 3);
  f.sync(true);
  std::int64_t cursor = 0;
  {
    // Simulate the previous decoder's index, preserving file stats and hashes.
    auto store = checked(Store::open_readwrite(f.store_path));
    WXDT_CHECK(store.db().exec(R"SQL(
      UPDATE media SET state='key_missing', mime='', width=NULL, height=NULL,
        ref_json='{"kind":"image","orig_paths":["msg/attach/photo.png"]}'
        WHERE local_path='msg/attach/photo.png';
      UPDATE media SET state='key_missing', mime='', width=NULL, height=NULL,
        ref_json='{"kind":"image","orig_paths":["msg/attach/only.dat"]}'
        WHERE local_path='msg/attach/only_t.dat';
      UPDATE media SET state='missing' WHERE state='thumbnail_only';
    )SQL"));
    cursor = checked(event_range(store.db())).last;
  }
  WXDT_CHECK(f.sync().media.updated == 3);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    const auto rows = checked(store.list_message_media(account, f.message(411).msg_uid));
    WXDT_CHECK(rows.size() == 1 && rows[0].state == "available" && rows[0].width == 128);
    WXDT_CHECK(rows[0].size == static_cast<std::int64_t>(file.size()));
    const auto materialized = checked(materialize_media_for_read(rows[0], root));
    WXDT_CHECK(materialized.memory_bytes == large && materialized.backing_file.empty());
    const auto thumbs = checked(store.list_message_media(account, f.message(412).msg_uid));
    WXDT_CHECK(thumbs.size() == 2 && thumbs[0].state == "thumbnail_only" &&
               thumbs[1].state == "available");
    const auto events = checked(read_events(store.db(), cursor));
    WXDT_CHECK(events.size() == 3);
    for (const auto& event : events) {
      WXDT_CHECK(event.type == "media.updated" && event.data.find(v1_fixture_key) == std::string::npos);
      auto json = checked(parse_json(event.data));
      const auto* payload = json.get("payload");
      WXDT_CHECK(payload && payload->get("prev_state") && payload->get("state"));
      const auto prior = payload->get("prev_state")->as_string();
      const auto next = payload->get("state")->as_string();
      WXDT_CHECK((prior == "key_missing" && next == "available") ||
                 (prior == "missing" && next == "thumbnail_only"));
    }
    cursor = events.back().cursor;
  }
  WXDT_CHECK(f.sync().media.updated == 0);
  auto store = checked(Store::open_readonly(f.store_path));
  WXDT_CHECK(checked(read_events(store.db(), cursor)).empty());
}

void test_state_machine_and_path_security() {
  Fixture f;
  f.import_key();
  const fs::path acct_root = f.root / account;
  const fs::path outside_secret = f.base / "outside_secret.png";
  const Bytes secret_png = make_synthetic_png(16, 16);
  write_raw_file(outside_secret, secret_png);

  // 1) Direct unit tests for lexical path traversal & symlink escape rejection
  for (const char* bad_ref : {
           "../outside_secret.png",
           "msg/attach/../../../outside_secret.png",
           "..\\outside_secret.png",
           "/etc/passwd",
           "\\Windows\\System32\\drivers\\etc\\hosts",
           "C:\\secret.png",
           "msg/attach/pic.dat:$DATA",
           "msg/attach/CON.dat",
           ""}) {
    auto r = resolve_account_media_path(acct_root, bad_ref);
    WXDT_CHECK_MSG(!r.ok(), bad_ref);
  }

  std::error_code ec;
  fs::create_directories(acct_root / "msg" / "attach", ec);
#ifndef _WIN32
  const fs::path escape_file_link = acct_root / "msg" / "attach" / "escape_link.png";
  const fs::path escape_dir_link = acct_root / "msg" / "attach" / "escape_dir";
  const fs::path dangling_escape_link = acct_root / "msg" / "attach" / "dangling_escape.png";
  fs::create_symlink(outside_secret, escape_file_link, ec);
  WXDT_CHECK(!ec);
  fs::create_directory_symlink(f.base, escape_dir_link, ec);
  WXDT_CHECK(!ec);
  fs::create_symlink(f.base / "does_not_exist_outside.png", dangling_escape_link, ec);
  WXDT_CHECK(!ec);

  auto sym1 = resolve_account_media_path(acct_root, "msg/attach/escape_link.png");
  WXDT_CHECK(!sym1.ok() && sym1.error().code == ErrorCode::PermissionDenied);
  auto sym2 = resolve_account_media_path(acct_root, "msg/attach/escape_dir/outside_secret.png");
  WXDT_CHECK(!sym2.ok() && sym2.error().code == ErrorCode::PermissionDenied);
  auto sym3 = resolve_account_media_path(acct_root, "msg/attach/dangling_escape.png");
  WXDT_CHECK(!sym3.ok() && sym3.error().code == ErrorCode::PermissionDenied);
#endif

  // 2) State machine transitions across syncs + media.updated event generation:
  //    - server_id 201: missing -> thumbnail_only -> available -> thumbnail_only -> missing
  //    - server_id 202: missing -> available -> missing
  //    - server_id 203: "../outside_secret.png" traversal attempt -> stays missing, local_path==""
  //    - server_id 204: symlink escape attempt -> stays missing, local_path==""
  f.initial += f.insert +
      "(10,201,3,201,0,NULL,NULL,0,'<msg><img path=\"msg/attach/staged.dat\"/></msg>',NULL),"
      "(11,202,3,202,0,NULL,NULL,0,'<msg><img md5=\"aabbccddeeff00112233445566778899\"/></msg>',NULL),"
      "(12,203,3,203,0,NULL,NULL,0,'<msg><img path=\"../outside_secret.png\"/></msg>',NULL),"
      "(13,204,3,204,0,NULL,NULL,0,'<msg><img path=\"msg/attach/escape_link.png\"/></msg>',NULL);";
  // The XML digest alone must never locate a local file.
  f.initial += "ALTER TABLE " + f.table + " ADD COLUMN packed_info_data BLOB;"
               "UPDATE " + f.table + " SET packed_info_data=CAST('aabbccddeeff00112233445566778899'"
               " AS BLOB) WHERE server_id=202;";
  f.publish(f.shard0, f.initial, 3);

  // Sync 1: no valid media files on disk yet -> all 4 are `missing`
  f.sync(true);
  const std::string uid_201 = compute_msg_uid_by_server_id(account, room, 201);
  const std::string uid_202 = compute_msg_uid_by_server_id(account, room, 202);
  const std::string uid_203 = compute_msg_uid_by_server_id(account, room, 203);
  const std::string uid_204 = compute_msg_uid_by_server_id(account, room, 204);

  std::int64_t cursor_mark = 0;
  {
    auto store = checked(Store::open_readonly(f.store_path));
    for (const auto& uid : {uid_201, uid_202, uid_203, uid_204}) {
      auto rows = checked(store.list_message_media(account, uid));
      WXDT_CHECK(rows.size() == 1);
      WXDT_CHECK_EQ(rows[0].state, std::string("missing"));
      WXDT_CHECK(rows[0].local_path.empty());
    }
    cursor_mark = checked(event_range(store.db())).last;
  }

  // Sync 2 (incremental): thumbnail appears for 201, and full image appears for 202!
  const Bytes thumb_png = xor_encode(make_synthetic_png(32, 32), 0x4Bu);
  const Bytes full_jpg = xor_encode(make_synthetic_jpeg(160, 120), 0x7Eu);
  write_raw_file(acct_root / "msg" / "attach" / "staged_t.dat", thumb_png);
  write_raw_file(acct_root / "msg" / "attach" / "sub" / "aabbccddeeff00112233445566778899.dat", full_jpg);

  f.sync(false);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    auto m201 = checked(store.list_message_media(account, uid_201));
    WXDT_CHECK(m201.size() == 2);
    WXDT_CHECK(m201[0].variant == "original" && m201[0].state == "thumbnail_only");
    WXDT_CHECK(m201[1].variant == "thumbnail" && m201[1].state == "available" &&
               m201[1].mime == "image/png" && m201[1].width == 32 && m201[1].height == 32);

    auto m202 = checked(store.list_message_media(account, uid_202));
    WXDT_CHECK(m202.size() == 1);
    WXDT_CHECK(m202[0].state == "available" && m202[0].mime == "image/jpeg" &&
               m202[0].width == 160 && m202[0].height == 120);

    auto evts = checked(read_events(store.db(), cursor_mark));
    WXDT_CHECK(evts.size() == 3);
    for (const auto& ev : evts) {
      WXDT_CHECK_EQ(ev.type, std::string("media.updated"));
    }
    cursor_mark = evts.back().cursor;
  }

  // Idempotent Sync 2b (no changes on disk) -> zero new events!
  f.sync(false);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    WXDT_CHECK_EQ(checked(event_range(store.db())).last, cursor_mark);
  }

  // Sync 3 (incremental): original appears for 201 (`thumbnail_only -> available`),
  // and 202's file disappears (`available -> missing`)!
  write_raw_file(acct_root / "msg" / "attach" / "staged.dat", full_jpg);
  fs::remove(acct_root / "msg" / "attach" / "sub" / "aabbccddeeff00112233445566778899.dat", ec);

  f.sync(false);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    auto m201 = checked(store.list_message_media(account, uid_201));
    WXDT_CHECK(m201.size() == 2 && m201[0].state == "available" && m201[0].mime == "image/jpeg");

    auto m202 = checked(store.list_message_media(account, uid_202));
    WXDT_CHECK(m202.size() == 1 && m202[0].state == "missing" && m202[0].local_path.empty());

    auto evts = checked(read_events(store.db(), cursor_mark));
    WXDT_CHECK(evts.size() == 2);
    bool saw_to_avail = false;
    bool saw_to_missing = false;
    for (const auto& ev : evts) {
      WXDT_CHECK_EQ(ev.type, std::string("media.updated"));
      const auto data = checked(parse_json(ev.data));
      const auto* pl = data.get("payload");
      WXDT_CHECK(pl && pl->is_object());
      const std::string prev = pl->get("prev_state")->as_string();
      const std::string cur = pl->get("state")->as_string();
      if (prev == "thumbnail_only" && cur == "available") saw_to_avail = true;
      if (prev == "available" && cur == "missing") saw_to_missing = true;
    }
    WXDT_CHECK(saw_to_avail && saw_to_missing);
    cursor_mark = evts.back().cursor;
  }

  // A full rescan must find both siblings even without a previously cached thumbnail path.
  f.sync(true);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    const auto rows = checked(store.list_message_media(account, uid_201));
    WXDT_CHECK(rows.size() == 2 && rows[0].state == "available" &&
               rows[1].state == "available" && rows[1].local_path == "msg/attach/staged_t.dat");
    WXDT_CHECK(checked(read_events(store.db(), cursor_mark)).empty());
  }

  // Losing the original leaves the thumbnail usable. Losing both marks both missing.
  WXDT_CHECK(fs::remove(acct_root / "msg" / "attach" / "staged.dat"));
  f.sync(false);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    const auto rows = checked(store.list_message_media(account, uid_201));
    WXDT_CHECK(rows.size() == 2 && rows[0].state == "thumbnail_only" && rows[1].state == "available");
  }
  WXDT_CHECK(fs::remove(acct_root / "msg" / "attach" / "staged_t.dat"));
  f.sync(false);
  {
    auto store = checked(Store::open_readonly(f.store_path));
    const auto rows = checked(store.list_message_media(account, uid_201));
    WXDT_CHECK(rows.size() == 2 && rows[0].state == "missing" && rows[1].state == "missing");
    const auto events = checked(read_events(store.db(), cursor_mark));
    WXDT_CHECK(events.size() == 3);
    for (const auto& event : events) WXDT_CHECK_EQ(event.type, std::string("media.updated"));
  }
}

// --- Suite 4: p5_rest (GET/HEAD /api/v1/media/{id}: 200, Range/206/416, ETag/304, 401, 404/409) ---

#ifdef _WIN32
using RawSocket = SOCKET;
constexpr RawSocket kInvalidSock = INVALID_SOCKET;
void close_raw_sock(RawSocket s) { closesocket(s); }
#else
using RawSocket = int;
constexpr RawSocket kInvalidSock = -1;
void close_raw_sock(RawSocket s) { ::close(s); }
#endif

struct RawHttpResp {
  int status = 0;
  std::string raw_headers;
  std::map<std::string, std::string> headers;
  std::string body;
};

class MediaHttpClient {
 public:
  explicit MediaHttpClient(std::uint16_t port)
      : host_("127.0.0.1:" + std::to_string(port)) {
    fd_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    WXDT_CHECK(fd_ != kInvalidSock);
#ifdef _WIN32
    DWORD tv = 5000;
#else
    timeval tv{5, 0};
#endif
    for (int opt : {SO_RCVTIMEO, SO_SNDTIMEO}) {
      WXDT_CHECK(setsockopt(fd_, SOL_SOCKET, opt, reinterpret_cast<const char*>(&tv), sizeof(tv)) == 0);
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    WXDT_CHECK(::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  }

  ~MediaHttpClient() {
    if (fd_ != kInvalidSock) close_raw_sock(fd_);
  }

  RawHttpResp request(
      const std::string& method,
      const std::string& target,
      const std::string& bearer_token = {},
      const std::vector<std::pair<std::string, std::string>>& extra_headers = {}) {
    std::string req = method + " " + target + " HTTP/1.1\r\nHost: " + host_ + "\r\n";
    if (!bearer_token.empty()) {
      req += "Authorization: Bearer " + bearer_token + "\r\n";
    }
    for (const auto& [k, v] : extra_headers) {
      req += k + ": " + v + "\r\n";
    }
    req += "\r\n";
#ifdef _WIN32
    constexpr int flags = 0;
#else
    constexpr int flags = MSG_NOSIGNAL;
#endif
    WXDT_CHECK(::send(fd_, req.data(), static_cast<int>(req.size()), flags) ==
               static_cast<int>(req.size()));

    while (buf_.find("\r\n\r\n") == std::string::npos) {
      recv_more();
    }
    const std::size_t hdr_end = buf_.find("\r\n\r\n");
    RawHttpResp resp;
    resp.raw_headers = buf_.substr(0, hdr_end);
    buf_.erase(0, hdr_end + 4);

    std::istringstream iss(resp.raw_headers);
    std::string status_line;
    WXDT_CHECK(static_cast<bool>(std::getline(iss, status_line)));
    if (!status_line.empty() && status_line.back() == '\r') status_line.pop_back();
    WXDT_CHECK(status_line.size() >= 12 && status_line.substr(0, 9) == "HTTP/1.1 ");
    resp.status = std::stoi(status_line.substr(9, 3));

    std::string line;
    while (std::getline(iss, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      const auto sep = line.find(':');
      if (sep == std::string::npos) continue;
      std::string name = line.substr(0, sep);
      for (char& c : name) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
      }
      std::string val = line.substr(sep + 1);
      while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.erase(0, 1);
      resp.headers[name] = val;
    }

    if (method != "HEAD" && resp.status != 304 && resp.headers.count("content-length") > 0) {
      const std::size_t clen = static_cast<std::size_t>(std::stoull(resp.headers["content-length"]));
      while (buf_.size() < clen) {
        recv_more();
      }
      resp.body = buf_.substr(0, clen);
      buf_.erase(0, clen);
    }
    return resp;
  }

 private:
  void recv_more() {
    char tmp[8192];
    const auto n = ::recv(fd_, tmp, sizeof(tmp), 0);
    WXDT_CHECK(n > 0);
    buf_.append(tmp, static_cast<std::size_t>(n));
  }

  RawSocket fd_ = kInvalidSock;
  std::string host_;
  std::string buf_;
};

void test_rest_media_and_cli_export() {
  ScopedEnv disable_ff("WXDT_DISABLE_FFMPEG", "1");

  Fixture f;
  f.import_key();
  const fs::path acct_root = f.root / account;

  // Prepare synthetic media files across all categories & states:
  const Bytes orig_png = make_synthetic_png(96, 64, 32);
  const Bytes v1_png = make_synthetic_png(93, 59, 93);
  const Bytes v1_file = make_v1(v1_png, 32);
  WXDT_CHECK(v1_png.size() == 150 && v1_file.size() == 181);
  const Bytes large_png = make_synthetic_png(128, 128, 96 * 1024);
  const Bytes thumb_jpg = make_synthetic_jpeg(40, 30);
  // A V2 header must stay locked even if its payload would pass the V1 decoder.
  auto locked_v2 = v1_file;
  locked_v2[3] = '2';
  const Bytes broken_dat = {
      static_cast<std::uint8_t>(0x89u ^ 0x22u), static_cast<std::uint8_t>(0x50u ^ 0x22u),
      static_cast<std::uint8_t>(0x4Eu ^ 0x22u), static_cast<std::uint8_t>(0x47u ^ 0x22u),
      static_cast<std::uint8_t>(0x0Du ^ 0x22u), static_cast<std::uint8_t>(0x0Au ^ 0x22u),
      static_cast<std::uint8_t>(0x1Au ^ 0x22u), static_cast<std::uint8_t>(0x0Au ^ 0x22u),
      0x00u, 0x01u, 0x02u};  // Truncated XOR PNG
  const Bytes silk_voice = {'\x02', '#', '!', 'S', 'I', 'L', 'K', '_', 'V', '3', 0x11u, 0x22u};
  const Bytes mp4_video = make_synthetic_mp4(1000, 7500, 640, 360);

  write_raw_file(acct_root / "msg" / "attach" / "good_pic.dat", xor_encode(orig_png, 0x6Du));
  write_raw_file(acct_root / "msg" / "attach" / "v1.dat", v1_file);
  write_raw_file(acct_root / "msg" / "attach" / "big_pic.dat", xor_encode(large_png, 0x3Au));
  write_raw_file(acct_root / "msg" / "attach" / "thumbonly_t.dat", xor_encode(thumb_jpg, 0x19u));
  write_raw_file(acct_root / "msg" / "attach" / "locked_v2.dat", locked_v2);
  write_raw_file(acct_root / "msg" / "attach" / "broken.dat", broken_dat);
  write_raw_file(acct_root / "msg" / "voice" / "clip.silk", silk_voice);
  write_raw_file(acct_root / "msg" / "video" / "demo.mp4", mp4_video);

  f.initial += f.insert +
      "(20,301,3,301,0,NULL,NULL,0,'<msg><img path=\"msg/attach/good_pic.dat\"/></msg>',NULL),"
      "(21,302,3,302,0,NULL,NULL,0,'<msg><img path=\"msg/attach/big_pic.dat\"/></msg>',NULL),"
      "(22,303,3,303,0,NULL,NULL,0,'<msg><img path=\"msg/attach/thumbonly.dat\"/></msg>',NULL),"
      "(23,304,3,304,0,NULL,NULL,0,'<msg><img path=\"msg/attach/does_not_exist.dat\"/></msg>',NULL),"
      "(24,305,3,305,0,NULL,NULL,0,'<msg><img path=\"msg/attach/locked_v2.dat\"/></msg>',NULL),"
      "(25,306,3,306,0,NULL,NULL,0,'<msg><img path=\"msg/attach/broken.dat\"/></msg>',NULL),"
      "(26,307,34,307,0,NULL,NULL,0,'<msg><voicemsg voicelength=\"3800\" path=\"msg/voice/clip.silk\"/></msg>',NULL),"
      "(27,308,43,308,0,NULL,NULL,0,'<msg><videomsg path=\"msg/video/demo.mp4\"/></msg>',NULL),"
      "(28,309,3,309,0,NULL,NULL,0,'<msg><img path=\"msg/attach/v1.dat\"/></msg>',NULL);";
  f.publish(f.shard0, f.initial, 3);
  f.sync(true);

  auto get_mid = [&](int svr_id, const char* kind, const char* variant = "original") {
    return compute_media_id(account, compute_msg_uid_by_server_id(account, room, svr_id),
                            kind, variant);
  };
  const std::string mid_good = get_mid(301, "image");
  const std::string mid_big = get_mid(302, "image");
  const std::string mid_thumb_orig = get_mid(303, "image", "original");
  const std::string mid_thumb_var = get_mid(303, "image", "thumbnail");
  const std::string mid_missing = get_mid(304, "image");
  const std::string mid_locked = get_mid(305, "image");
  const std::string mid_broken = get_mid(306, "image");
  const std::string mid_voice = get_mid(307, "voice");
  const std::string mid_video = get_mid(308, "video");
  const std::string mid_v1 = get_mid(309, "image");
  auto clear_v1_cache = [&] {
    auto store = checked(Store::open_readonly(f.store_path));
    const auto row = checked(store.get_media_by_id(mid_v1));
    WXDT_CHECK(row && row->size == static_cast<std::int64_t>(v1_file.size()));
    WXDT_CHECK(fs::remove(f.out / "media_cache" / row->content_hash));
  };

  // --- Part A: REST /api/v1/media/{id} ---
  WatchOptions wopts;
  wopts.sync = {f.root, f.out, f.keys};
  wopts.poll = std::chrono::milliseconds(500);
  Watcher watcher(wopts);
  WXDT_CHECK(watcher.prepare());
  HttpOptions hopts;
  hopts.token_file = f.base / "serve.token";
  HttpServer server(watcher, hopts);
  const std::uint16_t port = checked(server.start());
  const auto tok_bytes = checked(read_shared_file_all(hopts.token_file));
  const std::string token(tok_bytes.begin(), tok_bytes.end() - 1);

  MediaHttpClient client(port);

  // 1) 401 Unauthorized (missing token, bad token, query token, HEAD without token)
  WXDT_CHECK_EQ(client.request("GET", "/api/v1/media/" + mid_good).status, 401);
  WXDT_CHECK_EQ(client.request("GET", "/api/v1/media/" + mid_good, std::string(64, '0')).status, 401);
  WXDT_CHECK_EQ(client.request("GET", "/api/v1/media/" + mid_good + "?token=" + token, token).status, 401);
  const auto head_401 = client.request("HEAD", "/api/v1/media/" + mid_good);
  WXDT_CHECK(head_401.status == 401 && head_401.body.empty());

  // 2) 200 OK full fetch on XOR .dat -> decoded PNG bytes + real image/png MIME + private cache
  const auto r200 = client.request("GET", "/api/v1/media/" + mid_good, token);
  WXDT_CHECK_EQ(r200.status, 200);
  WXDT_CHECK_EQ(r200.headers.at("content-type"), std::string("image/png"));
  WXDT_CHECK_EQ(r200.headers.at("accept-ranges"), std::string("bytes"));
  WXDT_CHECK_EQ(r200.headers.at("x-content-type-options"), std::string("nosniff"));
  WXDT_CHECK(r200.headers.count("etag") > 0 && !r200.headers.at("etag").empty());
  const std::string etag = r200.headers.at("etag");
  const Bytes served_png(r200.body.begin(), r200.body.end());
  WXDT_CHECK(served_png == orig_png);
  {
    const auto url = "/api/v1/media/" + mid_v1;
    const auto head = client.request("HEAD", url, token);
    WXDT_CHECK(head.status == 200 && head.headers.at("content-type") == "image/png");
    WXDT_CHECK(head.headers.at("content-length") == std::to_string(v1_png.size()));
    const auto body = client.request("GET", url, token);
    WXDT_CHECK(body.status == 200 && Bytes(body.body.begin(), body.body.end()) == v1_png);
    const auto part = client.request("GET", url, token, {{"Range", "bytes=28-35"}});
    WXDT_CHECK(part.status == 206 && Bytes(part.body.begin(), part.body.end()) ==
               Bytes(v1_png.begin() + 28, v1_png.begin() + 36));
    clear_v1_cache();  // Each consumer must work on a cold cache.
  }

  // Verify decoded cache file exists in <cache>/media_cache/<content_hash> with 0600 permissions!
  {
    auto store = checked(Store::open_readonly(f.store_path));
    auto rec = checked(store.get_media_by_id(mid_good));
    WXDT_CHECK(rec.has_value());
    const fs::path cached_path = f.out / "media_cache" / utf8_to_path(rec->content_hash);
    WXDT_CHECK(fs::exists(cached_path));
    WXDT_CHECK(verify_private_permissions(f.out / "media_cache", true).ok());
    WXDT_CHECK(verify_private_permissions(cached_path, false).ok());
  }

  // 3) ETag / If-None-Match -> 304 Not Modified (exact, weak W/, wildcard *)
  for (const std::string& inm : {etag, "W/" + etag, "\"other\", " + etag, std::string("*")}) {
    const auto r304 = client.request("GET", "/api/v1/media/" + mid_good, token,
                                     {{"If-None-Match", inm}});
    WXDT_CHECK_EQ(r304.status, 304);
    WXDT_CHECK(r304.body.empty());
    WXDT_CHECK_EQ(r304.headers.at("etag"), etag);
  }

  // 4) HEAD -> 200 OK with exact Content-Length, MIME, ETag, and zero body bytes
  const auto r_head = client.request("HEAD", "/api/v1/media/" + mid_good, token);
  WXDT_CHECK_EQ(r_head.status, 200);
  WXDT_CHECK(r_head.body.empty());
  WXDT_CHECK_EQ(r_head.headers.at("content-type"), std::string("image/png"));
  WXDT_CHECK_EQ(std::stoull(r_head.headers.at("content-length")), orig_png.size());
  WXDT_CHECK_EQ(r_head.headers.at("etag"), etag);

  // 5) Range requests (206 Partial Content: prefix, open-ended, suffix) & 416 Range Not Satisfiable
  {
    const auto p1 = client.request("GET", "/api/v1/media/" + mid_good, token,
                                   {{"Range", "bytes=0-7"}});
    WXDT_CHECK_EQ(p1.status, 206);
    WXDT_CHECK_EQ(p1.headers.at("content-range"),
                  "bytes 0-7/" + std::to_string(orig_png.size()));
    WXDT_CHECK(Bytes(p1.body.begin(), p1.body.end()) ==
               Bytes(orig_png.begin(), orig_png.begin() + 8));

    const auto p2 = client.request("GET", "/api/v1/media/" + mid_good, token,
                                   {{"Range", "bytes=10-"}});
    WXDT_CHECK_EQ(p2.status, 206);
    WXDT_CHECK(Bytes(p2.body.begin(), p2.body.end()) ==
               Bytes(orig_png.begin() + 10, orig_png.end()));

    const auto p3 = client.request("GET", "/api/v1/media/" + mid_good, token,
                                   {{"Range", "bytes=-12"}});
    WXDT_CHECK_EQ(p3.status, 206);
    WXDT_CHECK(Bytes(p3.body.begin(), p3.body.end()) ==
               Bytes(orig_png.end() - 12, orig_png.end()));

    for (const char* bad_rng : {"bytes=99999-100000", "bytes=20-10", "bytes=-0", "items=0-5"}) {
      const auto r416 = client.request("GET", "/api/v1/media/" + mid_good, token,
                                       {{"Range", bad_rng}});
      WXDT_CHECK_EQ(r416.status, 416);
      WXDT_CHECK_EQ(r416.headers.at("content-range"),
                    "bytes */" + std::to_string(orig_png.size()));
      const auto j416 = checked(parse_json(r416.body));
      WXDT_CHECK(j416.get("error") != nullptr);
    }
  }

  // 6) Non-available state codes & JSON payloads (no fake data!)
  {
    const auto r_notfound = client.request("GET", "/api/v1/media/nonexistent_id", token);
    WXDT_CHECK_EQ(r_notfound.status, 404);

    const auto r_miss = client.request("GET", "/api/v1/media/" + mid_missing, token);
    WXDT_CHECK_EQ(r_miss.status, 404);
    const auto j_miss = checked(parse_json(r_miss.body));
    WXDT_CHECK_EQ(j_miss.get("state")->as_string(), std::string("missing"));

    const auto r_thonly = client.request("GET", "/api/v1/media/" + mid_thumb_orig, token);
    WXDT_CHECK_EQ(r_thonly.status, 404);
    const auto j_thonly = checked(parse_json(r_thonly.body));
    WXDT_CHECK_EQ(j_thonly.get("state")->as_string(), std::string("thumbnail_only"));
    WXDT_CHECK_EQ(j_thonly.get("thumbnail_media_id")->as_string(), mid_thumb_var);

    // Fetching the thumbnail variant itself succeeds with 200 OK and image/jpeg!
    const auto r_th_ok = client.request("GET", "/api/v1/media/" + mid_thumb_var, token);
    WXDT_CHECK(r_th_ok.status == 200 && r_th_ok.headers.at("content-type") == "image/jpeg");
    WXDT_CHECK(Bytes(r_th_ok.body.begin(), r_th_ok.body.end()) == thumb_jpg);

    const auto r_lock = client.request("GET", "/api/v1/media/" + mid_locked, token);
    WXDT_CHECK_EQ(r_lock.status, 409);
    const auto j_lock = checked(parse_json(r_lock.body));
    WXDT_CHECK_EQ(j_lock.get("state")->as_string(), std::string("key_missing"));

    const auto r_brok = client.request("GET", "/api/v1/media/" + mid_broken, token);
    WXDT_CHECK_EQ(r_brok.status, 409);
    const auto j_brok = checked(parse_json(r_brok.body));
    WXDT_CHECK_EQ(j_brok.get("state")->as_string(), std::string("decode_failed"));

    const auto r_voice = client.request("GET", "/api/v1/media/" + mid_voice, token);
    WXDT_CHECK_EQ(r_voice.status, 409);
    const auto j_voice = checked(parse_json(r_voice.body));
    WXDT_CHECK_EQ(j_voice.get("state")->as_string(), std::string("unsupported"));

    const auto r_vid = client.request("GET", "/api/v1/media/" + mid_video, token);
    WXDT_CHECK(r_vid.status == 200 && r_vid.headers.at("content-type") == "video/mp4");
    WXDT_CHECK(Bytes(r_vid.body.begin(), r_vid.body.end()) == mp4_video);
  }

  // A same-size edit outside both probe windows must invalidate the decoded cache and ETag.
  {
    const auto url = "/api/v1/media/" + mid_big;
    const auto before = client.request("GET", url, token);
    WXDT_CHECK(before.status == 200 && Bytes(before.body.begin(), before.body.end()) == large_png);
    const auto path = acct_root / "msg" / "attach" / "big_pic.dat";
    const auto old_time = fs::last_write_time(path);
    Bytes edited = large_png;
    edited[80 * 1024] ^= 1;
    write_raw_file(path, xor_encode(edited, 0x3Au));
    fs::last_write_time(path, old_time + std::chrono::seconds(2));
    const auto sync = f.sync(false);
    WXDT_CHECK_EQ(sync.media.updated, 1u);
    const auto after = client.request("GET", url, token, {{"If-None-Match", before.headers.at("etag")}});
    WXDT_CHECK(after.status == 200 && after.headers.at("etag") != before.headers.at("etag"));
    WXDT_CHECK(Bytes(after.body.begin(), after.body.end()) == edited);
  }
  server.stop();

  // --- Part B: CLI `wxdt media list` & `wxdt media extract` ---
  {
    auto run_m = [&](std::vector<std::string> args, int expected_rc = 0) {
      args.insert(args.end(), {"--store-dir", path_to_utf8(f.out)});
      auto r = run_wxdt_cli(args, f.base / "cli_media.out");
      WXDT_CHECK_MSG(r.exit_code == expected_rc, r.output);
      WXDT_CHECK(r.output.find(v1_fixture_key) == std::string::npos);
      return r.output;
    };

    const auto all_json = checked(parse_json(run_m({"media", "list", "--conv", room, "--json"})));
    WXDT_CHECK(all_json.is_array() && all_json.as_array().size() == 10);

    const auto lock_json =
        checked(parse_json(run_m({"media", "list", "--state", "key_missing", "--json"})));
    WXDT_CHECK(lock_json.as_array().size() == 1 &&
               lock_json.as_array()[0].get("media_id")->as_string() == mid_locked);
    WXDT_CHECK(lock_json.as_array()[0].get("size")->as_int() ==
               static_cast<std::int64_t>(locked_v2.size()));

    run_m({"media", "list", "--state", "invalid_state"}, 2);

    const auto out_v1 = f.base / "v1.png";
    run_m({"media", "extract", mid_v1, "--out", path_to_utf8(out_v1), "--json"});
    WXDT_CHECK(checked(read_shared_file_all(out_v1)) == v1_png);
    clear_v1_cache();

    // Extract decoded XOR .dat -> 0600 PNG on disk
    const fs::path out_png = f.base / "extracted_good.png";
    const auto ext_out =
        checked(parse_json(run_m({"media", "extract", mid_good, "--out", path_to_utf8(out_png), "--json"})));
    WXDT_CHECK_EQ(ext_out.get("mime")->as_string(), std::string("image/png"));
    WXDT_CHECK(checked(read_shared_file_all(out_png)) == orig_png);
    WXDT_CHECK(verify_private_permissions(out_png, false).ok());
#ifndef _WIN32
    struct stat pst {};
    WXDT_CHECK(::stat(out_png.c_str(), &pst) == 0 && (pst.st_mode & 0777) == 0600);
#endif
    // Without --force -> fails with code 4; with --force -> succeeds!
    run_m({"media", "extract", mid_good, "--out", path_to_utf8(out_png)}, 4);
    run_m({"media", "extract", mid_good, "--out", path_to_utf8(out_png), "--force"}, 0);

    // Raw SILK voice remains extractable even when state == unsupported due to missing ffmpeg!
    const fs::path out_silk = f.base / "extracted_raw.silk";
    run_m({"media", "extract", mid_voice, "--out", path_to_utf8(out_silk)}, 0);
    WXDT_CHECK(checked(read_shared_file_all(out_silk)) == silk_voice);
    WXDT_CHECK(verify_private_permissions(out_silk, false).ok());
    // Requesting WAV transcode when ffmpeg is disabled fails cleanly
    run_m({"media", "extract", mid_voice, "--format", "wav",
           "--out", path_to_utf8(f.base / "fail.wav")}, 4);

    // Non-extractable image states fail cleanly with proper exit codes
    run_m({"media", "extract", mid_locked, "--out", path_to_utf8(f.base / "no1.bin")}, 3);
    run_m({"media", "extract", mid_missing, "--out", path_to_utf8(f.base / "no2.bin")}, 4);
    run_m({"media", "extract", mid_broken, "--out", path_to_utf8(f.base / "no3.bin")}, 5);
  }

  // --- Part C: Export Integration (NDJSON media array, HTML --embed-media & size cap, MD) ---
  {
    auto run_exp = [&](std::vector<std::string> args, int expected_rc = 0) {
      args.insert(args.end(), {"--store-dir", path_to_utf8(f.out), "--conv", room});
      auto r = run_wxdt_cli(args, f.base / "cli_exp.out");
      WXDT_CHECK_MSG(r.exit_code == expected_rc, r.output);
      return r.output;
    };

    // --embed-media on non-html rejected with exit code 2
    run_exp({"export", "--format", "ndjson", "--embed-media",
             "--out", path_to_utf8(f.base / "bad.ndjson")}, 2);

    // NDJSON carries real media array (id, kind, state, mime, size)
    const fs::path nd_out = f.base / "chat.ndjson";
    run_exp({"export", "--format", "ndjson", "--out", path_to_utf8(nd_out), "--json"});
    const auto nd_bytes = checked(read_shared_file_all(nd_out));
    std::istringstream nd_lines(std::string(nd_bytes.begin(), nd_bytes.end()));
    std::string line;
    std::map<std::string, J> by_id;
    while (std::getline(nd_lines, line)) {
      WXDT_CHECK(line.find(v1_fixture_key) == std::string::npos);
      auto row = checked(parse_json(line));
      const auto* ma = row.get("media");
      WXDT_CHECK(ma && ma->is_array());
      for (const auto& item : ma->as_array()) {
        WXDT_CHECK(item.get("id") && item.get("kind") && item.get("state") &&
                   item.get("mime") && item.get("size"));
        by_id[item.get("id")->as_string()] = item;
      }
    }
    WXDT_CHECK_EQ(by_id.at(mid_good).get("state")->as_string(), std::string("available"));
    WXDT_CHECK_EQ(by_id.at(mid_good).get("mime")->as_string(), std::string("image/png"));
    WXDT_CHECK(by_id.at(mid_good).get("size")->as_int() == static_cast<std::int64_t>(orig_png.size()));
    WXDT_CHECK_EQ(by_id.at(mid_missing).get("state")->as_string(), std::string("missing"));
    WXDT_CHECK_EQ(by_id.at(mid_locked).get("state")->as_string(), std::string("key_missing"));
    WXDT_CHECK_EQ(by_id.at(mid_broken).get("state")->as_string(), std::string("decode_failed"));
    WXDT_CHECK_EQ(by_id.at(mid_video).get("duration_ms")->as_int(), 7500);
    WXDT_CHECK_EQ(by_id.at(mid_video).get("width")->as_int(), 640);
    WXDT_CHECK_EQ(by_id.at(mid_voice).get("duration_ms")->as_int(), 3800);

    // HTML --embed-media with size cap (`orig_png` <= 150 bytes embeds as data:image/png;base64,
    // while `large_png` > 150 bytes degrades cleanly to `embed_skipped:size_limit` placeholder!)
    const fs::path html_out = f.base / "chat.html";
    run_exp({"export", "--format", "html", "--embed-media", "--max-embed-bytes", "150",
             "--out", path_to_utf8(html_out)});
    const auto html_bytes = checked(read_shared_file_all(html_out));
    const std::string html(html_bytes.begin(), html_bytes.end());
    const std::string expected_data_uri = "data:image/png;base64," + base64_encode(orig_png);
    WXDT_CHECK(html.find(expected_data_uri) != std::string::npos);
    const auto v1_uri = "data:image/png;base64," + base64_encode(v1_png);
    WXDT_CHECK(html.find(v1_uri) != std::string::npos);
    WXDT_CHECK(html.find(v1_fixture_key) == std::string::npos);
    const fs::path smaller = f.base / "smaller.html";
    run_exp({"export", "--format", "html", "--embed-media", "--max-embed-bytes", "149",
             "--out", path_to_utf8(smaller)});
    const auto small_bytes = checked(read_shared_file_all(smaller));
    const std::string small_html(small_bytes.begin(), small_bytes.end());
    WXDT_CHECK(small_html.find(v1_uri) == std::string::npos);
    WXDT_CHECK(small_html.find("embed_skipped:size_limit") != std::string::npos);
    WXDT_CHECK(html.find("embed_skipped:size_limit") != std::string::npos);
    WXDT_CHECK(html.find(mid_missing + " missing") != std::string::npos);
    WXDT_CHECK(html.find(mid_locked + " key_missing") != std::string::npos);
    WXDT_CHECK(html.find(mid_broken + " decode_failed") != std::string::npos);
    // thumbnail_only embeds its available 40x30 JPEG thumbnail when within limit!
    const std::string thumb_uri = "data:image/jpeg;base64," + base64_encode(thumb_jpg);
    WXDT_CHECK(html.find(thumb_uri) != std::string::npos);

    // Markdown carries real media states
    const fs::path md_out = f.base / "chat.md";
    run_exp({"export", "--format", "md", "--out", path_to_utf8(md_out)});
    const auto md_bytes = checked(read_shared_file_all(md_out));
    const std::string md(md_bytes.begin(), md_bytes.end());
    WXDT_CHECK(md.find(mid_good + " available") != std::string::npos);
    WXDT_CHECK(md.find(mid_locked + " key\\_missing") != std::string::npos);
    WXDT_CHECK(md.find(mid_missing + " missing") != std::string::npos);
  }
}

}  // namespace

void register_p5_tests() {
  register_test("image_keys", "v2_sync_events_rest_extract_html_remove", test_v2_sync_and_consumers);
  register_test("image_keys", "cli_formats_validation_and_permissions", test_image_key_cli);
  register_test("image_keys", "environment_and_account_priority", test_image_key_env);
  register_test("image_keys", "v2_padding_xor_and_bounds", test_v2_decoder);
  register_test("p5_dat", "v1_fixed_key_padding_and_bounds", test_v1_images);
  register_test("p5_state", "v1_legacy_refresh_and_events", test_v1_legacy_refresh);
  register_test("p5_dat", "xor_roundtrip_corrupt_aes_unknown", test_dat_decoders);
  register_test("p5_formats", "voice_silk_amr_ffmpeg_fallback_and_mp4_boxes", test_voice_and_mp4);
  register_test("p5_state", "packed_image_variants_and_biz_shard", test_packed_image_variants);
  register_test("p5_state", "path_traversal_symlink_escape_and_state_machine_events",
                test_state_machine_and_path_security);
  register_test("p5_media", "rest_range_etag_head_cli_and_export_embed",
                test_rest_media_and_cli_export);
}

}  // namespace wxdt::test
