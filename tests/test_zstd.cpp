#include "sync_fixture.h"
#include "core/search_index.h"
#include "core/zstd_api.h"

namespace wxdt::test {
namespace {

Bytes compress_frame(const std::string& text) {
  Bytes bytes(ZSTD_compressBound(text.size()));
  const auto size = ZSTD_compress(bytes.data(), bytes.size(), text.data(), text.size(), 1);
  WXDT_CHECK_MSG(!ZSTD_isError(size), ZSTD_getErrorName(size));
  bytes.resize(size);
  return bytes;
}

void test_limits() {
  RawMessageRow raw;
  raw.raw_type_code = 1;
  const DomainNormalizer small(SchemaProfile::wechat4_default(), 4);
  auto normalize = [&](const Bytes& bytes) {
    raw.content_bytes = bytes;
    return small.normalize_message(account, "", raw);
  };
  WXDT_CHECK(normalize({}).parse_status == "ok");
  const auto empty = normalize(compress_frame(""));
  WXDT_CHECK(empty.parse_status == "ok" && empty.content_text.empty());
  WXDT_CHECK(normalize(compress_frame("abcd")).content_text == "abcd");
  auto too_big = normalize(compress_frame("abcde"));
  WXDT_CHECK(too_big.parse_status == "decompress_failed" && too_big.content_text.empty());
  WXDT_CHECK(too_big.content_json.find("exceeds limit") != std::string::npos);

  // Frame without a content size, 1 KiB window, one final raw block of 5 bytes.
  const Bytes unknown{0x28,0xb5,0x2f,0xfd,0,0,0x29,0,0,'a','b','c','d','e'};
  WXDT_CHECK(ZSTD_getFrameContentSize(unknown.data(), unknown.size()) == ZSTD_CONTENTSIZE_UNKNOWN);
  const auto overflow = normalize(unknown);
  WXDT_CHECK(overflow.parse_status == "decompress_failed" && overflow.content_text.empty());
  WXDT_CHECK(DomainNormalizer().normalize_message(account, "", raw).content_text == "abcde");

  for (const auto& bytes : std::vector<Bytes>{{0x1f,0x8b}, {4,0x22,0x4d,0x18}, {0x50,0x2a,0x4d,0x18}}) {
    const auto other = normalize(bytes);
    WXDT_CHECK(other.parse_status == "compressed_unsupported" && other.content_text.empty());
  }
  raw.raw_type_code = 49;
  raw.content_bytes = compress_frame("<!DOCTYPE msg><appmsg/>");
  WXDT_CHECK(DomainNormalizer().normalize_message(account, "", raw).parse_status ==
             "xml_security_rejected");
}

std::string blob(const Bytes& data) {
  return "X'" + bytes_to_hex(data) + "'";
}

struct OutputLimit {
  const char* name = "WXDT_MAX_DECOMPRESSED_BYTES";
  std::string saved = get_env_utf8(name);
  ~OutputLimit() { set(saved.c_str()); }
  void set(const char* value) const {
#ifdef _WIN32
    _putenv_s(name, value);
#else
    if (*value) setenv(name, value, 1);
    else unsetenv(name);
#endif
  }
};

void test_sync_search_export() {
  OutputLimit limit;
  limit.set("");
  Fixture f;
  f.import_key();
  const std::string long_body = std::string(80000, 'x') + " 长文本 ZstdNeedle";
  const auto text = compress_frame("wxid_author:\n" + long_body);
  const auto quote = compress_frame(
      "<msg><appmsg><type>57</type><title>ReplyTitle</title><refermsg>"
      "<svrid>201</svrid><content>QuotedNeedle</content></refermsg></appmsg></msg>");
  const auto history = compress_frame(
      "<appmsg><type>19</type><title>HistoryTitle</title><recorditem><![CDATA["
      "<recordinfo><datalist><dataitem><datadesc>ForwardNeedle</datadesc></dataitem>"
      "</datalist></recordinfo>]]></recorditem></appmsg>");
  const auto link = compress_frame(
      "<appmsg><type>5</type><title>LinkNeedle</title><url>offline</url></appmsg>");
  auto truncated = compress_frame("TruncatedBody");
  truncated.pop_back();
  auto damaged = compress_frame("CorruptBody");
  damaged[4] |= 0x08;  // Reserved frame descriptor bit.
  const auto large = compress_frame(std::string(16 * 1024 * 1024 + 1, 'a'));
  f.initial += "ALTER TABLE " + f.table + " ADD COLUMN compress_content BLOB;" + f.insert +
      "(5,201,1,101,0,NULL,NULL,0,NULL,NULL," + blob(text) + "),"
      "(6,202,49,102,0,NULL,NULL,0,' ',NULL," + blob(quote) + "),"
      "(7,203,49,103,0,NULL,NULL,0,'wxid_other:\n',NULL," + blob(history) + "),"
      "(8,204,49,104,0,NULL,NULL,0," + blob(link) + ",NULL,NULL),"
      "(9,205,1,105,0,NULL,NULL,0,NULL,NULL," + blob(truncated) + "),"
      "(10,206,49,106,0,NULL,NULL,0,NULL,NULL," + blob(damaged) + "),"
      "(11,207,1,107,0,NULL,NULL,0,NULL,NULL," + blob(large) + "),"
      "(12,208,1,108,0,NULL,NULL,0,NULL,NULL,X'1F8B0000');";
  f.publish(f.shard0, f.initial, 3);
  f.cli({"sync","--json"});
  const auto first = f.message(201);
  WXDT_CHECK(first.parse_status == "ok" && first.content_text == long_body);
  WXDT_CHECK(first.sender == "wxid_author" && f.message(202).quote_uid == first.msg_uid);
  WXDT_CHECK(f.message(202).type == "app.quote" && f.message(203).type == "app.chat_history");
  WXDT_CHECK(f.message(203).sender == "wxid_other" && f.message(204).type == "app.link");
  WXDT_CHECK(f.message(101).content_text == secret && f.message(101).parse_status == "ok");
  for (int id : {205,206,207}) {
    const auto m = f.message(id);
    WXDT_CHECK(m.parse_status == "decompress_failed" && m.content_text.empty());
    WXDT_CHECK(m.raw_byte_len > 0 && m.content_json.find("parse_error") != std::string::npos);
  }
  WXDT_CHECK(f.message(208).parse_status == "compressed_unsupported");

  const auto shown = f.cli({"show",room,"--json"});
  const auto dest = f.base / "messages.ndjson";
  const auto result = run_wxdt_cli({"export","--format","ndjson","--conv",room,
      "--store-dir",path_to_utf8(f.out),"--out",path_to_utf8(dest)}, f.base / "capture");
  WXDT_CHECK_MSG(result.exit_code == 0, result.output);
  const auto bytes = checked(read_shared_file_all(dest));
  const std::string exported(bytes.begin(), bytes.end());
  const auto search = [&](const std::string& term) {
    auto doc = checked(parse_json(f.cli({"search",term,"--conv",room,"--json"},
                                        SearchIndex::available() ? 0 : 5)));
    WXDT_CHECK(doc.get("mode")->as_string() == (SearchIndex::available() ? "index" : "scan"));
    return doc.get("hits")->as_array();
  };
  for (const auto* term : {"ZstdNeedle","ReplyTitle","QuotedNeedle","HistoryTitle",
                           "ForwardNeedle","LinkNeedle"}) {
    WXDT_CHECK(shown.find(term) != std::string::npos && exported.find(term) != std::string::npos);
    const auto hits = search(term);
    WXDT_CHECK(hits.size() == 1 && hits.front().get("parse_status")->as_string() == "ok");
  }

  // Simulate an old store with the same source hash, metadata and checkpoint.
  // Use the writer so its search triggers also remove the previous text.
  {
    auto store = checked(Store::open_readwrite(f.store_path));
    WXDT_CHECK(store.db().exec(
        "UPDATE messages SET content_text='',content_json='{}',parse_status='compressed_unsupported' "
        "WHERE server_id IN (201,204);"
        "UPDATE messages SET status='revoked' WHERE server_id=204;"));
  }
  f.cli({"sync"});
  WXDT_CHECK(search("ZstdNeedle").empty());
  f.cli({"sync","--full"});
  WXDT_CHECK(f.message(201).content_text == long_body && search("ZstdNeedle").size() == 1);
  WXDT_CHECK(f.message(204).status == "revoked" && f.message(204).content_text == "LinkNeedle");
  WXDT_CHECK(f.sync(true).messages.updated == 0);

  f.initial += "UPDATE " + f.table + " SET compress_content=" +
      blob(compress_frame("<appmsg><type>5</type><title>EditedNeedle</title></appmsg>")) +
      " WHERE server_id=202;";
  f.publish(f.shard0, f.initial, 3);
  const auto delta = f.sync();
  WXDT_CHECK(delta.window_changed == 1 && delta.messages.updated == 1);
  WXDT_CHECK(search("EditedNeedle").size() == 1 && search("QuotedNeedle").empty());

  limit.set("4096");
  f.cli({"sync","--full"});
  WXDT_CHECK(f.message(201).parse_status == "decompress_failed" && search("ZstdNeedle").empty());
  WXDT_CHECK(f.message(202).parse_status == "ok" && f.message(101).content_text == secret);
  limit.set("bad");
  WXDT_CHECK(f.cli({"sync"}, 2).find(limit.name) != std::string::npos);
}

}  // namespace

void register_zstd_tests() {
  register_test("zstd", "limits_and_formats", test_limits);
  register_test("zstd", "sync_search_export_upgrade", test_sync_search_export);
}
}  // namespace wxdt::test
