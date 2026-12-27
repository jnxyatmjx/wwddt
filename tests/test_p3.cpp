#include "cli_helpers.h"
#include "core/exporter.h"
#include "core/discovery.h"

#include <openssl/evp.h>
#include <fstream>
#include <set>

namespace wxdt::test {
namespace {

namespace fs = std::filesystem;
using J = JsonValue;
const std::string acct = "synthetic_private_id";

template<class T>
T must(Result<T> r) {
  WXDT_CHECK_MSG(r.ok(), r.error().message);
  return std::move(r.value());
}

void must(Result<void> r) {
  WXDT_CHECK_MSG(r.ok(), r.error().message);
}

std::string read(const fs::path& file) {
  auto bytes = must(read_shared_file_all(file));
  return {bytes.begin(), bytes.end()};
}

const J& field(const J& j, const char* key) {
  WXDT_CHECK_MSG(j.get(key), key);
  return *j.get(key);
}

Message message(int i, std::string body, int type = 1, std::string conv = "room") {
  RawMessageRow row;
  row.conv_id = std::move(conv);
  row.local_id = row.server_id = i;
  row.has_server_id = true;
  row.create_time = 1700000000 + i;
  row.dedicated_sender_username = "alice";
  row.raw_type_code = type;
  row.content_bytes.assign(body.begin(), body.end());
  auto m = DomainNormalizer().normalize_message(acct, "self", row);
  return m;
}

struct Fixture {
  TempDir tmp;
  fs::path dir = tmp.path() / "cache";
  fs::path path = dir / "store.db";
  Store store = must(Store::open_readwrite(path));
  SearchQuery q;

  Fixture() { q.conv = "room"; }

  SearchPage find(const std::string& text) {
    q.text = text;
    return must(SearchIndex::search(store, q));
  }

  CmdResult cli(std::vector<std::string> args) {
    args.insert(args.end(), {"--json", "--store-dir", path_to_utf8(dir)});
    return run_wxdt_cli(args, tmp.path() / "stdout");
  }
};

struct DisableFts {
  std::string old = get_env_utf8("WXDT_DISABLE_FTS");
  static void set(const char* value) {
#ifdef _WIN32
    _putenv_s("WXDT_DISABLE_FTS", value);
#else
    setenv("WXDT_DISABLE_FTS", value, 1);
#endif
  }
  DisableFts() { set("1"); }
  ~DisableFts() { set(old.c_str()); }
};

void test_search() {
  Fixture f;
  auto& db = f.store;
  auto original = message(1, "<script>音乐会场</script>&\"%_");
  auto file = message(2, "<msg><appmsg><type>6</type><title>文件标题</title>"
                         "<des>周末汇报</des><filename>日程表.pdf</filename></appmsg></msg>", 49);
  must(db.upsert_messages({original, file, message(3, "音乐会场", 1, "elsewhere")}));
  auto page = f.find("音乐会");
  WXDT_CHECK(page.indexed == SearchIndex::available());
  WXDT_CHECK(page.hits.size() == 1);
  WXDT_CHECK_MSG(page.hits[0].snippet.find("&lt;script&gt;<mark>音乐会</mark>场") != std::string::npos,
                 page.hits[0].snippet);
  WXDT_CHECK(f.find("不会命中").hits.empty());
  for (auto text : {"会", "音乐", "%_"}) {
    auto short_page = f.find(text);
    WXDT_CHECK(!short_page.indexed && short_page.hits.size() == 1);
    WXDT_CHECK(short_page.hits[0].snippet.find("<mark>") != std::string::npos);
  }
  f.q.conv.clear();
  WXDT_CHECK(!SearchIndex::search(db, f.q));
  f.q.from = original.ts;
  WXDT_CHECK(f.find("音乐").hits.size() == 2);
  f.q.from.reset();
  f.q.conv = "room";
  for (auto text : {"音乐会\"", "音乐会*", "NEAR(音乐会 文件标题)", "\" OR \"", "***", "\"\"\""})
    WXDT_CHECK(f.find(text).hits.empty());
  for (auto text : {"文件标题", "周末汇报", "日程表.pdf"}) WXDT_CHECK(f.find(text).hits.size() == 1);
  Contact contact;
  contact.account_id = acct;
  contact.username = "alice";
  contact.display_name = "测试发送者";
  Conversation conv;
  conv.account_id = acct;
  conv.conv_id = "room";
  conv.display_name = "测试会话名";
  must(db.upsert_contacts({contact}));
  must(db.upsert_conversations({conv}));
  WXDT_CHECK(f.find("发送者").hits.size() == 2);
  WXDT_CHECK(f.find("会话名").hits.size() == 2);
  contact.display_name = "新联系人";
  conv.display_name = "新会话";
  must(db.upsert_contacts({contact}));
  must(db.upsert_conversations({conv}));
  WXDT_CHECK(f.find("发送者").hits.empty() && f.find("会话名").hits.empty());
  f.q.sender = contact.display_name;
  f.q.type = "app.file";
  f.q.from = f.q.to = file.ts;
  WXDT_CHECK(f.find("新会话").hits.size() == 1);
  f.q.sender = "bob";
  WXDT_CHECK(f.find("新会话").hits.empty());
  f.q = SearchQuery{};
  f.q.conv = "room";
  auto edited = message(1, "已改内容");
  {
    auto tx = must(SqliteTransaction::begin(db.db()));
    must(db.upsert_messages({edited}));
    WXDT_CHECK(f.find("已改内容").hits.size() == 1);
  }
  WXDT_CHECK(f.find("已改内容").hits.empty());
  must(db.upsert_messages({edited}));
  WXDT_CHECK(f.find("音乐会").hits.empty());
  auto notice = message(4, "recall", 10002);
  notice.revoked_target_server_id = 1;
  must(db.upsert_messages({notice}));
  auto recalled = f.find("已改内容");
  WXDT_CHECK(recalled.hits.size() == 1 && recalled.hits[0].message.revision == 3 &&
             recalled.hits[0].message.status == "revoked");
  f.q.include_revoked = false;
  WXDT_CHECK(f.find("已改内容").hits.empty());
  must(db.db().exec("UPDATE conversations SET hidden=1"));
  WXDT_CHECK(f.find("新会话").hits.empty() && f.find("文件").hits.empty());
  must(db.db().exec("UPDATE conversations SET hidden=0"));
  WXDT_CHECK(f.find("新会话").hits.size() == 2);
  if (SearchIndex::available())
    must(db.db().exec("INSERT INTO message_fts(message_fts,rank) VALUES('integrity-check',1)"));
}

void test_pages() {
  Fixture f;
  std::vector<Message> data;
  for (int i = 1; i <= 17; ++i) {
    auto m = message(i, i == 1 ? "排名词排名词排名词" : "排名词附加很长的文字用来测试相关性");
    m.ts = 1700000000 + i / 4;
    m.sort_key = encode_sort_key(m.ts, 0, 0, 0);
    data.push_back(m);
  }
  must(f.store.upsert_messages(data));
  for (bool by_time : {false, true}) {
    f.q.by_time = by_time;
    f.q.limit = 50;
    auto all = f.find("排名词");
    WXDT_CHECK(all.hits.size() == data.size());
    if (!by_time && all.indexed) WXDT_CHECK(all.hits.front().message.server_id == 1);
    else WXDT_CHECK(all.hits.front().message.ts == data.back().ts);
    f.q.limit = 3;
    std::set<std::string> seen;
    do {
      auto p = f.find("排名词");
      WXDT_CHECK(!p.hits.empty() && p.hits.size() <= 3);
      for (const auto& hit : p.hits) {
        WXDT_CHECK(hit.message.msg_uid == all.hits.at(seen.size()).message.msg_uid);
        WXDT_CHECK(seen.insert(hit.message.msg_uid).second);
      }
      f.q.cursor = p.next_cursor;
    } while (!f.q.cursor.empty());
    WXDT_CHECK(seen.size() == data.size());
  }
  f.q.cursor = "bad";
  WXDT_CHECK(!SearchIndex::search(f.store, f.q));
}

void test_backfill() {
  TempDir temp;
  auto path = temp.path() / "cache" / "store.db";
  {
    DisableFts disabled;
    auto store = must(Store::open_readwrite(path));
    must(store.upsert_messages({message(1, "a\"b*** NEAR(x y)"), message(2, "🔍猫狗")}));
    WXDT_CHECK(!must(store.db().table_exists("message_fts")));
  }
  SearchQuery q;
  q.conv = "room";
  q.text = "a\"b*** NEAR(x y)";
  {
    auto old = must(Store::open_readonly(path));
    auto page = must(SearchIndex::search(old, q));
    WXDT_CHECK(page.degraded && page.hits.size() == 1);
  }
  {
    auto upgrade = must(Store::open_readwrite(path));
    WXDT_CHECK(must(upgrade.db().table_exists("message_fts")) == SearchIndex::available());
  }
  auto store = must(Store::open_readonly(path));
  if (SearchIndex::available()) q.conv.clear();
  auto page = must(SearchIndex::search(store, q));
  WXDT_CHECK(page.indexed == SearchIndex::available() && page.hits.size() == 1);
  q.text = "🔍猫狗";
  WXDT_CHECK(must(SearchIndex::search(store, q)).hits.size() == 1);
  q.conv = "room";
  q.text = "🔍猫";
  auto short_page = must(SearchIndex::search(store, q));
  WXDT_CHECK(!short_page.indexed && short_page.hits.size() == 1);
}

void test_degraded() {
  Fixture f;
  must(f.store.upsert_messages({message(1, "第一次")}));
  f.store = Store{};
  {
    DisableFts disabled;
    auto writer = must(Store::open_readwrite(f.path));
    must(writer.upsert_messages({message(1, "第二次")}));
    f.store = must(Store::open_readonly(f.path));
    auto page = f.find("第二次");
    WXDT_CHECK(page.degraded && !page.indexed && page.hits.size() == 1);
    auto cli = f.cli({"search", "第二次", "--conv", "room"});
    WXDT_CHECK_MSG(cli.exit_code == 5, cli.output);
    auto result = must(parse_json(cli.output));
    WXDT_CHECK(field(result, "degraded").as_bool() && field(result, "mode").as_string() == "scan");
    WXDT_CHECK(f.cli({"search", "第二次"}).exit_code == 2);
    auto doctor = run_wxdt_cli({"doctor", "--json", "--root", path_to_utf8(f.tmp.path()),
                                "--keystore", path_to_utf8(f.tmp.path() / "keys")}, f.tmp.path() / "doc");
    auto doc = must(parse_json(doctor.output));
    WXDT_CHECK(field(field(doc, "environment"), "search_degraded").as_bool());
  }
  WXDT_CHECK(f.find("第二次").degraded);
  f.store = must(Store::open_readwrite(f.path));
  WXDT_CHECK(f.find("第一次").hits.empty());
  auto p = f.find("第二次");
  WXDT_CHECK(p.indexed == SearchIndex::available() && p.hits.size() == 1);
}

void test_formats() {
  Fixture f;
  auto first = message(1, "=1,\"hi\"\n*next* <script>&' ", 1);
  first.status = "revoked";
  first.sender = "@eve";
  first.raw_json = R"({"extra":"</pre><script>"})";
  auto second = message(2, "system <img>", 10000);
  second.sender = "+name";
  auto image = message(90000, "-bad", 3);
  must(f.store.upsert_messages({first, second, image, message(4, "other", 1, "elsewhere")}));
  ExportOptions opt;
  opt.filter.conv = "room";
  opt.filter.account = acct;
  opt.include_raw = true;
  for (const auto* fmt : {"ndjson", "html", "md", "csv"}) {
    opt.format = fmt;
    opt.bom = opt.format == "csv";
    opt.out = f.tmp.path() / ("export." + opt.format);
    auto report = must(Exporter::run(f.store, opt));
    WXDT_CHECK(report.count == 3);
    for (const auto& path : {opt.out, report.manifest}) {
      must(verify_private_permissions(path, false));
#ifndef _WIN32
      WXDT_CHECK(fs::status(path).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
#endif
    }
    const auto data = read(opt.out);
    const auto sidecar = read(report.manifest);
    WXDT_CHECK(sidecar.find(acct) == std::string::npos);
    const auto manifest = must(parse_json(sidecar));
    WXDT_CHECK(field(manifest, "count").as_int() == 3);
    WXDT_CHECK(field(manifest, "tool_version").as_string() == WXDT_VERSION);
    WXDT_CHECK(!field(manifest, "exported_at").as_string().empty());
    WXDT_CHECK(field(manifest, "accounts").as_array().at(0).as_string() ==
               Discovery::redact_account_id(acct));
    WXDT_CHECK(field(field(manifest, "scope"), "conv_id").as_string() == "room");
    std::array<std::uint8_t, 32> hash{};
    WXDT_CHECK(EVP_Digest(data.data(), data.size(), hash.data(), nullptr, EVP_sha256(), nullptr) == 1);
    WXDT_CHECK(field(field(manifest, "files").as_array().at(0), "sha256").as_string() == bytes_to_hex(hash));
    WXDT_CHECK(data.find("unsupported") != data.npos);
    if (opt.format == "ndjson") {
      std::istringstream lines(data);
      std::string line;
      int count = 0;
      while (std::getline(lines, line)) {
        auto obj = must(parse_json(line));
        for (auto k : {"msg_uid","conv_id","revision","status","type","sender","ts","content",
                       "content_text","media_ids","media","raw","parse_status","sort_key"}) field(obj,k);
        if (++count == 1) {
          WXDT_CHECK(field(obj, "content_text").as_string() == first.content_text);
          WXDT_CHECK(field(obj, "status").as_string() == "revoked");
          WXDT_CHECK(field(field(obj, "raw"), "extra").as_string() == "</pre><script>");
        }
        if (count == 3) {
          const auto& ref = field(obj, "media").as_array().at(0);
          WXDT_CHECK(field(ref, "state").as_string() == "unsupported");
          WXDT_CHECK(field(ref, "media_id").as_string() == image.msg_uid + "/image/0");
        }
      }
      WXDT_CHECK(count == 3);
    } else if (opt.format == "html") {
      WXDT_CHECK(data.find("<script>") == data.npos && data.find("<img>") == data.npos);
      WXDT_CHECK(data.find("&lt;script&gt;&amp;&#39;") != data.npos);
      WXDT_CHECK(data.find("<article class=\"system\">") != data.npos);
      WXDT_CHECK(data.find("<b>已撤回</b>") != data.npos);
      WXDT_CHECK(data.find("<aside>[") != data.npos && data.find("</html>") != data.npos);
    } else if (opt.format == "md") {
      WXDT_CHECK(data.find("## ") == 0 && data.find("\n## ") != data.npos);
      WXDT_CHECK(data.find("**@eve** · ") != data.npos);
      WXDT_CHECK(data.find("\n> =1,\"hi\"  \n> \\*next\\* &lt;script&gt;") != data.npos);
    } else {
      WXDT_CHECK(data.find("\xef\xbb\xbf" "account_id,conv_id,msg_uid") == 0);
      WXDT_CHECK(data.find("\"'=1,\"\"hi\"\"\n") != data.npos);
      for (auto s : {"\"'+name\"", "\"'@eve\"", "\"'-bad\"", "\r\n"}) WXDT_CHECK(data.find(s) != data.npos);
    }
  }
}

void test_scope() {
  Fixture f;
  must(f.store.upsert_messages({message(1, "select me"), message(2, "ignore me")}));
  ExportOptions opt;
  opt.out = f.tmp.path() / "newdir" / "file";
  opt.filter.text = "select";
  opt.filter.conv = "room";
  auto r = must(Exporter::run(f.store, opt));
  WXDT_CHECK(r.count == 1 && r.degraded == !SearchIndex::available());
  auto initial = read(opt.out);
  WXDT_CHECK(!must(parse_json(initial)).get("raw"));
  opt.filter.from = 1800000000;
  WXDT_CHECK(!Exporter::run(f.store, opt));
  WXDT_CHECK(read(opt.out) == initial);
  fs::remove(opt.out);
  WXDT_CHECK(!Exporter::run(f.store, opt) && !fs::exists(opt.out));
  opt.force = true;
  opt.filter.text.clear();
  WXDT_CHECK(must(Exporter::run(f.store, opt)).count == 0 && read(opt.out).empty());
  opt.filter.from = opt.filter.to = 1700000002;
  WXDT_CHECK(must(Exporter::run(f.store, opt)).count == 1);
  WXDT_CHECK(read(opt.out).find("ignore me") != std::string::npos);
  opt.out = f.path;
  WXDT_CHECK(!Exporter::run(f.store, opt));
}

void test_many() {
  Fixture f;
  auto tx = must(SqliteTransaction::begin(f.store.db()));
  for (int offset = 0; offset < 10000; offset += 100) {
    std::vector<Message> batch;
    for (int i = 1; i <= 100; ++i) batch.push_back(message(offset + i, "合成数据"));
    must(f.store.upsert_messages(batch));
  }
  must(tx.commit());
  ExportOptions opt;
  opt.out = f.tmp.path() / "many";
  WXDT_CHECK(must(Exporter::run(f.store, opt)).count == 10000);
  std::ifstream file(opt.out);
  std::string line;
  int count = 0;
  while (std::getline(file, line)) ++count;
  WXDT_CHECK(file.eof() && count == 10000);
}

void test_cli() {
  Fixture f;
  must(f.store.upsert_messages({message(1, "keyword"), message(2, "keyword")}));
  auto good = f.cli({"search","keyword","--conv","room","--from","2020-01-01T10:10:10",
                     "--to","1700000002","--limit","1","--sort","time"});
  WXDT_CHECK_MSG(good.exit_code == (SearchIndex::available() ? 0 : 5), good.output);
  auto page = must(parse_json(good.output));
  WXDT_CHECK(field(page, "has_more").as_bool() && field(page, "hits").as_array().size() == 1);
  const auto cursor = field(page, "next_cursor").as_string();
  auto next = f.cli({"search","keyword","--conv","room","--cursor",cursor,"--sort","time"});
  auto page2 = must(parse_json(next.output));
  WXDT_CHECK(!field(page2, "has_more").as_bool() && field(page2,"hits").as_array().size() == 1);
  auto short_result = f.cli({"search","ke","--from","1700000000"});
  WXDT_CHECK(field(must(parse_json(short_result.output)), "mode").as_string() == "scan");
  for (const auto& args : std::vector<std::vector<std::string>>{
      {"search","k"}, {"search","text","--limit","-1"}, {"search","text","--cursor","xx"},
      {"search","text","--from","2024-02-30"}, {"search","text","--from","123junk"},
      {"search","text","--to","2023-01-01T25:00:00"}, {"export","--out","unused","--to","xx"},
      {"export","--format","html"}, {"export","--format","js","--out","unused"}}) {
    auto bad = f.cli(args);
    WXDT_CHECK_MSG(bad.exit_code == 2, bad.output);
    auto error = must(parse_json(bad.output));
    WXDT_CHECK(field(field(error, "error"), "exit_code").as_int() == 2);
  }
  auto path = f.tmp.path() / "out.csv";
  std::vector<std::string> args{"export","--format","csv","--out",path_to_utf8(path),
                                 "--from","1700000002","--type","text","--sender","alice"};
  auto done = f.cli(args);
  WXDT_CHECK_MSG(done.exit_code == 0, done.output);
  auto report = must(parse_json(done.output));
  WXDT_CHECK(field(report, "count").as_int() == 1 && field(report, "sha256").as_string().size() == 64);
  WXDT_CHECK(read(path).find("account_id,") == 0);
  WXDT_CHECK(f.cli(args).exit_code == 4);
  args.insert(args.end(), {"--force","--bom"});
  WXDT_CHECK(f.cli(args).exit_code == 0 && read(path).find("\xef\xbb\xbf") == 0);
}

}  // namespace
void register_p3_tests() {
  register_test("p3_export", "formats", test_formats);
  register_test("p3_export", "scope_and_force", test_scope);
  register_test("p3_export", "stream_10000", test_many);
  register_test("p3_cli", "exit_and_json", test_cli);
  register_test("p3_search", "index_and_filters", test_search);
  register_test("p3_search", "pages", test_pages);
  register_test("p3_search", "backfill", test_backfill);
  register_test("p3_search", "degraded_recovery", test_degraded);
}
}  // namespace wxdt::test
