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
#include <poll.h>
#include <csignal>
#include <unistd.h>
#endif

#include "core/http_server.h"
#include "sync_fixture.h"
#include <iostream>
#include <sstream>

namespace wxdt::test {
namespace {
using namespace std::chrono;
using Clock = steady_clock;

std::string describe_health(const Watcher& watcher) {
  std::ostringstream out;
  for (const auto& [id, h] : watcher.health()) {
    out << "\n  account=" << id << " status=" << h.status << " syncs=" << h.syncs
        << " full_syncs=" << h.full_syncs << " failures=" << h.failures
        << " degraded=" << std::boolalpha << h.degraded
        << " last_error=" << (h.last_error.empty() ? "<none>" : h.last_error);
  }
  return out.str();
}

template<class Predicate>
void eventually(const char* label, const Watcher* watcher, Predicate predicate,
                milliseconds timeout = 30s) {
  auto deadline = Clock::now() + timeout;
  while (!predicate()) {
    WXDT_CHECK_MSG(Clock::now() < deadline, std::string(label) + " timed out after " +
                   std::to_string(timeout.count()) + " ms" + (watcher ? describe_health(*watcher) : ""));
    std::this_thread::sleep_for(10ms);
  }
}

WatchOptions config(Fixture& f) {
  WatchOptions opts;
  opts.sync = {f.root,f.out,f.keys};
  opts.poll = 20ms;
  opts.quiet = 120ms;
  opts.retry = 100ms;
  return opts;
}

void test_log() {
  Fixture f;
  {
    auto old = checked(SqliteDb::open_readwrite_store(f.store_path));
    WXDT_CHECK(old.exec("CREATE TABLE event_log(cursor INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,"
                        "account_id TEXT,type TEXT,entity_key TEXT,payload_json TEXT)"));
  }
  auto store = checked(Store::open_readwrite(f.store_path));
  auto& db = store.db();
  {
    auto q = checked(db.prepare("PRAGMA journal_mode"));
    WXDT_CHECK(checked(q.step()) && q.column_text(0) == "wal");
  }
  Message m;
  m.msg_uid = "one";
  m.conv_id = room;
  m.account_id = account;
  m.content_text = m.content_hash = "first";
  m.server_id = 7;
  auto insert = [&] { checked(store.upsert_messages({m})); };
  {
    auto tx = checked(SqliteTransaction::begin(db));
    insert();
    auto reader = checked(Store::open_readonly(f.store_path));
    WXDT_CHECK(checked(event_range(reader.db())).last == 0);
  }
  WXDT_CHECK(checked(event_range(db)).last == 0);
  insert();
  insert();
  m.content_text = m.content_hash = "edited";
  insert();
  m.status = "revoked";
  insert();
  insert();
  Conversation c;
  c.conv_id = room;
  c.account_id = account;
  WXDT_CHECK(store.upsert_conversations({c,c}));
  c.unread = 10;
  WXDT_CHECK(store.upsert_conversations({c}));
  auto events = checked(read_events(db,0));
  WXDT_CHECK(events.size()==5);
  WXDT_CHECK(events[0].type=="message.created" && events[1].type=="message.updated" &&
             events[2].type=="message.revoked" && events[3].type=="conversation.updated");
  for (int i=0; i<3; ++i) {
    auto data = checked(parse_json(events[i].data));
    WXDT_CHECK(data.get("revision")->as_int()==i+1);
  }
  WXDT_CHECK(checked(store.get_message_by_uid(account,"one"))->content_text=="edited");
  m.status = "normal";
  m.msg_uid = "target";
  m.server_id = 8;
  insert();
  m.msg_uid = "notice";
  m.server_id = 9;
  m.revoked_target_server_id = 8;
  insert();
  auto recalls = checked(read_events(db,5));
  WXDT_CHECK(recalls.size()==3 && recalls.back().type=="message.revoked");
  WXDT_CHECK(prune_events(db,2));
  WXDT_CHECK(checked(event_range(db)).first==7);
  WXDT_CHECK(checked(read_events(db,6)).front().type=="sync.reset");
  WXDT_CHECK(db.exec("UPDATE event_log SET created_at=0"));
  WXDT_CHECK(prune_events(db));
  WXDT_CHECK(checked(event_range(db)).first==0);
  WXDT_CHECK(checked(read_events(db,7)).front().cursor==8);
  ++c.unread;
  WXDT_CHECK(store.upsert_conversations({c}));
  WXDT_CHECK(checked(event_range(db)).last==9);

  EventBus bus;
  WXDT_CHECK(bus.start(f.store_path));
  for (int i=0; i<3; ++i) {
    ++c.unread;
    WXDT_CHECK(store.upsert_conversations({c}));
  }
  WXDT_CHECK(prune_events(db,1));
  auto fresh = checked(bus.subscribe(db));
  ++c.unread;
  WXDT_CHECK(store.upsert_conversations({c}));
  bus.notify();
  auto live = fresh->next(2s);
  WXDT_CHECK(live && live->cursor==13 && live->type=="conversation.updated");
}

void test_watcher() {
  Fixture f;
  f.import_key();
  // Building each SQLite fixture can take longer than the quiet interval.
  // Stage complete files under non-.db names so each rename publishes one snapshot.
  const auto shard = f.storage / f.shard0;
  f.initial += f.insert + "(5,109,1,100,0,NULL,NULL,0,'added',NULL);";
  f.publish("added.tmp", f.initial, 3);
  f.initial += f.insert + "(6,110,1,101,0,NULL,NULL,0,'back',NULL);";
  f.publish("back.tmp", f.initial, 3);
  auto opts = config(f);
  Watcher watcher(opts);
  WXDT_CHECK(watcher.prepare());
  watcher.start();
  auto state = [&]{ return watcher.health().at(account); };
  eventually("watch startup", &watcher, [&]{ return state().syncs>=1; });
  const auto initial = state();
  WXDT_CHECK_MSG(initial.syncs==1 && initial.full_syncs==1, describe_health(watcher));
  auto reader = checked(Store::open_readonly(f.store_path));
  auto sub = checked(watcher.bus().subscribe(reader.db()));
  auto mirror = f.out / "mirror" / account / "contact" / "contact.plain.db";
  auto original_size = fs::file_size(mirror);
  fs::resize_file(mirror,0);
  // Repeated publishes of the same bytes only change the source mtime.
  const auto mtime = fs::last_write_time(shard);
  for (int i=0;i<3;++i) {
    fs::last_write_time(shard, mtime + seconds(i+1));
    std::this_thread::sleep_for(35ms);
  }
  auto t = Clock::now();
  fs::rename(f.storage / "added.tmp", shard);
  auto item = sub->next(5s);
  auto elapsed = duration_cast<milliseconds>(Clock::now()-t);
  WXDT_CHECK_MSG(item && item->type=="message.created",
                 "watch message.created" + describe_health(watcher));
  WXDT_CHECK(item->data.find(compute_msg_uid_by_server_id(account,room,109))!=std::string::npos);
  std::cout << "source to event " << elapsed.count() << " ms (20 ms poll, 120 ms quiet)\n";
  eventually("watch debounced sync", &watcher, [&]{ return state().syncs>=2; });
  WXDT_CHECK_MSG(state().syncs==2, "expected one debounced sync" + describe_health(watcher));
  WXDT_CHECK(elapsed>=90ms);
  WXDT_CHECK(fs::file_size(mirror)==original_size && state().full_syncs==1);
  fs::rename(shard, f.base / "missing");
  eventually("watch missing shard retry", &watcher, [&]{ return state().failures>=2; });
  // Event delivery can precede health publication. Recheck the count after the retries.
  const auto missing = state();
  WXDT_CHECK_MSG(missing.degraded && missing.syncs==2, describe_health(watcher));
  fs::rename(f.storage / "back.tmp", shard);
  eventually("watch shard recovery", &watcher, [&]{
    const auto h = state();
    return !h.degraded && h.syncs>=3;
  });
  WXDT_CHECK(f.message(110).content_text=="back");
  watcher.stop();
}

void test_accounts() {
  Fixture f;
  f.import_key();
  fs::copy(f.root/account, f.root/"another", fs::copy_options::recursive);
  auto opts = config(f);
  fs::last_write_time(f.storage/f.shard0,fs::file_time_type::clock::now()+seconds(30));
  {
    Watcher watcher(opts);
    WXDT_CHECK(watcher.prepare());
    WXDT_CHECK(watcher.health().size()==1 && watcher.health().count(account));
  }
  opts.accounts = {account,"another",account};
  opts.reconcile = 300ms;
  Watcher watcher(opts);
  WXDT_CHECK(watcher.prepare());
  watcher.start();
  auto count = [&](int n) {
    auto status = watcher.health();
    return status.at(account).full_syncs>=n && status.at("another").full_syncs>=n;
  };
  eventually("both accounts startup", &watcher, [&]{ return count(1); },10s);
  auto reader = checked(Store::open_readonly(f.store_path));
  auto mark = checked(event_range(reader.db())).last;
  eventually("both accounts reconciliation", &watcher, [&]{ return count(2); },10s);
  WXDT_CHECK(checked(event_range(reader.db())).last==mark);
}

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket invalid = INVALID_SOCKET;
void release(Socket fd) { closesocket(fd); }
#else
using Socket = int;
constexpr Socket invalid = -1;
void release(Socket fd) { ::close(fd); }
#endif

struct Client {
  Socket fd = ::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
  std::string buffer, host;
  explicit Client(std::uint16_t port) : host("127.0.0.1:"+std::to_string(port)) {
    WXDT_CHECK(fd!=invalid);
#ifdef _WIN32
    DWORD timeout = 4000;
#else
    timeval timeout{4,0};
#endif
    for (int opt : {SO_RCVTIMEO,SO_SNDTIMEO})
      WXDT_CHECK(setsockopt(fd,SOL_SOCKET,opt,reinterpret_cast<const char*>(&timeout),sizeof(timeout))==0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    WXDT_CHECK(::connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0);
  }
  ~Client() { release(fd); }
  void send_request(const std::string& path, const std::string& auth = "", const std::string& extra = "") {
    auto text = "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\n"+extra;
    if (!auth.empty()) text += "Authorization: Bearer "+auth+"\r\n";
    text += "\r\n";
#ifdef _WIN32
    int flags = 0;
#else
    int flags = MSG_NOSIGNAL;
#endif
    WXDT_CHECK(::send(fd,text.data(),static_cast<int>(text.size()),flags)==static_cast<int>(text.size()));
  }
  void receive() {
    char buf[8192];
    auto n = ::recv(fd,buf,sizeof(buf),0);
    WXDT_CHECK(n>0);
    buffer.append(buf,static_cast<std::size_t>(n));
  }
  std::string take(std::size_t n) {
    auto part = buffer.substr(0,n);
    buffer.erase(0,n);
    return part;
  }
  std::string until(const std::string& end) {
    auto deadline = Clock::now()+5s;
    while (buffer.find(end)==buffer.npos) {
      WXDT_CHECK(Clock::now()<deadline);
      receive();
    }
    return take(buffer.find(end)+end.size());
  }
  JsonValue get(std::string path, std::string auth, int code = 200, std::string extra = {}) {
    send_request(path,auth,extra);
    auto headers = until("\r\n\r\n");
    WXDT_CHECK_MSG(headers.find("HTTP/1.1 "+std::to_string(code)+" ")==0,headers);
    auto pos = headers.find("Content-Length: ");
    WXDT_CHECK(pos!=headers.npos);
    auto len = std::stoul(headers.substr(pos+16));
    WXDT_CHECK(len<1000000);
    while (buffer.size()<len) receive();
    auto body = checked(parse_json(take(len)));
    if (code!=200) WXDT_CHECK(body.get("error") && body.get("error")->get("code") &&
                             body.get("error")->get("message"));
    return body;
  }
  void subscribe(const std::string& auth,std::string query = {},std::string extra = {}) {
    send_request("/api/v1/events"+query,auth,extra);
    WXDT_CHECK(until("\r\n\r\n").find("text/event-stream")!=std::string::npos);
  }
  std::string event(std::string name, std::int64_t id = 0) {
    auto deadline = Clock::now()+5s;
    std::string e;
    do {
      WXDT_CHECK(Clock::now()<deadline);
      e = until("\n\n");
    } while (e.front()==':');
    WXDT_CHECK_MSG(e.find("event: "+name+"\n")!=e.npos,e);
    if (id) WXDT_CHECK_MSG(e.find("id: "+std::to_string(id)+"\n")==0,e);
    auto data = e.find("data: ");
    WXDT_CHECK(data!=e.npos && parse_json(e.substr(data+6)));
    return e;
  }
  void closed() {
    char c;
    WXDT_CHECK(buffer.empty() && ::recv(fd,&c,1,0)==0);
  }
};

std::string read_token(const fs::path& file) {
  WXDT_CHECK(verify_private_permissions(file,false));
  auto data = checked(read_shared_file_all(file));
  WXDT_CHECK(data.size()==65 && data.back()=='\n');
  return std::string(data.begin(),data.end()-1);
}

void test_source_to_sse() {
  Fixture f;
  f.publish("message/message_fts.db", private_fts_sql, 7);
  f.import_key();
  WatchOptions watch;
  watch.sync = {f.root,f.out,f.keys};
  Watcher watcher(watch);
  WXDT_CHECK(watcher.prepare());
  watcher.start();
  eventually("SSE startup", &watcher, [&]{ return watcher.health().at(account).syncs==1; });
  HttpOptions opts;
  opts.token_file = f.base/"token";
  HttpServer server(watcher,opts);
  const auto port = checked(server.start());
  Client client(port);
  auto key = read_token(opts.token_file);
  client.subscribe(key);
  for (int i=0; i<3; ++i) {
    std::this_thread::sleep_for(milliseconds(i*350));
    f.initial += f.insert + "(" + std::to_string(i+5) + "," + std::to_string(i+109) +
        ",1," + std::to_string(i+100) + ",0,NULL,NULL,0,'live',NULL);";
    f.publish(f.shard0,f.initial,3);
    auto start = Clock::now();
    auto row = client.event("message.created");
    auto elapsed = duration_cast<milliseconds>(Clock::now()-start);
    WXDT_CHECK(row.find(compute_msg_uid_by_server_id(account,room,i+109))!=row.npos);
    std::cout << "source to loopback SSE " << elapsed.count() << " ms (defaults)\n";
    client.event("conversation.updated");
  }
  eventually("SSE three updates", &watcher, [&]{ return watcher.health().at(account).syncs >= 4; });
  auto status = Client(port).get("/api/v1/status", key);
  const auto& health = status.get("watch")->as_array().at(0);
  WXDT_CHECK(health.get("status")->as_string() == "complete_with_index_gaps");
  WXDT_CHECK(health.get("degraded")->as_bool() && health.get("failures")->as_int() == 0);
  WXDT_CHECK(health.get("full_syncs")->as_int() == 1);
}

void test_rest() {
  Fixture f;
  f.import_key();
  f.sync();
  Watcher watcher(config(f));
  WXDT_CHECK(watcher.prepare());
  HttpOptions opts;
  opts.token_file = f.base/"token";
  HttpServer server(watcher,opts);
  auto port = checked(server.start());
  auto key = read_token(opts.token_file);
#ifndef _WIN32
  struct stat info{};
  WXDT_CHECK(stat(opts.token_file.c_str(),&info)==0 && (info.st_mode&0777)==0600);
#endif
  Client c(port);
  std::string api = "/api/v1/";
  WXDT_CHECK(c.get("/healthz","").as_object().size()==2);
  c.get(api+"accounts","",401);
  c.get(api+"accounts",std::string(64,'x'),401);
  c.get(api+"accounts?token="+key,"",401);
  c.get(api+"events?token="+key,key,401);
  c.get(api+"accounts",key,400,"Origin: http://evil.invalid\r\n");
  auto host = c.host;
  c.host = "evil.invalid";
  c.get(api+"accounts",key,400);
  c.host = host;
  c.get(api+"unknown",key,404);
  for (auto bad : {"sessions?limit=0","contacts?limit=-2","contacts?limit=1&limit=2",
                   "contacts?search=%ff","sessions?cursor=x","contacts?cursor=1212",
                   "conversations/abc/messages?before=123","search?q=x&from=a","search?q=test&cursor=oops",
                   "search?q=test&from=20&to=10","search?type=text","search?q=%00","search?q=before&type=bogus",
                   "events?cursor=-1","status?x=y","events?cursor=9223372036854775808"})
    c.get(api+bad,key,400);
  auto a = c.get(api+"accounts",key);
  WXDT_CHECK(a.get("accounts")->as_array().at(0).get("account_id")->as_string()==account);
  auto status = c.get(api+"status",key);
  WXDT_CHECK(status.get("watch")->as_array().size()==1 && status.get("max_cursor")->as_int()>0);
  for (std::string kind : {"sessions","contacts","messages","hits"}) {
    auto path = api + (kind=="messages" ? "conversations/offline%40chatroom/messages?" :
        kind=="hits" ? "search?q=e&conv=offline%40chatroom&type=text&from=0&to=100&" : kind+"?");
    auto one = c.get(path+"limit=1",key);
    WXDT_CHECK(one.get("has_more")->as_bool() && one.get(kind)->as_array().size()==1);
    auto two = c.get(path+"limit=1&"+(kind=="messages"?"before=":"cursor=")+
                     one.get("next_cursor")->as_string(),key);
    WXDT_CHECK(two.get(kind)->as_array().size()==1 &&
               serialize_json(*one.get(kind))!=serialize_json(*two.get(kind)));
  }
  auto contacts = c.get(api+"contacts?search=private_alias",key);
  WXDT_CHECK(contacts.get("contacts")->as_array().size()==1);
  auto search = c.get(api+"search?q=before&sender=direct_sender&from=1",key);
  WXDT_CHECK(search.get("hits")->as_array().size()==1);
  Client big(port);
  big.get(api+"accounts",key,400,"X-Test: "+std::string(16384,'a')+"\r\n");
  server.stop();
  HttpServer again(watcher,opts);
  WXDT_CHECK(again.start() && read_token(opts.token_file)==key);
  again.stop();
  opts.max_connections = 1;
  opts.timeout = 200ms;
  HttpServer bounded(watcher,opts);
  auto bound = checked(bounded.start());
  Client waiting(bound);
  waiting.get("/healthz","");
  Client excess(bound);
  excess.closed();
  waiting.closed();
#ifndef _WIN32
  WXDT_CHECK(chmod(opts.token_file.c_str(),0644)==0);
  HttpServer unsafe(watcher,opts);
  WXDT_CHECK(!unsafe.start());
#endif
}

void test_sse() {
  Fixture f;
  Watcher watcher(config(f));
  WXDT_CHECK(watcher.prepare());
  auto store = checked(Store::open_readwrite(f.store_path));
  HttpOptions opts;
  opts.token_file = f.base/"token";
  opts.heartbeat = 100ms;
  HttpServer server(watcher,opts);
  auto port = checked(server.start());
  auto key = read_token(opts.token_file);
  Conversation c;
  c.account_id = account;
  c.conv_id = room;
  auto update = [&] {
    ++c.unread;
    WXDT_CHECK(store.upsert_conversations({c}));
    watcher.bus().notify();
  };
  Client fast(port);
  fast.subscribe(key);
  WXDT_CHECK(fast.until("\n\n")==": heartbeat\n\n");
  {
    Client first(port);
    first.subscribe(key);
    update();
    first.event("conversation.updated",1);
    fast.event("conversation.updated",1);
  }
  update();
  update();
  Client resume(port);
  resume.subscribe(key,"","Last-Event-ID: 1\r\n");
  update();
  for (int i=2;i<=4;++i) {
    resume.event("conversation.updated",i);
    fast.event("conversation.updated",i);
  }
  Client query(port);
  query.subscribe(key,"?cursor=3");
  query.event("conversation.updated",4);
  WXDT_CHECK(prune_events(store.db(),2));
  Client stale(port);
  stale.subscribe(key,"?cursor=1");
  stale.event("sync.reset",4);
  stale.closed();

  opts.queue_capacity = 2;
  HttpServer narrow(watcher,opts);
  Client slow(checked(narrow.start()));
  slow.subscribe(key);
  {
    auto tx = checked(SqliteTransaction::begin(store.db()));
    for (int i=0;i<6;++i) update();
    WXDT_CHECK(tx.commit());
    watcher.bus().notify();
  }
  for (int i=5;i<=10;++i) fast.event("conversation.updated",i);
  WXDT_CHECK(slow.event("stream.lag").find("\"resume_from\":4")!=std::string::npos);
  slow.closed();
  update();
  fast.event("conversation.updated",11);
  auto t = Clock::now();
  server.stop();
  WXDT_CHECK(Clock::now()-t<2s);
}

#ifndef _WIN32
void test_signal(bool serve) {
  Fixture f;
  if (!serve) f.import_key();
  int pipefd[2];
  WXDT_CHECK(pipe(pipefd)==0);
  auto pid = fork();
  WXDT_CHECK(pid>=0);
  if (!pid) {
    close(pipefd[0]);
    dup2(pipefd[1],STDOUT_FILENO);
    close(pipefd[1]);
    execl(WXDT_CLI_BINARY_PATH,"wxdt",serve?"serve":"watch","--root",f.root.c_str(),
          "--out",f.out.c_str(),"--keystore",f.keys.c_str(),"--account",account.c_str(),
          serve?"--port":"--poll-ms",serve?"0":"50",static_cast<char*>(nullptr));
    _exit(127);
  }
  close(pipefd[1]);
  struct Guard {
    pid_t pid;
    int fd;
    ~Guard() {
      close(fd);
      if (pid>0) { kill(pid,SIGKILL); waitpid(pid,nullptr,0); }
    }
  } child{pid,pipefd[0]};
  pollfd ready{pipefd[0],POLLIN,0};
  WXDT_CHECK(poll(&ready,1,5000)>0);
  char text[4096]{};
  WXDT_CHECK(read(pipefd[0],text,sizeof(text)-1)>0);
  std::uint16_t port = 0;
  std::unique_ptr<Client> idle;
  if (serve) {
    auto pos = std::string(text).find("port=");
    WXDT_CHECK(pos!=std::string::npos);
    port = static_cast<std::uint16_t>(std::stoi(text+pos+5));
    idle = std::make_unique<Client>(port);
    idle->get("/healthz","");
  } else {
    auto row = checked(parse_json(std::string(text).substr(0,std::string(text).find('\n'))));
    WXDT_CHECK(row.get("cursor") && row.get("type") && row.get("account_id"));
  }
  WXDT_CHECK(kill(pid,serve ? SIGTERM : SIGINT)==0);
  int status = 0;
  eventually(serve ? "serve SIGTERM" : "watch SIGINT", nullptr,
             [&]{ return waitpid(pid,&status,WNOHANG)==pid; },3s);
  child.pid = -1;
  WXDT_CHECK(WIFEXITED(status) && WEXITSTATUS(status)==0);
  if (!serve) return;
  int fd = socket(AF_INET,SOCK_STREAM,0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int reuse = 1;
  WXDT_CHECK(setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse))==0);
  WXDT_CHECK(bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0);
  WXDT_CHECK(listen(fd,1)==0);
  close(fd);
}
#endif
}  // namespace

void register_p4_tests() {
  register_test("p4_events","migration_rollback_revisions_retention",test_log);
  register_test("p4_watch","debounce_retry_recovery",test_watcher);
  register_test("p4_watch","multi_account_reconciliation",test_accounts);
  register_test("p4_http","auth_keep_alive_and_paging",test_rest);
  register_test("p4_sse","encrypted_source_to_sse",test_source_to_sse);
  register_test("p4_sse","resume_heartbeat_reset_lag",test_sse);
#ifndef _WIN32
  register_test("p4_http","serve_signal",[]{ test_signal(true); });
  register_test("p4_watch","watch_console",[]{ test_signal(false); });
#endif
}
}  // namespace wxdt::test
