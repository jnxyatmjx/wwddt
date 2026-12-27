#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "core/http_server.h"
#include "core/rest.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <algorithm>
#include <atomic>
#include <iostream>
#include <list>

namespace wxdt {
namespace {
using namespace std::chrono;
using Clock = steady_clock;
namespace fs = std::filesystem;
constexpr std::size_t header_limit = 16384;

#ifdef _WIN32
using Socket = SOCKET;
using AddrLen = int;
constexpr Socket invalid = INVALID_SOCKET;
struct SocketRuntime {
  WSADATA data{};
  bool ok = WSAStartup(MAKEWORD(2,2), &data) == 0;
  ~SocketRuntime() { if (ok) WSACleanup(); }
};
void close_socket(Socket fd) { closesocket(fd); }
bool nonblocking(Socket fd) {
  u_long one = 1;
  return ioctlsocket(fd, FIONBIO, &one) == 0;
}
int ready(Socket fd, bool write, int ms) {
  WSAPOLLFD item{fd, static_cast<short>(write ? POLLWRNORM : POLLRDNORM), 0};
  return WSAPoll(&item, 1, ms);
}
constexpr int send_flags = 0;
#else
using Socket = int;
using AddrLen = socklen_t;
constexpr Socket invalid = -1;
struct SocketRuntime { bool ok = true; };
void close_socket(Socket fd) { ::close(fd); }
bool nonblocking(Socket fd) {
  int flags = fcntl(fd, F_GETFL);
  return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
int ready(Socket fd, bool write, int ms) {
  pollfd item{fd, static_cast<short>(write ? POLLOUT : POLLIN), 0};
  return poll(&item, 1, ms);
}
constexpr int send_flags = MSG_NOSIGNAL;
#endif

Error failure(const char* msg) {
  return {ErrorLayer::Service, ErrorCode::IoError, msg};
}

Result<SecureBuffer> token_file(const fs::path& path) {
  std::error_code ec;
  if (!fs::exists(path,ec) && !ec) {
    SecureBuffer random(32);
    if (RAND_bytes(random.data(),32) != 1) return failure("Token generation failed");
    auto tmp = private_staging_dir(path.parent_path());
    if (!tmp) return tmp.error();
    auto staged = tmp.value() / "token";
    auto value = bytes_to_hex(random.span()) + "\n";
    auto result = write_private_file_atomic(staged,
        {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()});
    secure_zero_string(value);
    if (result) result = publish_private_file(staged,path,false);
    fs::remove_all(tmp.value(),ec);
    if (!result && !fs::exists(path,ec)) return failure("Token creation failed");
  }
  if (auto r = verify_private_permissions(path,false); !r)
    return Error{ErrorLayer::Service,ErrorCode::InsecurePermissions,"Insecure token file"};
  auto bytes = read_shared_file_prefix(path, 1027);
  if (!bytes) return failure("Cannot read token file");
  auto& raw = bytes.value();
  if (raw.empty()) return failure("Invalid token file");
  SecureBuffer token(raw.data(), raw.size());
  secure_zero(raw.data(), raw.size());
  auto s = token.as_string_view();
  if (!s.empty() && s.back() == '\n') s.remove_suffix(1);
  if (!s.empty() && s.back() == '\r') s.remove_suffix(1);
  if (s.empty() || s.size() > 1024 ||
      !std::all_of(s.begin(),s.end(),[](unsigned char ch){ return ch > 32 && ch < 127; }))
    return failure("Invalid token file");
  return SecureBuffer(token.data(),s.size());
}

std::string lower(std::string_view input) {
  std::string text(input);
  for (char& c : text) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a'-'A'));
  return text;
}

struct Request {
  std::string method;
  std::string target;
  std::map<std::string,std::string> headers;
  bool parse(std::string_view bytes) {
    auto end = bytes.find("\r\n");
    auto line = bytes.substr(0,end);
    if (end == bytes.npos || line.size() < 14 || line.substr(line.size()-9) != " HTTP/1.1")
      return false;
    std::size_t target_off = 0;
    if (line.substr(0,5) == "GET /") {
      method = "GET";
      target_off = 4;
    } else if (line.substr(0,6) == "HEAD /") {
      method = "HEAD";
      target_off = 5;
    } else {
      return false;
    }
    target = line.substr(target_off, line.size() - 9 - target_off);
    if (target.empty() || target.front() != '/') return false;
    for (unsigned char c : target) if (c <= 32 || c == 127 || c == '#') return false;
    bytes.remove_prefix(end+2);
    while (!bytes.empty()) {
      end = bytes.find("\r\n");
      if (end == bytes.npos) return false;
      line = bytes.substr(0,end);
      bytes.remove_prefix(end+2);
      auto sep = line.find(':');
      if (sep == line.npos || sep == 0) return false;
      auto name = lower(line.substr(0,sep));
      if (name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~") != name.npos)
        return false;
      line.remove_prefix(sep+1);
      while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.remove_prefix(1);
      while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.remove_suffix(1);
      for (unsigned char c : line) if (c < 32 || c == 127) return false;
      if (!headers.emplace(name,line).second) return false;
    }
    return headers.count("host") && !headers.count("transfer-encoding") &&
        (!headers.count("content-length") || headers.at("content-length") == "0");
  }
};

std::string frame(const Event& e) {
  return "id: " + std::to_string(e.cursor) + "\nevent: " + e.type + "\ndata: " + e.data + "\n\n";
}
}  // namespace

struct HttpServer::Impl {
  Watcher& watcher;
  HttpOptions cfg;
  SocketRuntime runtime;
  SecureBuffer token;
  Socket listener = invalid;
  std::string authority;
  std::atomic<bool> stopping{false};
  std::thread acceptor;

  Impl(Watcher& w, HttpOptions options) : watcher(w), cfg(std::move(options)) {}
  ~Impl() { stop(); }

  Result<std::uint16_t> start() {
    if (!runtime.ok || listener != invalid || stopping || !cfg.max_connections ||
        !cfg.queue_capacity || cfg.heartbeat.count() <= 0 || cfg.timeout.count() <= 0)
      return failure("Invalid HTTP settings or socket initialization failed");
    sockaddr_storage addr{};
    auto& v4 = reinterpret_cast<sockaddr_in&>(addr);
    auto& v6 = reinterpret_cast<sockaddr_in6&>(addr);
    bool loopback;
    AddrLen size;
    if (inet_pton(AF_INET,cfg.bind.c_str(),&v4.sin_addr) == 1) {
      v4.sin_family = AF_INET;
      v4.sin_port = htons(cfg.port);
      loopback = (ntohl(v4.sin_addr.s_addr) >> 24) == 127;
      size = sizeof(v4);
      authority = cfg.bind;
    } else if (inet_pton(AF_INET6,cfg.bind.c_str(),&v6.sin6_addr) == 1) {
      v6.sin6_family = AF_INET6;
      v6.sin6_port = htons(cfg.port);
      loopback = IN6_IS_ADDR_LOOPBACK(&v6.sin6_addr);
      size = sizeof(v6);
      authority = "[" + lower(cfg.bind) + "]";
    } else return Error{ErrorLayer::Usage, ErrorCode::InvalidArgument,"Expected numeric bind address"};
    if (!loopback)
      std::cerr << "WARNING! NON-LOOPBACK HTTP WITHOUT TLS. Bearer token and chat data may be exposed.\n";

    auto key = token_file(cfg.token_file);
    if (!key) return key.error();
    token = std::move(key.value());
    listener = ::socket(addr.ss_family,SOCK_STREAM,IPPROTO_TCP);
#ifndef _WIN32
    // Permit a restart while previous accepted connections are in TIME_WAIT.
    int reuse = 1;
    if (listener != invalid) setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#endif
    auto* raw = reinterpret_cast<sockaddr*>(&addr);
    if (listener == invalid || !nonblocking(listener) || ::bind(listener,raw,size) != 0 ||
        ::listen(listener, SOMAXCONN) != 0 || getsockname(listener,raw,&size) != 0)
      return failure("Cannot bind HTTP listener");
    cfg.port = ntohs(addr.ss_family == AF_INET ? v4.sin_port : v6.sin6_port);
    authority += ":" + std::to_string(cfg.port);
    acceptor = std::thread(&Impl::accept_loop,this);
    return cfg.port;
  }

  void stop() {
    stopping = true;
    if (acceptor.joinable()) acceptor.join();
    if (listener != invalid) close_socket(listener);
    listener = invalid;
  }

  bool wait_io(Socket fd, bool write, Clock::time_point deadline) const {
    while (!stopping) {
      auto remaining = ceil<milliseconds>(deadline-Clock::now());
      if (remaining.count() <= 0) return false;
      int r = ready(fd,write,static_cast<int>(std::min(remaining,milliseconds(100)).count()));
      if (r) return r > 0;
    }
    return false;
  }

  bool send_all(Socket fd, std::string_view bytes) const {
    auto deadline = Clock::now() + cfg.timeout;
    while (!bytes.empty() && wait_io(fd,true,deadline)) {
      auto n = ::send(fd,bytes.data(),static_cast<int>(std::min<std::size_t>(65536,bytes.size())),send_flags);
      if (n <= 0) return false;
      bytes.remove_prefix(static_cast<std::size_t>(n));
    }
    return bytes.empty();
  }

  bool respond(Socket fd, const Response& r, bool close) const {
    const char* reason = r.status == 200 ? "OK" :
        r.status == 206 ? "Partial Content" :
        r.status == 304 ? "Not Modified" :
        r.status == 400 ? "Bad Request" :
        r.status == 401 ? "Unauthorized" :
        r.status == 404 ? "Not Found" :
        r.status == 409 ? "Conflict" :
        r.status == 416 ? "Range Not Satisfiable" :
        r.status == 503 ? "Service Unavailable" : "Internal Server Error";
    std::string header = "HTTP/1.1 " + std::to_string(r.status) + " " + reason;
    if (r.status != 304) {
      const std::string& ct =
          r.content_type.empty() ? std::string("application/json; charset=utf-8") : r.content_type;
      header += "\r\nContent-Type: " + ct;
    }
    header += "\r\nCache-Control: " + (r.cache_control.empty() ? std::string("no-store") : r.cache_control) +
              "\r\nX-Content-Type-Options: nosniff";
    for (const auto& [hk, hv] : r.headers) {
      header += "\r\n" + hk + ": " + hv;
    }
    if (!r.omit_content_length) {
      const std::uint64_t clen =
          r.has_content_length_override ? r.content_length_override : r.body.size();
      header += "\r\nContent-Length: " + std::to_string(clen);
    }
    if (r.status == 401) header += "\r\nWWW-Authenticate: Bearer";
    header += (close ? "\r\nConnection: close\r\n\r\n" : "\r\nConnection: keep-alive\r\n\r\n");

    if (r.suppress_body) {
      return send_all(fd, header);
    }
    if (!r.stream_file.empty()) {
      std::uint64_t off = r.stream_offset;
      std::uint64_t rem = r.stream_length;
      const std::size_t first_want = static_cast<std::size_t>(std::min<std::uint64_t>(rem, 65536));
      auto first_chunk = read_shared_file_range(r.stream_file, off, first_want);
      if (!first_chunk.ok() || first_chunk.value().size() != first_want) {
        return respond(fd, http_error(404), true);
      }
      if (!send_all(fd, header)) return false;
      if (first_want > 0 &&
          !send_all(fd, std::string_view(
                            reinterpret_cast<const char*>(first_chunk.value().data()), first_want))) {
        return false;
      }
      off += first_want;
      rem -= first_want;
      while (rem > 0) {
        const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(rem, 65536));
        auto chunk = read_shared_file_range(r.stream_file, off, want);
        if (!chunk.ok() || chunk.value().size() != want) return false;
        if (!send_all(fd, std::string_view(
                              reinterpret_cast<const char*>(chunk.value().data()), want))) {
          return false;
        }
        off += want;
        rem -= want;
      }
      return true;
    }
    if (r.body.size() <= 16384) return send_all(fd, header + r.body);
    return send_all(fd,header) && send_all(fd,r.body);
  }

  bool local_host(Socket fd, const std::string& host) const {
    const auto port = ":" + std::to_string(cfg.port);
    if (host == authority || host == "localhost"+port || host == "127.0.0.1"+port ||
        host == "[::1]"+port) return true;
    // A wildcard listener can receive connections on several local interfaces.
    // Only accept the numeric address actually used by this connection.
    sockaddr_storage local{};
    AddrLen len = sizeof(local);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) != 0) return false;
    char ip[INET6_ADDRSTRLEN]{};
    if (local.ss_family == AF_INET) {
      auto& v4 = reinterpret_cast<sockaddr_in&>(local);
      return inet_ntop(AF_INET,&v4.sin_addr,ip,sizeof(ip)) && host == ip + port;
    }
    auto& v6 = reinterpret_cast<sockaddr_in6&>(local);
    return inet_ntop(AF_INET6,&v6.sin6_addr,ip,sizeof(ip)) && host == "["+lower(ip)+"]"+port;
  }

  Response handle(Socket fd, Request& request) {
    auto apply_head = [&](Response r) {
      if (request.method == "HEAD" && !r.suppress_body && !r.stream) {
        r.has_content_length_override = true;
        r.content_length_override = r.body.size();
        r.suppress_body = true;
      }
      return r;
    };
    auto& h = request.headers;
    auto host = lower(h["host"]);
    if (!local_host(fd, host) || (h.count("origin") && lower(h["origin"]) != "http://"+host))
      return apply_head(http_error(400));
    if (request.target == "/healthz")
      return apply_head({200, "{\"alive\":true,\"version\":\"" WXDT_VERSION "\"}"});
    auto& auth = h["authorization"];
    if (auth.size() != token.size()+7 || lower(auth.substr(0,7)) != "bearer " ||
        CRYPTO_memcmp(auth.data()+7,token.data(),token.size()) != 0)
      return apply_head(http_error(401));
    return route(watcher, request.method, request.target, h, stopping);
  }

  void events(Socket fd, std::optional<std::int64_t> cursor) {
    auto reader = Store::open_readonly(watcher.path());
    if (!reader) { respond(fd,http_error(500),true); return; }
    auto& db = reader.value().db();
    auto subscribed = watcher.bus().subscribe(db,cfg.queue_capacity);
    if (!subscribed) { respond(fd,http_error(503),true); return; }
    auto& sub = *subscribed.value();
    const auto high = sub.boundary();
    if (cursor && *cursor > high) { respond(fd,http_error(400),true); return; }
    if (!send_all(fd,"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                     "Cache-Control: no-store\r\nConnection: close\r\n\r\n")) return;
    // The subscription already owns all cursors > high. Never hold a SQLite
    // snapshot while waiting for TCP to drain.
    auto after = cursor.value_or(high);
    while (!stopping && after < high) {
      auto batch = read_events(db,after,high);
      if (!batch) return;
      if (batch.value().empty()) break;
      for (auto& e : batch.value()) {
        if (!send_all(fd,frame(e)) || e.type == "sync.reset") return;
        after = e.cursor;
      }
    }
    auto beat = Clock::now() + cfg.heartbeat;
    while (!stopping) {
      auto item = sub.next(std::min(milliseconds(100),ceil<milliseconds>(beat-Clock::now())));
      if (item) {
        if (item->type == "stream.lag") {
          send_all(fd,"id: " + std::to_string(after) + "\nevent: stream.lag\ndata: {\"resume_from\":" + std::to_string(after) + "}\n\n");
          return;
        }
        if (!send_all(fd,frame(*item)) || item->type == "sync.reset") return;
        after = item->cursor;
      } else if (Clock::now() >= beat) {
        if (!send_all(fd,": heartbeat\n\n")) return;
      } else {
        if (ready(fd,false,0) > 0) return;
        continue;
      }
      beat = Clock::now()+cfg.heartbeat;
    }
  }

  void client(Socket fd) {
    std::string pending;
    while (!stopping) {
      auto deadline = Clock::now() + cfg.timeout;
      auto end = pending.find("\r\n\r\n");
      while (end == pending.npos) {
        if (pending.size() >= header_limit) { respond(fd,http_error(400),true); return; }
        if (!wait_io(fd,false,deadline)) return;
        char buf[4096];
        auto n = ::recv(fd,buf,static_cast<int>(sizeof(buf)),0);
        if (n <= 0) return;
        pending.append(buf,static_cast<std::size_t>(n));
        end = pending.find("\r\n\r\n");
      }
      Request request;
      if (end+4 > header_limit || !request.parse(std::string_view(pending).substr(0,end+2))) {
        respond(fd,http_error(400),true);
        return;
      }
      secure_zero(pending.data(),end+4);
      pending.erase(0,end+4);
      auto result = handle(fd, request);
      secure_zero_string(request.headers["authorization"]);
      if (result.stream) { events(fd,result.cursor); return; }
      bool close = lower(request.headers["connection"]).find("close") != std::string::npos;
      if (!respond(fd,result,close) || close) return;
    }
  }

  void accept_loop() {
    struct Worker { std::thread thread; std::atomic<bool> done{false}; };
    std::list<Worker> workers;
    while (!stopping) {
      for (auto it = workers.begin(); it != workers.end();) {
        if (it->done) {
          it->thread.join();
          it = workers.erase(it);
        } else ++it;
      }
      if (ready(listener,false,100) <= 0 || stopping) continue;
      auto fd = ::accept(listener,nullptr,nullptr);
      if (fd == invalid) continue;
      if (!nonblocking(fd) || workers.size() >= cfg.max_connections) {
        close_socket(fd);
        continue;
      }
      auto& worker = workers.emplace_back();
      try {
        worker.thread = std::thread([this,fd,&worker] {
          try { client(fd); } catch (const std::exception&) { /* isolate connection */ }
          close_socket(fd);
          worker.done = true;
        });
      } catch (const std::system_error&) {
        close_socket(fd);
        workers.pop_back();
      }
    }
    for (auto& worker : workers) worker.thread.join();
  }
};

HttpServer::HttpServer(Watcher& watcher, HttpOptions options)
    : impl_(std::make_unique<Impl>(watcher,std::move(options))) {}
HttpServer::~HttpServer() = default;
Result<std::uint16_t> HttpServer::start() { return impl_->start(); }
void HttpServer::stop() { impl_->stop(); }
}  // namespace wxdt
