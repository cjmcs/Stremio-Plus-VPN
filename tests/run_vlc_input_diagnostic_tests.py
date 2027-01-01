#!/usr/bin/env python3
"""Production input bridge diagnostics with mock I/O and no VLC dependency."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
source = (root / 'src/player_vlc.cpp').read_text()
types = source[source.index('#ifdef STREMIO_VLC_VPN_RESTRICTED'):source.index('int open_input(InputOwner*')]
opener = source[source.index('int open_input(InputOwner*'):source.index('void vlc_log(')]
http_open = source[source.index('extern "C" int stremio_vlc_http_open('):
                   source.index('extern "C" ssize_t stremio_vlc_input_read(')]
callback = source[source.index('extern "C" ssize_t stremio_vlc_input_read('):
                  source.index('struct Player::Vlc {')]
start = source.index('    bool start_media(double start) {')
start_end = source.index('    void clear_output()', start)
start_media = source[start:start_end]
start_guard = start_media[:start_media.index('#ifdef PLATFORM_PS5')]
assert 'if (vpn::enabled() && !kVlcVpnRestricted)' in start_guard
run = source[source.index('    void run() {'):]
assert run.index('if (!input.routing_allowed())') < run.index('instance = libvlc_new')
assert start_media.index('if (!input.routing_allowed())') < min(
    start_media.index('media = libvlc_media_new_' + kind) for kind in ('callbacks', 'path', 'location'))
assert start_media.index('libvlc_media_player_set_media') < start_media.rindex(
    'if (!input.routing_allowed())') < start_media.index('libvlc_media_player_play')
assert run.index('if (!input.routing_allowed())', run.index('while (!stop_requested)')) < run.index('recover_decoder')
prefix = r'''
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <climits>
#include <mutex>
#include <memory>
#include <string>
#include <vector>
#include <sys/types.h>
#define AVERROR(x) (-(x))
constexpr int AVERROR_EOF = -541478725, AVERROR_EXIT = -1414092869;
constexpr int AVSEEK_SIZE = 0x10000;
static unsigned source_opens;
static unsigned source_closes;
static bool allow_open, change_during_open, enable_during_open, change_during_seek;
namespace vpn {
static bool active = false, ready = true;
static uint64_t generation = 1;
bool enabled() { return active; }
bool healthy() { return ready; }
uint64_t routing_generation() { return generation; }
}
struct Download { std::string torrent_hash; };
struct Player { struct Options {
 std::string url = "https://private.example/token";
 std::shared_ptr<Download> growing_download;
 std::vector<std::string> headers;
 bool parallel = false;
}; };
static bool starts_with(const std::string& value, const char* prefix) {
 return value.compare(0, strlen(prefix), prefix) == 0;
}
static bool regular_local_file(std::string path) {
 return starts_with(path, "file://") || starts_with(path, "file:");
}
static bool http_valid_url(const std::string& url) {
 return starts_with(url, "https://") || starts_with(url, "http://");
}
static bool http_loopback_url(const std::string& url) { return starts_with(url, "http://127.0.0.1/"); }
static bool http_local_redirect_target(const std::string& url) { return http_loopback_url(url); }
static bool http_same_origin(const std::string& a, const std::string& b) {
 return a.substr(0, a.find('/', a.find("://") + 3)) == b.substr(0, b.find('/', b.find("://") + 3));
}
static std::vector<std::string> http_transport_headers(const std::vector<std::string>& source) {
 std::vector<std::string> result;
 for (const auto& h : source) if (starts_with(h, "Range:")) result.push_back(h);
 return result;
}
struct HttpMediaSession {
 struct Route {
  uint64_t generation = vpn::generation;
  bool active = vpn::active;
  bool valid() const { return generation == vpn::generation && active == vpn::active; }
 } routing;
};
static std::vector<std::string> request_headers;
struct AVIOContext {
 void* opaque; int (*read_packet)(void*, unsigned char*, int);
 int64_t (*seek)(void*, int64_t, int) = nullptr;
};
static int mock_read(void*, unsigned char*, int) { return 1; }
static int64_t mock_seek(void*, int64_t offset, int) {
 if (change_during_seek) ++vpn::generation;
 return offset;
}
static AVIOContext mock_io{nullptr, mock_read, mock_seek};
struct GrowingFileStream {
 static AVIOContext* open_avio(std::shared_ptr<Download>, std::atomic<bool>*, void*, std::string*) {
  ++source_opens; return nullptr;
 }
 static GrowingFileStream* of(AVIOContext*) { return nullptr; }
 static void close_avio(AVIOContext**) {}
 void finish_opening() {}
 std::string failure() { return "Growing input failed"; }
};
struct TorrentStream {
 static AVIOContext* open_avio(const std::string&, std::atomic<bool>*, std::string*) {
  ++source_opens; return nullptr;
 }
 static bool is_url(const std::string& url) { return starts_with(url, "torrent://"); }
 static TorrentStream* of(AVIOContext*) { return nullptr; }
 static bool is_ours(AVIOContext*) { return false; }
 static void close_avio(AVIOContext**) {}
 std::string failure() { return "Torrent input failed"; }
};
struct NetStream {
 static AVIOContext* open_avio(const std::string&, const std::vector<std::string>& headers,
                              std::atomic<bool>*, std::string*, bool, HttpMediaSession*) {
  ++source_opens;
  request_headers = headers;
  if (change_during_open) ++vpn::generation;
  if (enable_during_open) vpn::active = true;
  return allow_open ? &mock_io : nullptr;
 }
 static NetStream* of(AVIOContext*) { return nullptr; }
 struct ResponseMetadata { std::string url, content_type; };
 ResponseMetadata response_metadata() { return {}; }
 static void close_avio(AVIOContext** io) { if (*io) { ++source_closes; *io = nullptr; } }
 std::string failure() { return "HTTP input failed"; }
};
static std::vector<std::string> logs;
static void dlog(const char* format, ...) {
 char text[1024]; va_list args; va_start(args, format);
 vsnprintf(text, sizeof(text), format, args); va_end(args); logs.emplace_back(text);
}
'''
suffix = r'''
static unsigned checks, calls;
static int result;
static bool cancel_during_read, change_during_read, enable_during_read;
static void check(bool value, const char* message) {
 ++checks; if (!value) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
static int read_packet(void* opaque, unsigned char*, int size) {
 ++calls; check(size <= 256 * 1024, "bridge bounds read size");
 if (cancel_during_read) static_cast<InputOwner*>(opaque)->abort = true;
 if (change_during_read) ++vpn::generation;
 if (enable_during_read) vpn::active = true;
 return result;
}
int restricted_main();
int main() {
#ifdef STREMIO_VLC_VPN_RESTRICTED
 return restricted_main();
#endif
 unsigned char data[4]{};
 InputOwner owner;
 AVIOContext context{&owner, read_packet};
 Input input; input.owner = &owner; input.io = &context; input.strict = true;
 result = 4;
 check(stremio_vlc_input_read(&input, data, 4) == 4 && logs.empty(), "successful reads do not log");
 result = AVERROR_EOF;
 check(stremio_vlc_input_read(&input, data, 4) == 0 && stremio_vlc_input_read(&input, data, 4) == 0,
       "EOF preserves callback contract");
 check(logs.size() == 1 && logs.back().find("category=eof") != std::string::npos, "EOF logs once");
 result = AVERROR(EIO);
 check(stremio_vlc_input_read(&input, data, 4) == -1 && owner.fatal, "real I/O error remains fatal");
 stremio_vlc_input_read(&input, data, 4);
 check(logs.size() == 2 && logs.back().find("category=error") != std::string::npos, "I/O failure logs once");
 InputOwner closing; closing.cancel_reason = "stop_requested"; closing.abort = true;
 Input cancelled; cancelled.owner = &closing; cancelled.io = &context;
 const unsigned before = calls;
 check(stremio_vlc_input_read(&cancelled, data, 4) == -1 && calls == before && !closing.fatal,
       "requested stop bypasses I/O and cannot become an input failure");
 stremio_vlc_input_read(&cancelled, data, 4);
 check(logs.size() == 3 && logs.back().find("reason=stop_requested") != std::string::npos,
       "requested cancellation logs once with its fixed reason");
 InputOwner during; during.cancel_reason = "decoder_recovery";
 context.opaque = &during;
 Input blocked; blocked.owner = &during; blocked.io = &context; blocked.strict = true;
 result = AVERROR_EXIT; cancel_during_read = true;
 check(stremio_vlc_input_read(&blocked, data, 4) == -1 && !during.fatal && during.failure().empty(),
       "a cancelled blocked read cannot report a fatal source error");
 check(logs.size() == 4 && logs.back().find("abort=1") != std::string::npos &&
       logs.back().find("reason=decoder_recovery") != std::string::npos, "blocked-read cancellation is distinguished");
 for (const auto& line : logs)
  check(line.find("private.example") == std::string::npos && line.find("https://") == std::string::npos,
        "input location never enters diagnostics");
 cancel_during_read = false;
 vpn::active = true;
 for (const char* url : {"https://media.example/movie.mkv", "http://media.example/master.m3u8",
                        "file:///media/disguised.mkv", "torrent://hash", "ftp://media.example/movie",
                        "http://127.0.0.1/movie"}) {
  MediaSelection selection;
  selection.input.options.url = url;
  check(!selection.start_media(0) && selection.selected == 0 && selection.failed,
        "VPN rejects every input before any VLC media selection, including disguised manifests");
  void* opened = reinterpret_cast<void*>(1);
  int64_t size = 99;
  check(stremio_vlc_http_open(&selection.input, url, &opened, &size) == -1 &&
        opened == nullptr && size == -1 && source_opens == 0,
        "VPN top-level and nested opens reject before any transport runs");
 }
 MediaSelection growing;
 growing.input.options.growing_download = std::make_shared<Download>();
 check(!growing.start_media(0) && growing.selected == 0, "VPN rejects growing inputs before media creation");
 void* custom = nullptr; int64_t custom_size = 0;
 check(open_input(&growing.input, "file:///media/growing.mkv", true, &custom, &custom_size) == -1 &&
       source_opens == 0, "VPN growing callback cannot open disguised local manifest");
 InputOwner denied;
 Input denied_input; denied_input.owner = &denied; denied_input.io = &context;
 unsigned prior = calls;
 check(stremio_vlc_input_read(&denied_input, data, 4) == -1 && calls == prior && denied.fatal,
       "VPN callback bypasses source read");
 vpn::ready = false;
 check(stremio_vlc_input_read(&denied_input, data, 4) == -1 &&
       denied.failure().find("restricted VLC build") != std::string::npos, "unrestricted callback stays blocked");
 MediaSelection disconnected;
 check(!disconnected.start_media(0) && disconnected.selected == 0 &&
       disconnected.failed, "unrestricted VLC stays blocked when the VPN is disconnected");
 vpn::active = false; vpn::ready = true;
 MediaSelection stale_selection;
 ++vpn::generation;
 check(!stale_selection.start_media(0) && stale_selection.selected == 0 &&
       stale_selection.input.failure().find("routing changed") != std::string::npos,
       "a VPN transition blocks media selection even when VPN is off again");
 InputOwner stale;
 ++vpn::generation;
 Input stale_input; stale_input.owner = &stale; stale_input.io = &context;
 check(stremio_vlc_input_read(&stale_input, data, 4) == -1 && calls == prior && stale.fatal,
       "callback rejects stale routing generation before I/O");
 InputOwner racing;
 context.opaque = &racing;
 Input race_input; race_input.owner = &racing; race_input.io = &context;
 result = 4; change_during_read = true;
 check(stremio_vlc_input_read(&race_input, data, 4) == -1 && racing.fatal,
       "callback discards data if generation changes during I/O");
 change_during_read = false;
 context.seek = [](void*, int64_t offset, int) { ++calls; return offset; };
 prior = calls;
 check(stremio_vlc_input_seek(&stale_input, 0) == -1 && calls == prior,
       "seek rejects stale routing before touching source");
 InputOwner seek_racing;
 context.opaque = &seek_racing;
 Input seek_input; seek_input.owner = &seek_racing; seek_input.io = &context;
 context.seek = [](void*, int64_t offset, int) { ++calls; ++vpn::generation; return offset; };
 check(stremio_vlc_input_seek(&seek_input, 5) == -1 && seek_racing.fatal,
       "seek reports failure when routing changes during source I/O");
 InputOwner enabling;
 context.opaque = &enabling;
 Input enabling_input; enabling_input.owner = &enabling; enabling_input.io = &context;
 enable_during_read = true;
 check(stremio_vlc_input_read(&enabling_input, data, 4) == -1 && enabling.fatal,
       "callback discards data if VPN is enabled during source I/O");
 enable_during_read = false;
 vpn::active = false;

 allow_open = true;
 InputOwner opened_owner;
 void* opened = nullptr; int64_t size = -1;
 check(stremio_vlc_http_open(&opened_owner, "https://media.example/movie", &opened, &size) == 0 &&
       opened != nullptr, "VPN-off nested HTTP open remains available");
 stremio_vlc_input_close(opened);
 unsigned closes = source_closes;
 InputOwner open_racing;
 change_during_open = true;
 opened = reinterpret_cast<void*>(1); size = 99;
 check(stremio_vlc_http_open(&open_racing, "https://media.example/movie", &opened, &size) == -1 &&
       opened == nullptr && size == -1 && source_closes == closes + 1 && open_racing.fatal,
       "routing change during open closes the source and does not publish it");
 change_during_open = false;
 InputOwner open_enabling;
 enable_during_open = true;
 closes = source_closes; opened = reinterpret_cast<void*>(1); size = 99;
 check(stremio_vlc_http_open(&open_enabling, "https://media.example/movie", &opened, &size) == -1 &&
       opened == nullptr && size == -1 && source_closes == closes + 1 && open_enabling.fatal,
       "VPN enable during open closes the source and does not publish it");
 enable_during_open = false;
 vpn::active = false;
 MediaSelection normal;
 check(normal.start_media(0) && normal.selected == 1, "VPN-off media selection remains available");
 printf("{\"result\":\"PASS\",\"checks\":%u}\n", checks);
 return 0;
}
int restricted_main() {
 vpn::active = true; vpn::ready = true; allow_open = true;
 InputOwner owner;
 owner.options.headers = {"Authorization: test", "Range: bytes=0-1"};
 void* opened = nullptr; int64_t size = -1;
 check(stremio_vlc_http_open(&owner, "https://media.example/movie", &opened, &size) == 0 && opened,
       "restricted build routes nested HTTP opens through the shared transport under VPN");
 check(request_headers == std::vector<std::string>{"Range: bytes=0-1"},
       "cross-origin media opens do not forward add-on credentials");
 stremio_vlc_input_close(opened);
 check(stremio_vlc_http_open(&owner, "https://private.example/segment", &opened, &size) == 0 &&
       request_headers == owner.options.headers, "same-origin segments preserve add-on headers");
 stremio_vlc_input_close(opened);
 const unsigned before = source_opens;
 for (const char* url : {"http://127.0.0.1/segment", "file:///private/segment", "rtp://media.example/segment"}) {
  check(stremio_vlc_http_open(&owner, url, &opened, &size) == -1 && !opened && source_opens == before,
        "unapproved media references never open a transport");
 }
 MediaSelection healthy;
 check(healthy.start_media(0) && healthy.selected == 1, "restricted build allows VPN media selection");
 vpn::ready = false;
 MediaSelection down;
 check(!down.start_media(0) && down.selected == 0 &&
       down.input.failure().find("disconnected") != std::string::npos,
       "restricted build still fails closed when the VPN is down");
 MediaSelection offline;
 offline.input.local_only = true;
 offline.input.options.url = "file:///media/complete.mkv";
 ++vpn::generation;
 check(offline.start_media(0) && offline.selected == 1,
       "offline local playback ignores blocked transport and routing changes");
 check(stremio_vlc_http_open(&offline.input, "https://private.example/segment", &opened, &size) == -1 &&
       !opened && source_opens == before, "local playback cannot initiate an external HTTP request");
 vpn::ready = true;
 InputOwner stale;
 ++vpn::generation;
 opened = nullptr;
 check(stremio_vlc_http_open(&stale, "https://media.example/movie", &opened, &size) == -1 && !opened,
       "restricted build rejects stale routing generations");
 return 0;
}
'''
folder = root / 'build/tests/vlc-input-diagnostics'
folder.mkdir(parents=True, exist_ok=True)
harness = folder / 'harness.cpp'
selection = r'''
struct MediaSelection {
 InputOwner input;
 bool stop_requested = false;
 bool failed = false;
 unsigned selected = 0;
 void fail(const std::string&) { failed = true; }
''' + start_guard + r'''
        ++selected;
        return true;
    }
};
'''
harness.write_text(prefix + types + opener + http_open + callback + selection + suffix)
binary = folder / 'test'
restricted = folder / 'test-restricted'
for output, defines in ((binary, []), (restricted, ['-DSTREMIO_VLC_VPN_RESTRICTED=1'])):
    subprocess.run([os.environ.get('HOST_CXX', 'clang++-18'), '-std=c++20', '-O1', '-g',
                    '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-pthread', *defines,
                    str(harness), '-o', str(output)], check=True)
restricted_run = subprocess.run([str(restricted)], capture_output=True, text=True, timeout=10,
                                env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0', UBSAN_OPTIONS='halt_on_error=1'))
if restricted_run.returncode: print(restricted_run.stdout, restricted_run.stderr)
restricted_run.check_returncode()
run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10,
                     env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0', UBSAN_OPTIONS='halt_on_error=1'))
print(run.stdout, end='')
if run.returncode: print(run.stderr)
run.check_returncode()
report = json.loads(run.stdout)
report.update(scope='Production InputOwner/Input/open/read/seek callbacks and pre-media startup gate, with mocked source I/O',
              limits='VLC VPN playback is available only in the restricted VLC build; no real VLC plugins or PS5 network stack exercised.',
              sourceSha256=hashlib.sha256((root / 'src/player_vlc.cpp').read_bytes()).hexdigest())
(folder / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
