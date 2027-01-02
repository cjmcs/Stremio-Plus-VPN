#include "http.h"
#include "netstream.h"
#include "vpn.h"
#include "vpn_speed_test.h"

extern "C" {
#include <libavformat/avformat.h>
}
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

namespace {
std::atomic<bool> active{true}, ready{true};
std::atomic<uint64_t> generation{1};
std::string proxy;
std::string proxy_fixture = "fixture";
}
namespace vpn {
bool enabled() { return active.load(); }
bool healthy() { return ready.load(); }
std::string proxy_url() { return proxy; }
bool proxy_credentials(std::string& user, std::string& password) {
	user = "stremio";
	password = proxy_fixture;
	return healthy();
}
uint16_t forwarded_port() { return 0; }
uint16_t tunnel_udp_port() { return 0; }
uint64_t routing_generation() { return generation.load(); }
bool resolve_ipv4(const std::string&, std::vector<std::string>& out) {
	out.clear();
	return false;
}
}

namespace {
struct OpenAttempt {
	std::string url;
	int result;
};
std::vector<OpenAttempt> open_attempts;
int (*netstream_open)(AVFormatContext*, AVIOContext**, const char*, int, AVDictionary**) = nullptr;

int record_open(AVFormatContext* format, AVIOContext** input, const char* url,
                int flags, AVDictionary** options) {
	const int result = netstream_open(format, input, url, flags, options);
	open_attempts.push_back({url ? url : "", result});
	return result;
}

void exercise_nested_demuxer(const std::string& url, const std::string& nested_url, int expected_result) {
	NetStream::IoHooks hooks;
	hooks.credential_origin = url;
	AVFormatContext* format = avformat_alloc_context();
	assert(format);
	NetStream::install(format, &hooks);
	netstream_open = format->io_open;
	format->io_open = record_open;
	open_attempts.clear();
	std::string error;
	AVIOContext* input = NetStream::open_avio(url, {}, nullptr, &error);
	assert(input);
	format->pb = input;
	format->flags |= AVFMT_FLAG_CUSTOM_IO;
	AVDictionary* options = nullptr;
	av_dict_set(&options, "protocol_whitelist", "file", 0);
	av_dict_set(&options, "http_persistent", "0", 0);
	av_dict_set(&options, "http_multiple", "0", 0);
	// Opening may fail once the deliberately tiny media payload is probed.
	const int result = avformat_open_input(&format, url.c_str(), nullptr, &options);
	av_dict_free(&options);
	if (format) {
		(void)avformat_find_stream_info(format, nullptr);
		avformat_close_input(&format);
	}
	// With AVFMT_FLAG_CUSTOM_IO, both the open-failure and close paths leave
	// the caller-owned input alive.
	NetStream::close_avio(&input);
	bool observed = false;
	for (const auto& attempt : open_attempts) {
		if (attempt.url == nested_url) {
			observed = true;
			assert(attempt.result == expected_result);
		}
	}
	if (!observed)
		std::fprintf(stderr, "No nested open for %s (manifest %s, open result %d, attempts %zu)\n",
		             nested_url.c_str(), url.c_str(), result, open_attempts.size());
	assert(observed);
}

void exercise_successful_close() {
	const std::string url = "http://nonexistent.invalid/audio.wav";
	NetStream::IoHooks hooks;
	hooks.credential_origin = url;
	AVFormatContext* format = avformat_alloc_context();
	assert(format);
	NetStream::install(format, &hooks);
	std::string error;
	AVIOContext* input = NetStream::open_avio(url, {}, nullptr, &error);
	assert(input);
	format->pb = input;
	format->flags |= AVFMT_FLAG_CUSTOM_IO;
	const AVInputFormat* wav = av_find_input_format("wav");
	assert(wav);
	assert(avformat_open_input(&format, url.c_str(), wav, nullptr) == 0);
	avformat_close_input(&format);
	NetStream::close_avio(&input);
}
}

int main(int argc, char** argv) {
	assert(argc == 4);
	proxy = std::string("socks5h://127.0.0.1:") + argv[1];
	const std::string local = std::string("http://127.0.0.1:") + argv[2];
	setenv("NO_PROXY", "*", 1);
	setenv("no_proxy", "*", 1);
	http_init("");
	assert(!http_get("https://tls.invalid/range", 3).ok());
	http_init(argv[3]);
	assert(!http_get("https://wrong-tls.invalid/range", 3).ok());
	std::atomic<bool> cancel_speed{false};
	auto speed = vpn_speed_test::run(HttpRouting{}, cancel_speed);
	assert(speed.error.empty() && speed.latency_ms > 0 && speed.jitter_ms >= 0 &&
	       speed.download_mbps > 0 && speed.upload_mbps > 0);
	proxy_fixture = "speed-short";
	speed = vpn_speed_test::run(HttpRouting{}, cancel_speed);
	assert(speed.error == "Incomplete speed test download." && speed.download_mbps == 0);
	proxy_fixture = "speed-large";
	speed = vpn_speed_test::run(HttpRouting{}, cancel_speed);
	assert(speed.error == "Download: Response was larger than expected." && speed.download_mbps == 0);
	proxy_fixture = "speed-redirect";
	speed = vpn_speed_test::run(HttpRouting{}, cancel_speed);
	assert(speed.error == "Latency: HTTP 302");
	proxy_fixture = "speed-no-request";
	cancel_speed = true;
	speed = vpn_speed_test::run(HttpRouting{}, cancel_speed);
	assert(speed.error == "Latency: Test cancelled.");
	cancel_speed = false;
	active = false;
	speed = vpn_speed_test::run(HttpRouting{}, cancel_speed);
	assert(speed.error == "VPN connection unavailable.");
	active = true;
	for (const bool user_cancel : {false, true}) {
		proxy_fixture = user_cancel ? "speed-cancel" : "speed-abort";
		const HttpRouting speed_route;
		std::thread interrupt_speed([&] {
			std::this_thread::sleep_for(std::chrono::milliseconds(300));
			if (user_cancel) cancel_speed = true;
			else ++generation;
		});
		speed = vpn_speed_test::run(speed_route, cancel_speed);
		interrupt_speed.join();
		assert(speed.error == (user_cancel ? "Latency: Test cancelled." : "Latency: VPN connection changed."));
		cancel_speed = false;
	}
	proxy_fixture = "fixture";
	auto response = http_get("http://nonexistent.invalid/test", 5);
	assert(response.ok() && response.body == "ok");
	response = http_get("http://evil.127.0.0.1/test", 5);
	assert(response.ok() && response.body == "ok");
	response = http_get("http://nonexistent.invalid/redirect", 5);
	assert(!response.ok());
	response = http_get("http://nonexistent.invalid/redirect-local", 5);
	assert(!response.ok());
	response = http_get("http://nonexistent.invalid/relative", 5);
	assert(response.ok() && response.body == "ok");
	response = http_get_no_redirect("http://nonexistent.invalid/fixed-origin", 5, {}, 256);
	assert(response.status == 302 && !response.ok());
	response = http_post_json_no_redirect("http://nonexistent.invalid/pairing", R"({"device_code":"loopback-demo"})", 5, 256);
	assert(response.status == 307 && !response.ok());
	response = http_get("http://nonexistent.invalid/cross", 5, nullptr,
	                    {"Authorization: secret", "Cookie: session=secret", "X-API-Key: secret",
	                     "Range: bytes=0-1"});
	assert(response.ok() && response.body == "ok");
	response = http_get("http://nonexistent.invalid/relative", 5, nullptr,
	                    {"Authorization: secret", "Cookie: session=secret"});
	assert(response.ok() && response.body == "ok");
	const std::string authenticated = std::string("http://") + "user" + ":" + "password" + "@" + "nonexistent.invalid";
	response = http_get(authenticated + "/relative", 5);
	assert(response.ok() && response.body == "ok");
	response = http_get(authenticated + "/cross", 5);
	assert(response.ok() && response.body == "ok");
	response = http_get("http://nonexistent.invalid/no-location", 5);
	assert(response.status == 302 && response.body == "explanation" && response.etag == "\"tag\"");
	response = http_get("http://nonexistent.invalid/delay-redirect", 1);
	assert(!response.ok());
	response = http_post_json("http://nonexistent.invalid/post302", "{\"v\":1}", 5);
	assert(response.ok() && response.body == "ok");
	response = http_post_json("http://nonexistent.invalid/post307", "{\"v\":1}", 5);
	assert(response.ok() && response.body == "ok");
	// Generous timeout: the redirect cap, not the clock, must end this chain.
	response = http_get("http://nonexistent.invalid/loop", 30);
	assert(!response.ok());
	ready = false;
	response = http_get("http://nonexistent.invalid/test", 5);
	assert(!response.ok());
	// VPN mode refuses loopback HTTP too: a local service could relay it.
	response = http_get(local + "/test", 5);
	assert(!response.ok() && response.error == "VPN routing unavailable");
	response = http_get(local + "/redirect", 5);
	assert(!response.ok());
	assert(http_loopback_url(local) && http_loopback_url("http://[::1]:90/"));
	assert(!http_loopback_url("http://localhost/") && !http_loopback_url("http://127.0.0.1.evil.invalid/"));
	assert(http_local_redirect_target("http://127.1/") &&
	       http_local_redirect_target("http://[0:0:0:0:0:0:0:1]/") &&
	       http_local_redirect_target("http://localhost./"));
	active = false;
	response = http_get(std::string("http://localhost:") + argv[2] + "/redirect-loopback", 5);
	assert(response.ok() && response.body == "local");
	std::string local_error;
	auto* local_io = NetStream::open_avio(local + "/test", {}, nullptr, &local_error);
	assert(local_io);
	unsigned char local_bytes[8]{};
	assert(local_io->read_packet(local_io->opaque, local_bytes, sizeof(local_bytes)) == 5);
	NetStream::close_avio(&local_io);
	active = true;
	assert(!NetStream::open_avio(local + "/test", {}, nullptr, &local_error));
	ready = true;
	response = http_get(local + "/test", 5);
	assert(!response.ok() && response.error == "VPN routing unavailable");
	assert(!NetStream::open_avio(local + "/redirect", {}, nullptr, &local_error));
	std::thread change([] {
		std::this_thread::sleep_for(std::chrono::milliseconds(300));
		++generation;
	});
	response = http_get("http://nonexistent.invalid/slow", 5);
	change.join();
	assert(!response.ok() && response.body.empty());
	proxy = "socks5h://proxy.invalid:1234";
	response = http_get("http://nonexistent.invalid/test", 5);
	assert(!response.ok());
	proxy = std::string("socks5h://127.0.0.1:") + argv[1];
	std::string error;
	auto* io = NetStream::open_avio("http://nonexistent.invalid/test", {}, nullptr, &error);
	assert(io);
	unsigned char bytes[8]{};
	assert(io->read_packet(io->opaque, bytes, sizeof(bytes)) == 2);
	assert(std::string(reinterpret_cast<char*>(bytes), 2) == "ok");
	HttpMediaSession media;
	auto* tls = NetStream::open_avio("https://tls.invalid/range", {}, nullptr, &error, false, &media);
	assert(tls && tls->read_packet(tls->opaque, bytes, sizeof(bytes)) == 2 &&
	       std::string(reinterpret_cast<char*>(bytes), 2) == "hi");
	assert(tls->seek(tls->opaque, 24 * 1024 * 1024, SEEK_SET) == 24 * 1024 * 1024);
	assert(tls->read_packet(tls->opaque, bytes, sizeof(bytes)) == 2 &&
	       std::string(reinterpret_cast<char*>(bytes), 2) == "ok");
	NetStream::close_avio(&tls);
	auto* master = NetStream::open_avio("http://nonexistent.invalid/media-redirect", {}, nullptr, &error, false, &media);
	assert(master);
	const auto metadata = NetStream::of(master)->response_metadata();
	assert(metadata.url == "http://nonexistent.invalid/media/master.m3u8" &&
	       metadata.content_type == "application/vnd.apple.mpegurl");
	NetStream::close_avio(&master);
	for (const char* url : {"http://nonexistent.invalid/media/segment-same.ts",
	                        "http://other.invalid/media/segment-cross.ts"}) {
		auto* segment = NetStream::open_avio(url, {}, nullptr, &error, false, &media);
		assert(segment && segment->read_packet(segment->opaque, bytes, sizeof(bytes)) == 2);
		NetStream::close_avio(&segment);
	}
	HttpMediaSession reusable;
	for (const char* url : {"http://nonexistent.invalid/pool-one", "http://nonexistent.invalid/pool-two"}) {
		auto* segment = NetStream::open_avio(url, {}, nullptr, &error, false, &reusable);
		assert(segment && segment->read_packet(segment->opaque, bytes, sizeof(bytes)) == 2);
		assert(segment->read_packet(segment->opaque, bytes, sizeof(bytes)) == AVERROR_EOF);
		NetStream::close_avio(&segment);
	}
	AVFormatContext* format = avformat_alloc_context();
	NetStream::IoHooks hooks;
	hooks.credential_origin = "http://nonexistent.invalid/test";
	hooks.headers = {"Authorization: secret", "Cookie: session=secret", "X-API-Key: secret"};
	NetStream::install(format, &hooks);
	AVIOContext* nested = nullptr;
	assert(format->io_open(format, &nested, "ftp://nonexistent.invalid/file", AVIO_FLAG_READ, nullptr) < 0);
	assert(format->io_open(format, &nested, "file:///etc/passwd", AVIO_FLAG_READ, nullptr) < 0);
	AVDictionary* options = nullptr;
	av_dict_set(&options, "protocol_whitelist", "file", 0);
	assert(avio_open2(&nested, "http://nonexistent.invalid/test", AVIO_FLAG_READ, nullptr, &options) < 0);
	av_dict_free(&options);
	assert(format->io_open(format, &nested, "http://nonexistent.invalid/nested-same", AVIO_FLAG_READ, nullptr) == 0);
	assert(nested->read_packet(nested->opaque, bytes, sizeof(bytes)) == 2);
	format->io_close2(format, nested);
	nested = nullptr;
	assert(format->io_open(format, &nested, "http://other.invalid/nested-cross", AVIO_FLAG_READ, nullptr) == 0);
	assert(nested->read_packet(nested->opaque, bytes, sizeof(bytes)) == 2);
	format->io_close2(format, nested);
	nested = nullptr;
	assert(format->io_open(format, &nested, (local + "/test").c_str(), AVIO_FLAG_READ, nullptr) < 0);
	// Exercise real libavformat HLS and DASH demuxers. Their manifests are
	// fetched through the main AVIOContext and their media requests re-enter
	// io_open, where the VPN routing and protocol restrictions are applied.
	exercise_nested_demuxer("http://nonexistent.invalid/hls.m3u8",
	                       "http://nonexistent.invalid/segment.ts", 0);
#if LIBAVFORMAT_VERSION_MAJOR >= 62
	exercise_nested_demuxer("http://nonexistent.invalid/dash.mpd",
	                       "http://nonexistent.invalid/segment.mp4", 0);
#else
	std::fprintf(stderr, "SKIP DASH: FFmpeg before 8 uses avio_open2 directly for DASH fragments\n");
#endif
	// A remote HLS playlist cannot redirect a nested segment request onto the
	// local network.
	exercise_nested_demuxer("http://nonexistent.invalid/hls-redirect.m3u8",
	                       "http://nonexistent.invalid/redirect-segment.ts", AVERROR(EIO));
	exercise_nested_demuxer("http://nonexistent.invalid/hls-direct.m3u8",
	                       local + "/direct-bypass.ts", AVERROR(EACCES));
	exercise_successful_close();
	++generation;
	assert(!NetStream::open_avio("http://nonexistent.invalid/stale-media", {}, nullptr, &error, false, &media));
	assert(io->read_packet(io->opaque, bytes, sizeof(bytes)) < 0);
	assert(format->io_open(format, &nested, "http://nonexistent.invalid/test", AVIO_FLAG_READ, nullptr) < 0);
	NetStream::close_avio(&io);
	avformat_free_context(format);
}
