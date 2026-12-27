#include "http.h"
#include "netstream.h"
#include "vpn.h"

extern "C" {
#include <libavformat/avformat.h>
}
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <string>
#include <thread>

namespace {
std::atomic<bool> active{true}, ready{true};
std::atomic<uint64_t> generation{1};
std::string proxy;
}
namespace vpn {
bool enabled() { return active.load(); }
bool healthy() { return ready.load(); }
std::string proxy_url() { return proxy; }
uint64_t routing_generation() { return generation.load(); }
}

int main(int argc, char** argv) {
	assert(argc == 3);
	proxy = std::string("socks5h://127.0.0.1:") + argv[1];
	const std::string local = std::string("http://127.0.0.1:") + argv[2];
	setenv("NO_PROXY", "*", 1);
	setenv("no_proxy", "*", 1);
	http_init("");
	auto response = http_get("http://nonexistent.invalid/test", 5);
	assert(response.ok() && response.body == "ok");
	response = http_get("http://evil.127.0.0.1/test", 5);
	assert(response.ok() && response.body == "ok");
	response = http_get("http://nonexistent.invalid/redirect", 5);
	assert(!response.ok());
	response = http_get("http://nonexistent.invalid/redirect-local", 5);
	assert(response.status == 302 && !response.ok());
	ready = false;
	response = http_get("http://nonexistent.invalid/test", 5);
	assert(!response.ok());
	response = http_get(local + "/test", 5);
	assert(response.ok() && response.body == "local");
	response = http_get(local + "/redirect", 5);
	assert(response.status == 302 && !response.ok());
	assert(http_loopback_url(local) && http_loopback_url("http://[::1]:90/"));
	assert(!http_loopback_url("http://localhost/") && !http_loopback_url("http://127.0.0.1.evil.invalid/"));
	std::string local_error;
	auto* local_io = NetStream::open_avio(local + "/test", {}, nullptr, &local_error);
	assert(local_io);
	unsigned char local_bytes[8]{};
	assert(local_io->read_packet(local_io->opaque, local_bytes, sizeof(local_bytes)) == 5);
	NetStream::close_avio(&local_io);
	ready = true;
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
	AVFormatContext* format = avformat_alloc_context();
	NetStream::IoHooks hooks;
	NetStream::install(format, &hooks);
	AVIOContext* nested = nullptr;
	assert(format->io_open(format, &nested, "ftp://nonexistent.invalid/file", AVIO_FLAG_READ, nullptr) < 0);
	assert(format->io_open(format, &nested, "file:///etc/passwd", AVIO_FLAG_READ, nullptr) < 0);
	AVDictionary* options = nullptr;
	av_dict_set(&options, "protocol_whitelist", "file", 0);
	assert(avio_open2(&nested, "http://nonexistent.invalid/test", AVIO_FLAG_READ, nullptr, &options) < 0);
	av_dict_free(&options);
	assert(format->io_open(format, &nested, "http://nonexistent.invalid/test", AVIO_FLAG_READ, nullptr) == 0);
	assert(nested->read_packet(nested->opaque, bytes, sizeof(bytes)) == 2);
	format->io_close2(format, nested);
	nested = nullptr;
	++generation;
	assert(io->read_packet(io->opaque, bytes, sizeof(bytes)) < 0);
	assert(format->io_open(format, &nested, "http://nonexistent.invalid/test", AVIO_FLAG_READ, nullptr) < 0);
	NetStream::close_avio(&io);
	avformat_free_context(format);
}
