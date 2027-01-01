#include "usenet/media.h"
#include "usenet/nntp.h"
#include "usenet/nzb.h"
#include "usenet/yenc.h"
#include "torbox.h"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

extern "C" {
#include <libavformat/avio.h>
}

namespace {
std::atomic<bool> active{true}, ready{true};
std::atomic<uint64_t> generation{1};
std::string proxy;

void test_nzb() {
	using namespace usenet;
	Nzb nzb;
	assert(parse_nzb("<?xml version='1.0' encoding='UTF-8'?>\n"
	                 "<!DOCTYPE nzb PUBLIC '-//newzBin//DTD NZB 1.1//EN' 'http://www.newzbin.com/nzb.dtd'>"
	                 "<!--producer--><nzb xmlns='http://www.newzbin.com/DTD/2003/nzb'>"
	                 "<head><meta type='name'><![CDATA[Some <release>]]></meta></head>"
	                 "<file subject='Example &#xE9; &quot;clip.mkv&quot; &gt;'>"
	                 "<groups><group>alt.binaries.fixture</group></groups><segments>"
	                 "<segment number='2' bytes='91'> &lt;second@fixture&gt; </segment>"
	                 "<segment number='1' bytes='120'>first&#64;fixture</segment>"
	                 "</segments></file></nzb>", nzb));
	assert(nzb.files.size() == 1 && nzb.files[0].subject == "Example \xc3\xa9 \"clip.mkv\" >");
	assert(nzb.files[0].segments.size() == 2 && nzb.files[0].segments[0].id == "first@fixture" &&
	       nzb.files[0].segments[1].id == "second@fixture" && nzb.files[0].segments[1].encoded_bytes == 91);
	const std::string open = "<nzb><file subject='clip.mkv'><segments>", close = "</segments></file></nzb>";
	const std::string first = "<segment number='1' bytes='1'>first@fixture</segment>";
	assert(!parse_nzb(open + first + first + close, nzb) && nzb.files.empty());
	assert(!parse_nzb(open + "<segment number='100000' bytes='1'>sparse</segment>" + close, nzb));
	assert(!parse_nzb(open + "<segment number='1' bytes='4294967297'>overflow</segment>" + close, nzb));
	assert(!parse_nzb(open + "<segment number='1' bytes='42'>bad&#x0d;QUIT</segment>" + close, nzb));
	assert(!parse_nzb(open + "<segment number='1' bytes='42'>&external;</segment>" + close, nzb));
	assert(!parse_nzb("<!DOCTYPE nzb [<!ENTITY external SYSTEM 'file:///fixture'>]>" + open + first + close, nzb));
	assert(!parse_nzb(open + first + "</segments></film></nzb>", nzb));
	assert(!parse_nzb(open + first + close + "<nzb/>", nzb));
	assert(!parse_nzb(std::string(kMaxNzbBytes + 1, ' '), nzb));
}

void test_yenc() {
	using namespace usenet;
	YencPart part;
	assert(decode_yenc("Optional article text\r\n=ybegin line=128 size=4 name=fixture data.bin\r\n"
	                   "..=}=@\x17\r\n=yend size=4 crc32=b99fa93e\r\n", part));
	assert(part.number == 0 && part.offset == 0 && part.file_size == 4 && part.name == "fixture data.bin");
	assert(part.data == std::vector<uint8_t>({4, 19, 214, 237}));
	const std::string start = "=ybegin part=2 total=3 line=128 size=10 name=clip.mkv\r\n";
	const std::string valid = "=ypart begin=5 end=7\r\n\x8b\x8c\x8d\r\n";
	const std::string footer = "=yend size=3 part=2 pcrc32=352441c2\r\n";
	assert(decode_yenc(start + valid + footer, part));
	assert(part.number == 2 && part.total == 3 && part.offset == 4 && part.file_size == 10 &&
	       std::string(part.data.begin(), part.data.end()) == "abc");
	assert(!decode_yenc(start + valid + "=yend size=3 part=2 pcrc32=352441c3\r\n", part) && part.data.empty());
	assert(!decode_yenc(start + valid + "=yend size=3 crc32=352441c2\r\n", part));
	assert(!decode_yenc(start + valid, part));
	assert(!decode_yenc(start + "=ypart begin=0 end=2\r\n\x8b\x8c\x8d\r\n" + footer, part));
	assert(!decode_yenc(start + "=ypart begin=5 end=7\r\n\x8b\x8c=\r\n" + footer, part));
}
}

namespace vpn {
bool enabled() { return active.load(); }
bool healthy() { return ready.load(); }
std::string proxy_url() { return proxy; }
bool proxy_credentials(std::string& user, std::string& password) {
	user = "stremio";
	password = "fixture";
	return healthy();
}
uint16_t forwarded_port() { return 0; }
uint16_t tunnel_udp_port() { return 0; }
uint64_t routing_generation() { return generation.load(); }
bool resolve_ipv4(const std::string&, std::vector<std::string>&) { std::abort(); }
}

int main(int argc, char** argv) {
	assert(argc == 3);
	proxy = std::string("socks5h://127.0.0.1:") + argv[1];
	setenv("NO_PROXY", "*", 1);
	setenv("no_proxy", "*", 1);
	http_init(argv[2]);
	using namespace usenet;
	test_nzb();
	test_yenc();
	auto pairing = torbox::start_pairing();
	if (!pairing.error.empty())
		std::fprintf(stderr, "TorBox pairing fixture failed: %s\n", pairing.error.c_str());
	assert(pairing.error.empty() && pairing.device == "DEVICE_FIXTURE" && pairing.code == "WXYZ-1234");
	assert(pairing.verification == "https://torbox.app/link" && pairing.interval == std::chrono::seconds(1));
	auto pending = torbox::redeem_pairing(pairing.device);
	assert(pending.pending && pending.error.empty());
	auto accepted = torbox::redeem_pairing(pairing.device);
	assert(!accepted.pending && accepted.error.empty() && accepted.key == "TORBOX_FIXTURE_KEY");
	Server server;
	assert(!parse_server("nntps://bad%0auser:pass@tls.invalid", &server));
	assert(!parse_server("nntps://user:bad%00pass@tls.invalid", &server));
	assert(!parse_server("nntps://tls.invalid:563xyz", &server));
	assert(!parse_server("nntp://raw.invalid/99999999999999999", &server));
	assert(parse_server("nntps://user%40fixture:p%3Aa%2F%25%26@tls.invalid:5563/8", &server));
	HttpRouting route;
	Nzb manifest;
	std::string error;
	assert(fetch_nzb("https://tls.invalid:8443/nzb", route, nullptr, manifest, error));
	assert(manifest.files.size() == 1 && manifest.files[0].segments[0].id == "fixture@proxy");
	assert(!fetch_nzb("https://tls.invalid:8443/redirect", route, nullptr, manifest, error));
	assert(error.find("redirect") != std::string::npos && manifest.files.empty());
	assert(!fetch_nzb("https://tls.invalid:8443/oversized", route, nullptr, manifest, error));
	assert(!fetch_nzb("http://tls.invalid:8443/nzb", route, nullptr, manifest, error));
	assert(!fetch_nzb("https://127.0.0.1:8443/nzb", route, nullptr, manifest, error));
	std::atomic<bool> cancelled{true};
	assert(!fetch_nzb("https://tls.invalid:8443/nzb", route, &cancelled, manifest, error));
	cancelled = false;
	auto video = prepare_media("https://tls.invalid:8443/media",
	    {"nntps://wrong-tls.invalid:5563", "nntps://tls.invalid:6563"}, -1, -1, &cancelled, error);
	assert(video && error.empty() && container(*video) == Container::Matroska);
	auto* io = open_media(video, &cancelled, error);
	assert(io && owns_media(io) && avio_size(io) == 10);
	io->direct = 1;
	assert(avio_seek(io, 7, SEEK_SET) == 7);
	uint8_t tail[3];
	assert(avio_read(io, tail, sizeof(tail)) == 3 && std::string(reinterpret_cast<char*>(tail), 3) == "def");
	cancelled = true;
	assert(io->seek(io->opaque, 0, SEEK_SET) < 0);
	close_media(&io);
	assert(!io);
	Connection tls(server, route, {});
	assert(tls.open() == Nntp::Ok);
	std::string body;
	assert(tls.exists("missing@fixture") == Nntp::NotFound);
	assert(tls.body("article@fixture", &body) == Nntp::Ok && body == "..fixture\r\narticle line\r\n");
	assert(tls.exists("x\r\nQUIT") == Nntp::Failed && !tls.is_open());
	assert(parse_server("nntps://user:pass@wrong-tls.invalid:5563", &server));
	Connection mismatch(server, route, {});
	assert(mismatch.open() == Nntp::Failed && !mismatch.is_open());
	assert(mismatch.error().find("certificate") != std::string::npos);
	assert(parse_server("nntp://raw.invalid", &server));
	Connection direct(server, route, {});
	assert(direct.open() == Nntp::Ok);
	assert(direct.body("empty@fixture", &body) == Nntp::Ok && body.empty());
	std::thread change([] {
		std::this_thread::sleep_for(std::chrono::milliseconds(200));
		++generation;
	});
	assert(direct.body("wait@fixture", &body) == Nntp::Stopped && !direct.is_open() && body.empty());
	change.join();
	assert(!open_media(video, nullptr, error));
	assert(direct.open() == Nntp::Stopped);
	assert(!fetch_nzb("https://tls.invalid:8443/nzb", route, nullptr, manifest, error));
	ready = false;
	Connection blocked(server, HttpRouting{}, {});
	assert(blocked.open() == Nntp::Stopped);
	active = false;
	Connection disabled(server, HttpRouting{}, {});
	assert(disabled.open() == Nntp::Stopped);
	active = ready = true;
	assert(parse_server(std::string("nntp://") + "127.0.0.1:" + argv[1], &server));
	Connection local(server, HttpRouting{}, {});
	assert(local.open() == Nntp::Failed && !local.is_open());
}
