// End-to-end torrent workload for the real engine, driven by
// native/wireguard_sidecar/torrent_e2e_test.go. In VPN modes every byte goes
// through the production sidecar and a real WireGuard tunnel to a controlled
// provider; in direct mode the same workload is the VPN-off baseline.
//
// The Go side and this program coordinate with marker files in the work
// directory. Results go to STREMIO_E2E_RESULT as JSON.
#include "net_transport.h"
#include "vpn.h"
#include "../src/torrent/engine.cpp"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/resource.h>
#include <unistd.h>

#include <cinttypes>
#include <cstdarg>
#include <fstream>
#include <set>
#include <sstream>

// Engine diagnostics on stderr with STREMIO_E2E_VERBOSE=1.
void diagnostics_note(const std::string& source, const std::string& text) {
	static const bool verbose = getenv("STREMIO_E2E_VERBOSE") != nullptr;
	static const auto start = std::chrono::steady_clock::now();
	if (verbose)
		fprintf(stderr, "%8.3f %s: %s\n",
		        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count(), source.c_str(),
		        text.c_str());
}

namespace {

std::string g_dir;

[[noreturn]] void fail(const char* format, ...) {
	va_list args;
	va_start(args, format);
	fprintf(stderr, "torrent-wireguard: ");
	vfprintf(stderr, format, args);
	fprintf(stderr, "\n");
	va_end(args);
	fflush(stderr);
	_exit(1);
}

#define CHECK(condition, ...) \
	do { \
		if (!(condition)) fail(__VA_ARGS__); \
	} while (0)

double seconds_since(std::chrono::steady_clock::time_point start) {
	return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}

std::string env(const char* name, const char* fallback = nullptr) {
	const char* value = getenv(name);
	if (!value && !fallback) fail("missing %s", name);
	return value ? value : fallback;
}

void marker(const std::string& name, const std::string& content = "") {
	const std::string path = g_dir + "/" + name;
	std::ofstream(path + ".tmp") << content;
	CHECK(rename((path + ".tmp").c_str(), path.c_str()) == 0, "marker %s", name.c_str());
}

std::string wait_marker(const std::string& name, double timeout) {
	const auto start = std::chrono::steady_clock::now();
	const std::string path = g_dir + "/" + name;
	while (access(path.c_str(), F_OK) != 0) {
		CHECK(seconds_since(start) < timeout, "timed out waiting for %s", name.c_str());
		usleep(20000);
	}
	std::ifstream in(path);
	return std::string(std::istreambuf_iterator<char>(in), {});
}

bool wait_for(double timeout, const std::function<bool()>& ready) {
	const auto start = std::chrono::steady_clock::now();
	while (!ready()) {
		if (seconds_since(start) >= timeout) return false;
		usleep(20000);
	}
	return true;
}

std::string sha1_hex(const std::string& data) {
	unsigned char digest[SHA_DIGEST_LENGTH];
	SHA1(reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest);
	static const char hex[] = "0123456789abcdef";
	std::string out;
	for (unsigned char byte : digest) {
		out += hex[byte >> 4];
		out += hex[byte & 15];
	}
	return out;
}

std::vector<std::string> fields(const std::string& text, char separator) {
	std::vector<std::string> out;
	std::stringstream stream(text);
	std::string item;
	while (std::getline(stream, item, separator))
		if (!item.empty()) out.push_back(item);
	return out;
}

double cpu_seconds() {
	rusage usage{};
	getrusage(RUSAGE_SELF, &usage);
	return double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
	       double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}

long max_rss_kib() {
	rusage usage{};
	getrusage(RUSAGE_SELF, &usage);
	return usage.ru_maxrss;
}

std::string address_text(const sockaddr_in& address) {
	char ip[INET_ADDRSTRLEN] = {};
	inet_ntop(AF_INET, &address.sin_addr, ip, sizeof(ip));
	return std::string(ip) + ":" + std::to_string(ntohs(address.sin_port));
}

// Samples engine state for peak counts and the addresses of incoming peers.
struct Sampler {
	std::string hex;
	std::atomic<bool> stop{false};
	std::atomic<int> peak_peers{0}, peak_connecting{0}, peak_known{0};
	std::atomic<int> peers{0}, listen_port{0};
	std::mutex mu;
	std::set<std::string> incoming;
	std::thread thread;

	void start() {
		thread = std::thread([this] {
			while (!stop) {
				int active = 0, connecting = 0, known = 0;
				{
					auto& state = bt::impl();
					std::lock_guard<std::mutex> guard(state.mu);
					for (const auto& torrent : state.torrents) {
						if (torrent->hex != hex) continue;
						known = int(torrent->known.size());
						for (const auto& peer : torrent->peers) {
							if (peer->state == bt::Peer::Active) active++;
							else connecting++;
							if (peer->incoming && peer->state == bt::Peer::Active) {
								std::lock_guard<std::mutex> lock(mu);
								incoming.insert(address_text(peer->addr));
							}
						}
					}
					listen_port = state.listen_port.load();
				}
				peers = active;
				peak_peers = std::max(peak_peers.load(), active);
				peak_connecting = std::max(peak_connecting.load(), connecting);
				peak_known = std::max(peak_known.load(), known);
				usleep(10000);
			}
		});
	}
	bool saw_incoming(const std::string& address) {
		std::lock_guard<std::mutex> lock(mu);
		return incoming.count(address) != 0;
	}
	~Sampler() {
		stop = true;
		if (thread.joinable()) thread.join();
	}
};

struct Workload {
	std::string hex;
	std::shared_ptr<bt::Torrent> stream;
	int reader = -1;
	int file = 0;
	int64_t size = 0;
};

std::string read_range(bt::Engine& engine, Workload& work, int64_t offset, int64_t length, double timeout) {
	std::string out(size_t(length), '\0');
	std::atomic<bool> abort{false};
	std::atomic<bool> done{false};
	std::thread watchdog([&] {
		const auto start = std::chrono::steady_clock::now();
		while (!done && seconds_since(start) < timeout) usleep(10000);
		abort = true;
	});
	int64_t got = 0;
	while (got < length) {
		const int chunk = int(std::min<int64_t>(length - got, 1 << 20));
		const int n = engine.read(work.stream, work.reader, work.file, offset + got,
		                          reinterpret_cast<uint8_t*>(out.data()) + got, chunk, &abort);
		if (n <= 0) break;
		got += n;
	}
	done = true;
	watchdog.join();
	CHECK(got == length, "read %" PRId64 "+%" PRId64 " got %" PRId64, offset, length, got);
	return out;
}

void open_file(bt::Engine& engine, Workload& work, int file, bt::ReaderRole role) {
	std::string error;
	work.file = file;
	work.stream = engine.open_reader(work.hex, file, &work.reader, &work.size, &error, role);
	CHECK(work.stream, "open_reader(%d): %s", file, error.c_str());
}

// Sends a datagram burst to an echo service through the same transport the
// torrent engine uses and reports the fraction that did not return.
double udp_loss(const sockaddr_in& echo, int count) {
	net::UdpSocket udp;
	CHECK(udp.open(0, 3000, nullptr), "UDP transport unavailable");
	std::set<uint32_t> outstanding;
	char packet[1200] = {};
	int received = 0;
	for (int sent = 0; sent < count;) {
		for (int burst = 0; burst < 32 && sent < count; burst++, sent++) {
			memcpy(packet, &sent, sizeof(sent));
			if (udp.send_to(echo, packet, sizeof(packet))) outstanding.insert(uint32_t(sent));
		}
		for (;;) {
			pollfd event{udp.fd(), POLLIN, 0};
			if (poll(&event, 1, 100) != 1) break;
			char reply[1500];
			char* payload = nullptr;
			sockaddr_in from{};
			const ssize_t n = udp.receive(reply, sizeof(reply), from, &payload);
			if (n >= ssize_t(sizeof(uint32_t))) {
				uint32_t id;
				memcpy(&id, payload, sizeof(id));
				if (outstanding.erase(id)) received++;
			}
		}
	}
	return count ? 1.0 - double(received) / count : 0;
}

}  // namespace

int main(int argc, char** argv) {
	CHECK(argc == 2, "usage: %s <work-dir>", argv[0]);
	g_dir = argv[1];
	const std::string mode = env("STREMIO_E2E_MODE");
	const bool vpn_mode = mode != "direct";
	const bool forwarding = mode == "forwarded";
	const std::string hex = env("STREMIO_E2E_HASH");
	const std::vector<std::string> sources = fields(env("STREMIO_E2E_SOURCES", ""), '\n');
	const std::vector<std::string> sums = fields(env("STREMIO_E2E_FILE_SHA1"), ',');
	CHECK(sums.size() == 2, "expected two file digests");

	auto& engine = bt::Engine::get();
	engine.configure(g_dir, 96ll << 20);
	if (vpn_mode) {
		vpn::configure(true, g_dir, {}, true, forwarding ? 51413 : 0, forwarding ? 51414 : 0, forwarding ? 51415 : 0);
		CHECK(wait_for(30, [] { return vpn::healthy(); }), "VPN never became healthy: %s",
		      vpn::status_text().c_str());
	} else {
		vpn::configure(false, g_dir, {}, false);
	}

	std::ostringstream json;
	json << "{\"mode\":\"" << mode << "\"";
	Sampler sampler;
	sampler.hex = hex;
	sampler.start();

	// Phase 1: magnet → metadata → playback of file 0 with a seek.
	const double cpu_start = cpu_seconds();
	const auto start = std::chrono::steady_clock::now();
	engine.start(hex, sources);
	if (!vpn_mode) {
		// Loopback peers are not accepted from trackers (usable() rejects 127/8),
		// so the baseline adds the same seeders directly.
		std::vector<sockaddr_in> peers;
		for (const auto& item : fields(env("STREMIO_E2E_PEERS"), ',')) {
			sockaddr_in a{};
			a.sin_family = AF_INET;
			const auto colon = item.rfind(':');
			inet_pton(AF_INET, item.substr(0, colon).c_str(), &a.sin_addr);
			a.sin_port = htons(uint16_t(std::stoi(item.substr(colon + 1))));
			peers.push_back(a);
		}
		auto& state = bt::impl();
		std::lock_guard<std::mutex> guard(state.mu);
		for (auto& torrent : state.torrents)
			if (torrent->hex == hex) bt::add_candidates(torrent.get(), peers);
	}
	std::vector<bt::FileInfo> files;
	std::string error;
	CHECK(engine.wait_metadata(hex, files, nullptr, 40, &error), "metadata: %s", error.c_str());
	const double metadata_s = seconds_since(start);
	CHECK(files.size() == 2, "unexpected file count %zu", files.size());
	engine.select_file(hex, 0);
	Workload work;
	work.hex = hex;
	open_file(engine, work, 0, bt::ReaderRole::Playback);
	CHECK(work.size == files[0].size, "file size mismatch");
	const std::string head = read_range(engine, work, 0, 64 << 10, 30);
	const double first_byte_s = seconds_since(start);
	const int64_t seek_at = work.size * 3 / 4;
	const auto seek_start = std::chrono::steady_clock::now();
	const std::string seeked = read_range(engine, work, seek_at, 64 << 10, 30);
	const double seek_s = seconds_since(seek_start);
	const std::string whole = read_range(engine, work, 0, work.size, 90);
	const double download_s = seconds_since(start);
	const double cpu_s = cpu_seconds() - cpu_start;
	CHECK(sha1_hex(whole) == sums[0], "file 0 content mismatch");
	CHECK(whole.compare(0, head.size(), head) == 0 && whole.compare(size_t(seek_at), seeked.size(), seeked) == 0,
	      "inconsistent reads");
	const bt::Stats stats = engine.stats(hex);
	json << ",\"metadata_s\":" << metadata_s << ",\"first_byte_s\":" << first_byte_s << ",\"seek_s\":" << seek_s
	     << ",\"download_bytes\":" << work.size << ",\"download_s\":" << download_s
	     << ",\"download_mib_s\":" << double(work.size) / (1 << 20) / download_s << ",\"cpu_s\":" << cpu_s
	     << ",\"swarm_seeders\":" << stats.swarm_seeders << ",\"swarm_leechers\":" << stats.swarm_leechers
	     << ",\"web_seeds\":" << stats.web_seeds << ",\"web_seed_bytes\":" << stats.web_seed_bytes
	     << ",\"incoming_advertised\":" << (stats.incoming ? "true" : "false");

	if (vpn_mode && !forwarding) {
		CHECK(bt::announce_port() == 0 && bt::impl().listen_port == 0, "outgoing-only mode advertised a port");
		CHECK(!stats.incoming, "outgoing-only mode claimed incoming connectivity");
	}
	if (forwarding) {
		CHECK(wait_for(15, [&] { return sampler.listen_port == 51413; }), "tunnel listener not ready");
		CHECK(stats.incoming, "forwarded port not advertised");
	}
	if (!vpn_mode) CHECK(wait_for(15, [&] { return sampler.listen_port > 0; }), "direct listener not ready");

	// Let the external peer download from us (upload), then check that the
	// engine saw the provider's public source address, not a local one.
	marker("phase1", std::to_string(sampler.listen_port.load()));
	const std::string external = wait_marker("external-peer", 60);
	if (vpn_mode && forwarding) {
		CHECK(wait_for(5, [&] { return sampler.saw_incoming(external); }), "incoming peer %s not seen with its source",
		      external.c_str());
	}
	if (!vpn_mode) {
		sockaddr_in echo{};
		echo.sin_family = AF_INET;
		const std::string target = env("STREMIO_E2E_UDP_ECHO");
		inet_pton(AF_INET, target.substr(0, target.rfind(':')).c_str(), &echo.sin_addr);
		echo.sin_port = htons(uint16_t(std::stoi(target.substr(target.rfind(':') + 1))));
		json << ",\"udp_loss\":" << udp_loss(echo, 2000);
	} else {
		std::vector<sockaddr_in> echo;
		CHECK(net::resolve_ipv4("echo.e2e.test", 7, echo) && !echo.empty(), "tunnel DNS failed");
		json << ",\"udp_loss\":" << udp_loss(echo.front(), 2000);
	}

	if (vpn_mode) {
		// Phase 2: cut the tunnel in the middle of an active (throttled) transfer.
		marker("throttle-request");
		wait_marker("throttle-on", 15);
		Workload second;
		second.hex = hex;
		open_file(engine, second, 1, bt::ReaderRole::Download);
		const std::string first_part = read_range(engine, second, 0, 1 << 20, 60);
		const auto cut = std::chrono::steady_clock::now();
		marker("interrupt-now");
	dlog("e2e: interrupting the tunnel");
		CHECK(wait_for(10, [] { return !vpn::healthy(); }), "interruption not detected");
		const double detect_s = seconds_since(cut);
		CHECK(wait_for(10, [&] { return sampler.peers == 0 && sampler.listen_port == 0; }),
		      "protected connections survived the interruption");
		CHECK(bt::announce_port() == 0, "a port is advertised while blocked");
		marker("blocked", vpn::state_name(vpn::state()));
		std::string rest;
		std::thread reader([&] { rest = read_range(engine, second, 1 << 20, second.size - (1 << 20), 120); });
		wait_marker("restored", 60);
		const auto restored = std::chrono::steady_clock::now();
		dlog("e2e: tunnel restored");
		CHECK(wait_for(15, [] { return vpn::healthy(); }), "VPN did not recover");
		reader.join();
		const double resume_s = seconds_since(restored);
		CHECK(sha1_hex(first_part + rest) == sums[1], "file 1 content mismatch after reconnect");
		// Verified pieces survived the interruption.
		const auto reread = std::chrono::steady_clock::now();
		CHECK(sha1_hex(read_range(engine, work, 0, work.size, 10)) == sums[0], "file 0 lost after reconnect");
		json << ",\"interruption_detect_s\":" << detect_s << ",\"resume_complete_s\":" << resume_s
		     << ",\"cached_reread_s\":" << seconds_since(reread);
		engine.close_reader(second.stream, second.reader);
		marker("phase2");
	}

	if (forwarding) {
		// Phase 3: the provider assigns a new forwarded port.
		CHECK(vpn::set_port_mapping(51420, 51421, 51422), "port mapping change rejected");
		CHECK(bt::announce_port() == 0, "old port advertised during remapping");
		CHECK(wait_for(30, [&] { return vpn::healthy() && sampler.listen_port == 51420; }),
		      "new mapping not applied: %s", vpn::status_text().c_str());
		CHECK(bt::announce_port() == 51420, "new forwarded port not announced");
		marker("remapped");
		const std::string second_peer = wait_marker("external-peer-2", 60);
		CHECK(wait_for(5, [&] { return sampler.saw_incoming(second_peer); }), "remapped incoming peer not seen");
	}

	json << ",\"peak_peers\":" << sampler.peak_peers << ",\"peak_connecting\":" << sampler.peak_connecting
	     << ",\"peak_known_peers\":" << sampler.peak_known << ",\"max_rss_kib\":" << max_rss_kib() << "}";
	engine.close_reader(work.stream, work.reader);
	engine.shutdown();
	sampler.stop = true;
	sampler.thread.join();
	vpn::configure(false, g_dir, {}, false);  // joins the health monitor
	std::ofstream(env("STREMIO_E2E_RESULT")) << json.str() << "\n";
	marker("finished");
	return 0;
}
