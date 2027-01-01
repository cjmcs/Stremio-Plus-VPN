#include "net_transport.h"
#include "vpn.h"
#include "../src/torrent/engine.cpp"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <chrono>
#include <cstring>
#include <fstream>
#include <string_view>

namespace {
void send_text(int fd, std::string_view data) {
	while (!data.empty()) {
		pollfd event{fd, POLLOUT, 0};
		assert(poll(&event, 1, 3000) == 1);
		const ssize_t sent = send(fd, data.data(), data.size(), 0);
		assert(sent > 0);
		data.remove_prefix(static_cast<size_t>(sent));
	}
}

void test_provider_upload(const char* directory) {
	auto torrent = std::make_shared<bt::Torrent>();
	memset(torrent->ih, 'H', sizeof(torrent->ih));
	torrent->started = now_seconds();
	torrent->has_meta = true;
	torrent->npieces = torrent->nslots = 1;
	torrent->plen = torrent->total = 8;
	torrent->have = torrent->ever = {1};
	torrent->slot_of = torrent->piece_in_slot = {0};
	torrent->slot_touch = {now_seconds()};
	bt::ensure_slot_state(torrent.get());
	torrent->ram[0] = std::make_shared<bt::VerifiedPiece>();
	torrent->ram[0]->data = "verified";
	auto& state = bt::impl();
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state.torrents.push_back(torrent);
		bt::ensure_running();
	}
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
	while (state.listen_port != 51413 && std::chrono::steady_clock::now() < deadline)
		usleep(10000);
	assert(state.listen_port == 51413);
	std::ofstream(std::string(directory) + "/ready").put('\n');
	bool correct_source = false;
	while (!correct_source && std::chrono::steady_clock::now() < deadline) {
		{
			std::lock_guard<std::mutex> guard(state.mu);
			for (const auto& peer : torrent->peers)
				if (peer->incoming && peer->state == bt::Peer::Active &&
				    peer->addr.sin_addr.s_addr == htonl(0xc6120002) && peer->addr.sin_port == htons(53001))
					correct_source = true;
		}
		usleep(10000);
	}
	assert(correct_source);
	while (access((std::string(directory) + "/done").c_str(), F_OK) != 0 &&
	       std::chrono::steady_clock::now() < deadline) usleep(10000);
	assert(access((std::string(directory) + "/done").c_str(), F_OK) == 0);
	bt::Engine::get().shutdown();
}

void expect_text(int fd, std::string_view data) {
	while (!data.empty()) {
		pollfd event{fd, POLLIN, 0};
		assert(poll(&event, 1, 3000) == 1);
		char bytes[64];
		const ssize_t count = recv(fd, bytes, std::min(data.size(), sizeof(bytes)), 0);
		assert(count > 0 && data.substr(0, count) == std::string_view(bytes, count));
		data.remove_prefix(static_cast<size_t>(count));
	}
}

void test_outgoing_torrent(const char* directory, sockaddr_in target) {
	auto& engine = bt::Engine::get();
	engine.configure(directory, 1 << 20);
	auto torrent = std::make_shared<bt::Torrent>();
	torrent->started = now_seconds();
	const std::string expected(16 << 10, 'V');
	unsigned char digest[SHA_DIGEST_LENGTH];
	SHA1(reinterpret_cast<const unsigned char*>(expected.data()), expected.size(), digest);
	BValue info = BValue::dict();
	info.d["name"] = BValue(std::string("test.bin"));
	info.d["length"] = BValue(int64_t(expected.size()));
	info.d["piece length"] = BValue(int64_t(expected.size()));
	info.d["pieces"] = BValue(std::string(reinterpret_cast<const char*>(digest), sizeof(digest)));
	const std::string metadata = bencode(info);
	SHA1(reinterpret_cast<const unsigned char*>(metadata.data()), metadata.size(), torrent->ih);
	for (uint8_t byte : torrent->ih) {
		constexpr char hex[] = "0123456789abcdef";
		torrent->hex += hex[byte >> 4];
		torrent->hex += hex[byte & 15];
	}
	{
		auto& state = bt::impl();
		std::lock_guard<std::mutex> guard(state.mu);
		assert(bt::parse_info(torrent.get(), metadata));
		state.torrents.push_back(torrent);
		bt::add_candidates(torrent.get(), {target});
		bt::ensure_running();
	}
	int reader = -1;
	int64_t size = 0;
	std::string error;
	auto stream = engine.open_reader(torrent->hex, 0, &reader, &size, &error);
	assert(stream && size == int64_t(expected.size()));
	std::atomic<bool> abort{false}, finished{false};
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
	std::thread watchdog([&] {
		while (!finished && std::chrono::steady_clock::now() < deadline) usleep(10000);
		abort = true;
	});
	std::string received(expected.size(), '\0');
	const int count = engine.read(stream, reader, 0, 0, reinterpret_cast<uint8_t*>(received.data()),
	                              int(received.size()), &abort);
	assert(count == int(expected.size()) && received == expected);
	const std::string uploaded = std::string(directory) + "/torrent-uploaded";
	while (!abort && access(uploaded.c_str(), F_OK) != 0) usleep(10000);
	assert(access(uploaded.c_str(), F_OK) == 0);
	finished = true;
	watchdog.join();
	engine.close_reader(stream, reader);
	engine.shutdown();
}
}

int main(int argc, char** argv) {
	assert(argc == 2);
	constexpr uint16_t forwarded = 51413;
	constexpr uint16_t tunnel_tcp = 51414, tunnel_udp = 51415;
	const bool outgoing_only = getenv("STREMIO_TEST_OUTGOING_ONLY") != nullptr;
	vpn::configure(true, argv[1], {}, false, outgoing_only ? 0 : forwarded,
	               outgoing_only ? 0 : tunnel_tcp, outgoing_only ? 0 : tunnel_udp);
	if (!vpn::ensure_sidecar_running()) {
		fprintf(stderr, "%s\n", vpn::status_text().c_str());
		return 1;
	}
	if (getenv("STREMIO_NATIVE_WG_PROVIDER")) {
		test_provider_upload(argv[1]);
		return 0;
	}
	std::vector<sockaddr_in> addresses;
	assert(net::resolve_ipv4("example.com", 7, addresses) && !addresses.empty());
	auto server = addresses.front();
	assert(server.sin_addr.s_addr == htonl(0x0a630001));
	const char* seeder = getenv("STREMIO_TEST_SEEDER_PORT");
	assert(seeder);
	const auto test_torrent = [&] {
		server.sin_port = htons(uint16_t(std::stoi(seeder)));
		test_outgoing_torrent(argv[1], server);
	};
	if (outgoing_only) {
		net::TcpListener listener;
		assert(!listener.open(6881, 6889));
		test_torrent();
		assert(bt::announce_port() == 0);
		return 0;
	}
	const int echo = net::connect_tcp(server, 3000, nullptr);
	assert(echo >= 0);
	send_text(echo, "from native");
	expect_text(echo, "from native");
	close(echo);

	net::TcpListener listener;
	assert(listener.open(6881, 6889, 1) && listener.port() == forwarded);
	auto pump_listener = [&](std::vector<net::TcpListener::Accepted>& accepted) {
		std::vector<pollfd> events;
		listener.add_poll_fds(events);
		poll(events.data(), events.size(), 50);
		listener.accept(accepted, 1);
	};
	{
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		std::vector<net::TcpListener::Accepted> unexpected;
		while (!listener.ready() && std::chrono::steady_clock::now() < deadline)
			pump_listener(unexpected);
		assert(listener.ready() && unexpected.empty());
	}
	net::UdpSocket udp;
	assert(!udp.open(forwarded, 3000, nullptr));
	assert(udp.open(tunnel_udp, 3000, nullptr));
	assert(udp.send_to(server, "out", 3));
	auto receive = [&](std::string_view expected) {
		pollfd event{udp.fd(), POLLIN, 0};
		assert(poll(&event, 1, 3000) == 1);
		char packet[128], *payload = nullptr;
		sockaddr_in from{};
		const ssize_t n = udp.receive(packet, sizeof(packet), from, &payload);
		assert(n == ssize_t(expected.size()) && expected == std::string_view(payload, n));
		assert(from.sin_addr.s_addr == server.sin_addr.s_addr && from.sin_port);
		return from.sin_port;
	};
	assert(receive("out") == htons(7));
	server.sin_port = htons(11);
	const int udp_callback = net::connect_tcp(server, 3000, nullptr);
	assert(udp_callback >= 0);
	send_text(udp_callback, "udp 51415 696e\n");
	receive("in");
	expect_text(udp_callback, "ok\n");
	close(udp_callback);

	const int tcp_callback = net::connect_tcp(server, 3000, nullptr);
	assert(tcp_callback >= 0);
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
	std::vector<net::TcpListener::Accepted> accepted;
	send_text(tcp_callback, "tcp 51414 696e\n");
	while (accepted.empty() && std::chrono::steady_clock::now() < deadline)
		pump_listener(accepted);
	assert(accepted.size() == 1);
	const auto& incoming = accepted.front();
	assert(incoming.remote.sin_addr.s_addr == server.sin_addr.s_addr && incoming.remote.sin_port);
	expect_text(incoming.fd, "in");
	send_text(incoming.fd, "in");
	expect_text(tcp_callback, "ok\n");
	close(incoming.fd);
	close(tcp_callback);
	listener.close();
	udp.close();
	test_torrent();
}
