// Real local sockets exercise SOCKS negotiation and live route changes.
#include "../src/torrent/engine.cpp"

#include <atomic>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {
std::atomic<bool> enabled{true}, healthy{true};
std::string url;
std::atomic<uint64_t> generation{0};
std::atomic<int> http_calls{0};
std::atomic<int> resolver_calls{0};
std::atomic<bool> resolver_available{true};
#ifdef HAVE_UPNP
std::atomic<int> upnp_discoveries{0};
#endif
void require(bool ok, const char* message) {
	if (!ok) throw std::runtime_error(message);
}
std::string receive(int fd, size_t count) {
	char buffer[256];
	ssize_t n = recv(fd, buffer, std::min(count, sizeof(buffer)), MSG_DONTWAIT);
	require(n > 0, "expected socket output");
	return std::string(buffer, size_t(n));
}
void write_bytes(int fd, const std::string& bytes) {
	require(send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL) == ssize_t(bytes.size()), "socket write");
}

int loopback_socket(int type, sockaddr_in& address) {
	int fd = socket(AF_INET, type, 0);
	require(fd >= 0, "loopback socket");
	address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	require(bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "loopback bind");
	socklen_t len = sizeof(address);
	require(getsockname(fd, reinterpret_cast<sockaddr*>(&address), &len) == 0, "loopback address");
	timeval timeout{3, 0};
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
	return fd;
}

std::string read_exact(int fd, size_t count) {
	std::string data(count, '\0');
	size_t off = 0;
	while (off < count) {
		ssize_t n = recv(fd, &data[off], count - off, 0);
		require(n > 0, "relay control read");
		off += size_t(n);
	}
	return data;
}

enum class RelayTest { Success, RouteChange, Unhealthy, ControlClosed, BadRelay };

void test_udp_relay(RelayTest mode) {
	sockaddr_in proxy{}, relay{};
	int listener = loopback_socket(SOCK_STREAM, proxy);
	int datagram = loopback_socket(SOCK_DGRAM, relay);
	require(listen(listener, 1) == 0, "relay listen");
	url = "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port));
	std::string error;
	std::thread server([&] {
		int client = -1;
		try {
			client = accept(listener, nullptr, nullptr);
			require(client >= 0, "relay accept");
			timeval timeout{3, 0};
			setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
			require(read_exact(client, 3) == std::string("\x05\x01\x00", 3), "UDP greeting");
			write_bytes(client, std::string("\x05", 1));
			write_bytes(client, std::string("\x00", 1));
			require(read_exact(client, 10) == std::string("\x05\x03\x00\x01\0\0\0\0\0\0", 10),
			        "UDP associate request");
			std::string response("\x05\x00\x00\x01", 4);
			uint32_t ip = mode == RelayTest::BadRelay ? htonl(0xc0000201) : relay.sin_addr.s_addr;
			response.append(reinterpret_cast<const char*>(&ip), 4);
			response.append(reinterpret_cast<const char*>(&relay.sin_port), 2);
			write_bytes(client, response);
			if (mode == RelayTest::BadRelay) {
				char b;
				require(recv(client, &b, 1, 0) == 0, "nonlocal relay is rejected");
				close(client);
				return;
			}
			char buf[2048];
			sockaddr_in from{};
			socklen_t len = sizeof(from);
			ssize_t n = recvfrom(datagram, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &len);
			require(n > 0, "relay receives connect datagram");
			std::string frame(buf, size_t(n));
			std::string header("\0\0\0\x03\x17", 5);
			header += "tracker.invalid.example";
			header += std::string("\x1a\xe1", 2);
			require(frame.size() == header.size() + 16 && frame.substr(0, header.size()) == header,
			        "tracker hostname stays in SOCKS frame");
			if (mode == RelayTest::RouteChange) {
				++generation;
			} else if (mode == RelayTest::Unhealthy) {
				healthy = false;
			} else if (mode == RelayTest::ControlClosed) {
				close(client);
				client = -1;
			} else {
				std::string source("\0\0\0\x01\x01\x02\x03\x04\x1a\xe1", 10);
				std::string connect;
				bt::put32(connect, 0);
				connect += frame.substr(header.size() + 12, 4);
				bt::put64(connect, 1234);
				auto send_frame = [&](const std::string& packet) {
					require(sendto(datagram, packet.data(), packet.size(), 0,
					               reinterpret_cast<sockaddr*>(&from), len) == ssize_t(packet.size()), "relay send");
				};
				std::string bad = source + connect;
				bad[2] = 1; send_frame(bad);  // fragmented SOCKS datagrams are unsupported
				bad = source + connect; bad[9] = 0; send_frame(bad);  // wrong tracker port
				bad = source + connect; bad[14] ^= 1; send_frame(bad);  // wrong transaction
				sockaddr_in other{};
				int attacker = loopback_socket(SOCK_DGRAM, other);
				bad = source + connect;
				bad[7] = 5;
				require(sendto(attacker, bad.data(), bad.size(), 0, reinterpret_cast<sockaddr*>(&from), len) ==
				        ssize_t(bad.size()), "spoofed relay datagram");
				close(attacker);
				send_frame(source + connect);
				n = recvfrom(datagram, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &len);
				require(n > 0, "relay receives announce");
				frame.assign(buf, size_t(n));
				require(frame.size() == header.size() + 98 && frame.substr(0, header.size()) == header,
				        "tracker announce frame");
				std::string announce;
				bt::put32(announce, 1);
				announce += frame.substr(header.size() + 12, 4);
				bt::put32(announce, 120);
				bt::put32(announce, 0); bt::put32(announce, 1);
				announce += std::string("\x08\x08\x08\x08\x1a\xe1", 6);
				bad = source + announce; bad[7] = 5; send_frame(bad);  // changed resolved IP
				send_frame(source + announce);
				char b;
				require(recv(client, &b, 1, 0) == 0, "control stays open until exchange completes");
			}
		} catch (const std::exception& e) {
			error = e.what();
		}
		if (client >= 0) close(client);
	});
	bt::Torrent torrent;
	std::vector<sockaddr_in> peers;
	int interval = 0;
	bool ok = bt::announce_udp(&torrent, "udp://tracker.invalid.example:6881/announce", true, peers, &interval);
	server.join();
	close(listener);
	close(datagram);
	require(error.empty(), error.c_str());
	if (mode == RelayTest::Success) {
		require(ok && interval == 120 && peers.size() == 1 &&
		        peers[0].sin_addr.s_addr == htonl((8u << 24) | (8u << 16) | (8u << 8) | 8u),
		        "UDP tracker result through relay");
	} else {
		require(!ok && peers.empty(), "UDP association fails closed");
	}
	healthy = true;
}

void test_direct_udp() {
	enabled = false;
	sockaddr_in address{};
	int fd = loopback_socket(SOCK_DGRAM, address);
	std::string error;
	std::thread server([&] {
		try {
			char buf[1024];
			sockaddr_in from{};
			socklen_t len = sizeof(from);
			for (int action = 0; action < 2; ++action) {
				ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &len);
				require(n == (action ? 98 : 16), "direct tracker request");
				std::string response;
				bt::put32(response, uint32_t(action));
				response.append(buf + 12, 4);
				if (!action) bt::put64(response, 1234);
				else {
					bt::put32(response, 90); bt::put32(response, 0); bt::put32(response, 0);
				}
				require(sendto(fd, response.data(), response.size(), 0, reinterpret_cast<sockaddr*>(&from), len) ==
				        ssize_t(response.size()), "direct tracker response");
			}
		} catch (const std::exception& e) { error = e.what(); }
	});
	bt::Torrent torrent;
	std::vector<sockaddr_in> peers;
	int interval = 0;
	bool ok = bt::announce_udp(&torrent, "udp://127.0.0.1:" + std::to_string(ntohs(address.sin_port)),
	                           true, peers, &interval);
	server.join();
	close(fd);
	enabled = true;
	require(error.empty(), error.c_str());
	require(ok && interval == 90, "direct tracker remains available");
}

void test_udp_frames() {
	bt::TrackerUdp udp;
	udp.destination = std::string("\x01\x01\x02\x03\x04\x1a\xe1", 7);
	std::string payload, frame("\0\0\0\x01\x01\x02\x03\x04\x1a\xe1", 10);
	bt::put32(frame, 0);
	bt::put32(frame, 123);
	require(bt::tracker_unframe(udp, frame.data(), frame.size(), payload, 123), "valid IPv4 frame");
	for (size_t n = 0; n < frame.size(); ++n)
		require(!bt::tracker_unframe(udp, frame.data(), n, payload, 123), "reject truncated frame");
	std::string bad = frame;
	bad[3] = 9;
	require(!bt::tracker_unframe(udp, bad.data(), bad.size(), payload, 123), "reject invalid address type");
	bad = frame;
	bad[7] = 5;
	require(!bt::tracker_unframe(udp, bad.data(), bad.size(), payload, 123), "reject wrong IPv4 source");
}

void test_udp_invalid_ports() {
	sockaddr_in proxy{};
	int listener = loopback_socket(SOCK_STREAM, proxy);
	require(listen(listener, 1) == 0, "port test listener");
	url = "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port));
	bt::Torrent torrent;
	std::vector<sockaddr_in> peers;
	int interval = 0;
	for (const std::string& port : {std::string("65536"), std::string("4295032831"),
	                               std::string(4096, '9'), std::string("0"), std::string("12x")}) {
		require(!bt::announce_udp(&torrent, "udp://tracker.invalid.example:" + port, true, peers, &interval),
		        "invalid tracker port rejected");
	}
	pollfd pf{listener, POLLIN, 0};
	require(poll(&pf, 1, 0) == 0, "invalid ports never contact the proxy");
	close(listener);
}

void test_vpn_bootstrap_resolution() {
	auto& state = bt::impl();
	{
		std::lock_guard<std::mutex> lock(state.boot_m);
		state.boot.clear();
	}
	resolver_calls = 0;
	resolver_available = true;
	bt::resolve_bootstrap();
	if (resolver_calls != 4)
		throw std::runtime_error("DHT sidecar resolver call count = " + std::to_string(int(resolver_calls.load())));
	{
		std::lock_guard<std::mutex> lock(state.boot_m);
		require(state.boot.size() == 4, "tunneled DNS results populate the DHT bootstrap list");
		for (const auto& address : state.boot)
			require(address.sin_addr.s_addr == htonl(0x08080808), "bootstrap result is the tunneled DNS address");
		state.boot.clear();
	}
	resolver_calls = 0;
	resolver_available = false;
	bt::resolve_bootstrap();
	require(resolver_calls == 4, "failed tunneled DNS queries do not skip to direct resolution");
	{
		std::lock_guard<std::mutex> lock(state.boot_m);
		require(state.boot.empty(), "failed tunneled DNS leaves DHT bootstrap empty");
	}
	resolver_available = true;
}

#ifdef HAVE_DHT
void test_dht_udp_association() {
	std::string inbound("\0\0\0\x01", 4);
	inbound.append("\x08\x08\x08\x08\x1a\xe1", 6);
	inbound += "response";
	size_t inbound_size = inbound.size();
	sockaddr_in source{};
	require(bt::dht_unframe(inbound.data(), inbound_size, source) && inbound_size == 8 &&
	        inbound.substr(0, inbound_size) == "response" && source.sin_addr.s_addr == htonl(0x08080808) &&
	        ntohs(source.sin_port) == 6881, "DHT incoming SOCKS datagram restores source and payload");
	std::string malformed("\0\x01\0\x01\x08\x08\x08\x08\x1a\xe1response", 18);
	inbound_size = malformed.size();
	require(!bt::dht_unframe(malformed.data(), inbound_size, source), "DHT rejects malformed SOCKS framing");

	sockaddr_in proxy{}, relay{};
	int listener = loopback_socket(SOCK_STREAM, proxy);
	int datagram = loopback_socket(SOCK_DGRAM, relay);
	require(listen(listener, 1) == 0, "DHT proxy listen");
	url = "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port));
	std::string error;
	std::atomic<bool> datagram_seen{false};
	int proxy_control = -1;
	std::thread server([&] {
		int client = -1;
		try {
			pollfd incoming{listener, POLLIN, 0};
			require(poll(&incoming, 1, 3000) > 0, "DHT proxy connection arrived");
			client = accept(listener, nullptr, nullptr);
			require(client >= 0, "DHT proxy accept");
			timeval timeout{3, 0};
			setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
			require(read_exact(client, 3) == std::string("\x05\x01\x00", 3), "DHT UDP greeting");
			write_bytes(client, std::string("\x05\x00", 2));
			require(read_exact(client, 10) == std::string("\x05\x03\x00\x01\0\0\0\0\0\0", 10),
			        "DHT UDP ASSOCIATE request");
			std::string response("\x05\x00\x00\x01", 4);
			response.append(reinterpret_cast<const char*>(&relay.sin_addr.s_addr), 4);
			response.append(reinterpret_cast<const char*>(&relay.sin_port), 2);
			write_bytes(client, response);
			char packet[128];
			sockaddr_in from{};
			socklen_t from_len = sizeof(from);
			ssize_t count = recvfrom(datagram, packet, sizeof(packet), 0,
			                         reinterpret_cast<sockaddr*>(&from), &from_len);
			require(count == 14, "DHT proxy receives a SOCKS UDP datagram");
			std::string expected("\0\0\0\x01\x08\x08\x08\x08\x1a\xe1ping", 14);
			require(std::string(packet, size_t(count)) == expected, "DHT datagram stays inside SOCKS UDP framing");
			proxy_control = client;
			client = -1;
			datagram_seen = true;
		} catch (const std::exception& e) {
			error = e.what();
		}
		if (client >= 0) close(client);
	});

	auto& state = bt::impl();
	bt::dht_start();
	if (!state.dht_ok || !state.dht_proxied || state.dht_fd < 0 || state.dht_control_fd < 0) {
		server.join();
		close(listener);
		close(datagram);
		require(false, "VPN DHT starts only with SOCKS UDP association");
	}
	sockaddr_in target{};
	target.sin_family = AF_INET;
	target.sin_addr.s_addr = htonl(0x08080808);
	target.sin_port = htons(6881);
	const int sent = dht_sendto(state.dht_fd, "ping", 4, 0, reinterpret_cast<sockaddr*>(&target), sizeof(target));
	for (int i = 0; i < 300 && !datagram_seen; ++i)
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	server.join();
	close(listener);
	close(datagram);
	require(sent == 4, "DHT outgoing UDP uses the sidecar relay");
	require(datagram_seen, "DHT SOCKS frame arrived at the relay");
	require(error.empty(), error.c_str());
	healthy = false;
	errno = 0;
	require(dht_sendto(state.dht_fd, "ping", 4, 0, reinterpret_cast<sockaddr*>(&target), sizeof(target)) == -1 &&
	        errno == EACCES, "DHT blocks sends when sidecar health fails");
	healthy = true;
	++generation;
	errno = 0;
	require(dht_sendto(state.dht_fd, "ping", 4, 0, reinterpret_cast<sockaddr*>(&target), sizeof(target)) == -1 &&
	        errno == EACCES, "DHT blocks sends after a route generation change");
	dht_uninit();
	state.dht_ok = false;
	bt::dht_close_transport(state);
	if (proxy_control >= 0) close(proxy_control);
}
#endif
}

HttpResponse http_get(const std::string&, long, const std::atomic<bool>*,
                      const std::vector<std::string>&, size_t) {
	++http_calls;
	return {};
}

#ifdef HAVE_UPNP
extern "C" UPNPDev* __wrap_upnpDiscover(int, const char*, const char*, int, int, unsigned char, int*) {
	++upnp_discoveries;
	return nullptr;
}
#endif

namespace vpn {
bool enabled() { return ::enabled; }
bool healthy() { return ::healthy; }
std::string proxy_url() { return url; }
uint64_t routing_generation() { return generation; }
bool resolve_ipv4(const std::string& hostname, std::vector<std::string>& addresses) {
	++resolver_calls;
	addresses.clear();
	if (!::enabled || !::healthy || !resolver_available || hostname.empty()) return false;
	addresses.push_back("8.8.8.8");
	return true;
}
}

int main() {
	try {
		int sockets[2];
		require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair");
		bt::set_nonblocking(sockets[0]);
		bt::Torrent torrent;
		bt::impl().peer_id = std::string(20, 'P');
		bt::Peer peer;
		peer.fd = sockets[0];
		peer.proxied = true;
		peer.addr.sin_family = AF_INET;
		peer.addr.sin_addr.s_addr = htonl(0x01020304);
		peer.addr.sin_port = htons(6881);
		bt::connected_peer(&torrent, &peer, now_seconds());
		bt::on_writable(&torrent, &peer, now_seconds());
		require(receive(sockets[1], 3) == std::string("\x05\x01\x00", 3), "greeting");
		write_bytes(sockets[1], std::string("\x05", 1));
		bt::on_readable(&torrent, &peer, now_seconds());
		require(peer.state == bt::Peer::ProxyGreeting && peer.out.empty(), "fragmented greeting");
		write_bytes(sockets[1], std::string("\x00", 1));
		bt::on_readable(&torrent, &peer, now_seconds());
		bt::on_writable(&torrent, &peer, now_seconds());
		require(receive(sockets[1], 10) == std::string("\x05\x01\x00\x01\x01\x02\x03\x04\x1a\xe1", 10),
		        "SOCKS CONNECT target");
		write_bytes(sockets[1], std::string("\x05\x00\x00\x03\x03", 5));
		bt::on_readable(&torrent, &peer, now_seconds());
		require(peer.state == bt::Peer::ProxyConnect && peer.out.empty(), "fragmented CONNECT response");
		write_bytes(sockets[1], std::string("abc\x00\x50", 5));
		bt::on_readable(&torrent, &peer, now_seconds());
		require(peer.state == bt::Peer::Handshaking && peer.out.size() == 68, "handshake waits for SOCKS success");
		healthy = false;
		bt::on_writable(&torrent, &peer, now_seconds());
		require(peer.dead, "unhealthy VPN drops existing peer");
		close(sockets[0]); close(sockets[1]);

		sockaddr_in address{};
		require(bt::proxy_address("socks5h://127.0.0.1:1080", address), "valid proxy");
		require(!bt::proxy_address("socks5h://localhost:1080", address), "no blocking proxy DNS");
		require(!bt::proxy_address("socks5h://192.0.2.1:1080", address), "proxy must be local");
		require(!bt::proxy_address("socks5h://127.0.0.2:1080", address), "proxy must use sidecar address");
		require(!bt::proxy_address("http://127.0.0.1:1080", address), "wrong proxy protocol");
		healthy = true;
		test_vpn_bootstrap_resolution();
		bt::Torrent blocked;
		sockaddr_in target{}; target.sin_family = AF_INET; target.sin_port = htons(6881);
		target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bt::connect_peer(&blocked, target, now_seconds());
		require(blocked.peers.empty(), "unhealthy VPN cannot connect directly");
		std::vector<sockaddr_in> peers;
		int interval = 0;
		require(!bt::announce_udp(&blocked, "udp://127.0.0.1:9", true, peers, &interval),
		        "unhealthy VPN blocks UDP trackers");
		bt::announce_http(&blocked, "http://127.0.0.1:9", true, peers, &interval);
		require(http_calls == 1, "HTTP trackers use the shared HTTP transport");
		require(bt::announce_port() == 0, "VPN does not announce a direct port");
		bt::open_listener();
		require(bt::impl().listen_fd < 0, "VPN does not open listener");
#ifdef HAVE_DHT
		test_dht_udp_association();
#endif
#ifdef HAVE_UPNP
		bt::impl().listen_port = 6881;
		bt::map_port();
		require(!upnp_discoveries && !bt::impl().mapped_port, "VPN disables UPnP discovery");
		enabled = false;
		bt::map_port();
		require(upnp_discoveries == 1, "UPnP discovery remains available without VPN");
		enabled = true;
		bt::impl().listen_port = 0;
#endif

		healthy = true;
		test_udp_relay(RelayTest::Success);
		test_udp_relay(RelayTest::RouteChange);
		test_udp_relay(RelayTest::Unhealthy);
		test_udp_relay(RelayTest::ControlClosed);
		test_udp_relay(RelayTest::BadRelay);
		test_direct_udp();
		test_udp_frames();
		test_udp_invalid_ports();
		const int listener = socket(AF_INET, SOCK_STREAM, 0);
		require(listener >= 0, "proxy listener socket");
		sockaddr_in proxy{}; proxy.sin_family = AF_INET; proxy.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		require(bind(listener, reinterpret_cast<sockaddr*>(&proxy), sizeof(proxy)) == 0 &&
		        listen(listener, 1) == 0, "proxy listener");
		socklen_t length = sizeof(proxy);
		require(getsockname(listener, reinterpret_cast<sockaddr*>(&proxy), &length) == 0, "proxy port");
		url = "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port));
		target.sin_addr.s_addr = htonl(0x01020304);
		bt::connect_peer(&blocked, target, now_seconds());
		require(blocked.peers.size() == 1 && blocked.peers[0]->proxied, "peer connects through proxy");
		const int accepted = accept(listener, nullptr, nullptr);
		require(accepted >= 0, "proxy received peer connection");
		bt::on_writable(&blocked, blocked.peers[0].get(), now_seconds());
		require(receive(accepted, 3) == std::string("\x05\x01\x00", 3), "proxy receives greeting first");
		close(accepted); close(listener); close(blocked.peers[0]->fd);
		blocked.peers.clear();

		require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "second socketpair");
		bt::set_nonblocking(sockets[0]);
		bt::Peer rejected;
		rejected.fd = sockets[0]; rejected.proxied = true;
		rejected.route_generation = generation;
		bt::connected_peer(&torrent, &rejected, now_seconds());
		bt::on_writable(&torrent, &rejected, now_seconds());
		receive(sockets[1], 3);
		write_bytes(sockets[1], std::string("\x05\xff", 2));
		bt::on_readable(&torrent, &rejected, now_seconds());
		require(rejected.dead && rejected.out.empty(), "rejected authentication fails closed");
		close(sockets[0]); close(sockets[1]);

		require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "third socketpair");
		bt::set_nonblocking(sockets[0]);
		bt::Peer refused;
		refused.fd = sockets[0]; refused.proxied = true;
		refused.route_generation = generation;
		bt::connected_peer(&torrent, &refused, now_seconds());
		bt::on_writable(&torrent, &refused, now_seconds());
		receive(sockets[1], 3);
		write_bytes(sockets[1], std::string("\x05\x00", 2));
		bt::on_readable(&torrent, &refused, now_seconds());
		bt::on_writable(&torrent, &refused, now_seconds());
		receive(sockets[1], 10);
		write_bytes(sockets[1], std::string("\x05\x05\x00\x01", 4));
		bt::on_readable(&torrent, &refused, now_seconds());
		require(refused.dead && refused.out.empty(), "refused CONNECT fails closed");
		close(sockets[0]); close(sockets[1]);

		enabled = false;
		auto& impl = bt::impl();
		impl.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
		require(impl.listen_fd >= 0, "direct listener");
		impl.listen_port = 6881;
		require(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "direct peer socketpair");
		bt::set_nonblocking(sockets[0]);
		auto live = std::make_shared<bt::Torrent>();
		auto direct = std::make_unique<bt::Peer>();
		direct->fd = sockets[0]; direct->state = bt::Peer::Active;
		direct->last_send = now_seconds();
		live->peers.push_back(std::move(direct));
		impl.torrents.push_back(live);
		std::thread network(bt::net_loop);
		enabled = true;
		++generation;
		bool closed = false;
		for (int i = 0; i < 100 && !closed; ++i) {
			std::this_thread::sleep_for(std::chrono::milliseconds(10));
			std::lock_guard<std::mutex> lock(impl.mu);
			closed = impl.listen_fd < 0 && live->peers.empty();
		}
		{
			std::lock_guard<std::mutex> lock(impl.mu);
			impl.quit = true;
		}
		network.join();
		close(sockets[1]);
		require(closed, "VPN toggle closes direct listener and peer");
		enabled = false;
		bt::Peer stale;
		stale.route_generation = generation;
		generation += 2;
		bt::on_writable(&torrent, &stale, now_seconds());
		require(stale.dead, "rapid route changes invalidate old peers");
		std::cout << "PASS: SOCKS5 negotiation and VPN fail-closed routing\n";
		return 0;
	} catch (const std::exception& e) {
		std::cerr << "FAIL: " << e.what() << '\n';
		return 1;
	}
}
