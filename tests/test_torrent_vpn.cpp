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
std::string last_http_url;
std::vector<std::string> last_http_headers;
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

void authenticate(int client) {
	require(read_exact(client, 3) == net::socks_greeting(), "authenticated greeting");
	write_bytes(client, std::string("\x05\x02", 2));
	require(read_exact(client, 20) == std::string("\x01\x07stremio\x0atest-token", 20),
	        "SOCKS credentials");
	write_bytes(client, std::string("\x01\x00", 2));
}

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
			authenticate(client);
			require(read_exact(client, 10).substr(0, 8) == std::string("\x05\x03\x00\x01\x7f\0\0\x01", 8),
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
			const std::string header("\0\0\0\x01\x08\x08\x08\x08\x1a\xe1", 10);
			require(frame.size() == header.size() + 16 && frame.substr(0, header.size()) == header,
			        "tracker uses the tunnel DNS result");
			if (mode == RelayTest::RouteChange) {
				++generation;
			} else if (mode == RelayTest::Unhealthy) {
				healthy = false;
			} else if (mode == RelayTest::ControlClosed) {
				close(client);
				client = -1;
			} else {
				const std::string& source = header;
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
	bt::TrackerUdp udp;
	std::vector<sockaddr_in> peers;
	int interval = 0;
	bool ok = bt::announce_udp(&torrent, udp, "udp://tracker.invalid.example:6881/announce", true, peers, &interval);
	udp.socket.close();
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
			uint16_t source = 0;
			// connect, announce, announce (connection id reused), scrape
			const int actions[] = {0, 1, 1, 2};
			const ssize_t sizes[] = {16, 98, 98, 36};
			for (int exchange = 0; exchange < 4; ++exchange) {
				const int action = actions[exchange];
				ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &len);
				require(n == sizes[exchange], "direct tracker request");
				require(bt::be32(buf + 8) == uint32_t(action), "direct tracker action");
				if (action) require(bt::be32(buf) == 0 && bt::be32(buf + 4) == 1234,
				                    "connection id reused for a minute (BEP 15)");
				if (exchange == 0) source = from.sin_port;
				require(source == from.sin_port, "UDP tracker keeps the source port across announces");
				std::string response;
				bt::put32(response, uint32_t(action));
				response.append(buf + 12, 4);
				if (action == 0) bt::put64(response, 1234);
				else if (action == 1) {
					bt::put32(response, 90); bt::put32(response, 4); bt::put32(response, 5);
				} else {
					require(std::string(buf + 16, 20) == std::string(20, 'S'), "scrape names the info hash");
					bt::put32(response, 7); bt::put32(response, 11); bt::put32(response, 3);
				}
				require(sendto(fd, response.data(), response.size(), 0, reinterpret_cast<sockaddr*>(&from), len) ==
				        ssize_t(response.size()), "direct tracker response");
			}
		} catch (const std::exception& e) { error = e.what(); }
	});
	bt::Torrent torrent;
	memset(torrent.ih, 'S', sizeof(torrent.ih));
	bt::TrackerUdp udp;
	std::vector<sockaddr_in> peers;
	int interval = 0;
	bt::SwarmCounts announced, scraped;
	const std::string tracker = "udp://127.0.0.1:" + std::to_string(ntohs(address.sin_port));
	const bool ok = bt::announce_udp(&torrent, udp, tracker, true, peers, &interval, &announced) &&
	                bt::announce_udp(&torrent, udp, tracker, false, peers, &interval) &&
	                bt::scrape_udp(&torrent, udp, tracker, scraped);
	server.join();
	close(fd);
	enabled = true;
	require(error.empty(), error.c_str());
	require(ok && interval == 90, "direct tracker remains available");
	require(announced.leechers == 4 && announced.seeders == 5, "UDP announce reports swarm size");
	require(scraped.seeders == 7 && scraped.completed == 11 && scraped.leechers == 3, "UDP scrape result");
}

void test_upload_verified_cache() {
	auto torrent = std::make_shared<bt::Torrent>();
	torrent->has_meta = true;
	torrent->npieces = torrent->nslots = 2;
	torrent->plen = 8;
	torrent->total = 16;
	torrent->have = {1, 0};
	torrent->slot_of = {0, -1};
	bt::ensure_slot_state(torrent.get());
	torrent->ram[0] = std::make_shared<bt::VerifiedPiece>();
	torrent->ram[0]->data = "verified";
	bt::Peer peer;
	auto message = [&](uint8_t id, const std::string& payload) {
		bt::on_message(torrent.get(), &peer, id, payload.data(), payload.size(), now_seconds());
	};
	auto request = [](uint32_t piece, uint32_t begin, uint32_t length) {
		std::string payload;
		bt::put32(payload, piece); bt::put32(payload, begin); bt::put32(payload, length);
		return payload;
	};
	const auto valid = request(0, 2, 4);
	message(6, valid);
	require(peer.uploads.empty(), "upload request while choked is ignored");
	message(2, {});
	require(peer.out == std::string("\0\0\0\1\1", 5), "interested peer receives unchoke");
	message(6, request(0, 7, 2));
	require(peer.uploads.empty(), "out-of-range upload rejected");
	message(6, valid);
	message(8, valid);
	require(peer.uploads.empty(), "cancel removes queued upload");
	message(6, valid);
	require(peer.uploads.size() == 1, "upload queued for the disk worker");
	auto& jobs = bt::impl().upload_jobs;
	while (!jobs.empty()) {
		bt::process_upload_job(jobs.front());
		jobs.pop_front();
	}
	const auto& completed = peer.uploads.front();
	require(completed->ready && completed->frame == std::string("\0\0\0\x0d\x07", 5) + valid.substr(0, 8) + "rifi",
	        "upload contains only the requested verified bytes");
	message(6, request(1, 0, 4));
	require(peer.dead && peer.uploads.empty(), "uncached piece cannot be uploaded");
}

void test_peer_reported_ip() {
	bt::Torrent torrent;
	auto report = [&](uint32_t peer_ip, const std::string& yourip, uint16_t peer_port = 6881) {
		bt::Peer peer;
		peer.addr.sin_family = AF_INET;
		peer.addr.sin_port = htons(peer_port);
		peer.addr.sin_addr.s_addr = htonl(peer_ip);
		peer.proxied = enabled.load();
		peer.route_generation = generation.load();
		const std::string handshake = "d6:yourip" + std::to_string(yourip.size()) + ":" + yourip + "e";
		bt::on_ext_handshake(&torrent, &peer, handshake.data(), handshake.size(), now_seconds());
	};
	const std::string vpn_ip("\xcb\x00\x71\x07", 4), other_ip("\xc6\x33\x64\x01", 4);
	++generation;
	report(0x08080801, vpn_ip);
	report(0x08080801, vpn_ip);  // one peer counts once
	report(0x08080802, vpn_ip);
	report(0x08080802, vpn_ip, 51413);  // another peer behind the same address counts separately
	report(0x08080803, other_ip);
	report(0x08080804, std::string("\x7f\x00\x00\x01", 4));  // loopback ignored
	report(0x08080805, std::string(16, '\x01'));               // IPv6 ignored
	auto result = bt::Engine::get().peer_reported_ip();
	require(result.address == "203.0.113.7" && result.agreeing == 3 && result.peers == 4,
	        "peer yourip reports are deduplicated by peer endpoint and return the majority address");
	++generation;
	result = bt::Engine::get().peer_reported_ip();
	require(result.address.empty() && result.peers == 0, "route change discards old peer reports");
	bt::Peer stale;
	stale.addr.sin_family = AF_INET;
	stale.addr.sin_port = htons(6881);
	stale.addr.sin_addr.s_addr = htonl(0x08080806);
	stale.proxied = enabled.load();
	stale.route_generation = generation.load() - 1;
	const std::string handshake = "d6:yourip4:" + other_ip + "e";
	bt::on_ext_handshake(&torrent, &stale, handshake.data(), handshake.size(), now_seconds());
	result = bt::Engine::get().peer_reported_ip();
	require(result.peers == 0, "a peer from an earlier route cannot report into the current route");
}

void test_udp_frames() {
	sockaddr_in from{};
	size_t header = 0;
	std::string frame("\0\0\0\x01\x01\x02\x03\x04\x1a\xe1", 10);
	bt::put32(frame, 0);
	bt::put32(frame, 123);
	require(net::parse_udp_frame(frame.data(), frame.size(), from, header) &&
	        header == 10 && ntohs(from.sin_port) == 6881, "valid IPv4 frame");
	for (size_t n = 0; n < header; ++n)
		require(!net::parse_udp_frame(frame.data(), n, from, header), "reject truncated frame");
	std::string bad = frame;
	bad[3] = 9;
	require(!net::parse_udp_frame(bad.data(), bad.size(), from, header), "reject invalid address type");
	bad = frame;
	bad[8] = bad[9] = 0;
	require(!net::parse_udp_frame(bad.data(), bad.size(), from, header), "reject zero port");
}

void test_udp_invalid_ports() {
	sockaddr_in proxy{};
	int listener = loopback_socket(SOCK_STREAM, proxy);
	require(listen(listener, 1) == 0, "port test listener");
	url = "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port));
	bt::Torrent torrent;
	bt::TrackerUdp udp;
	std::vector<sockaddr_in> peers;
	int interval = 0;
	for (const std::string& port : {std::string("65536"), std::string("4295032831"),
	                               std::string(4096, '9'), std::string("0"), std::string("12x")}) {
		require(!bt::announce_udp(&torrent, udp, "udp://tracker.invalid.example:" + port, true, peers, &interval),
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
	require(net::parse_udp_frame(inbound.data(), inbound.size(), source, inbound_size) && inbound_size == 10 &&
	        inbound.substr(inbound_size) == "response" && source.sin_addr.s_addr == htonl(0x08080808) &&
	        ntohs(source.sin_port) == 6881, "DHT incoming SOCKS datagram restores source and payload");
	std::string malformed("\0\x01\0\x01\x08\x08\x08\x08\x1a\xe1response", 18);
	inbound_size = malformed.size();
	require(!net::parse_udp_frame(malformed.data(), malformed.size(), source, inbound_size), "DHT rejects malformed SOCKS framing");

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
			authenticate(client);
			require(read_exact(client, 10).substr(0, 8) == std::string("\x05\x03\x00\x01\x7f\0\0\x01", 8),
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
			const std::string query = expected.substr(0, 10) + "d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t2:xy1:y1:qe";
			require(sendto(datagram, query.data(), query.size(), 0, reinterpret_cast<sockaddr*>(&from), from_len) ==
			        ssize_t(query.size()), "unsolicited DHT query delivered to relay");
			datagram_seen = true;
			count = recvfrom(datagram, packet, sizeof(packet), 0, nullptr, nullptr);
			require(count > 10 && std::string(packet, 10) == expected.substr(0, 10),
			        "DHT reply returns to original sender");
			BValue message;
			require(bdecode(packet + 10, size_t(count - 10), message) &&
			        message.get_str("y") == "r" && message.get_str("t") == "xy", "DHT answers the incoming ping");
			proxy_control = client;
			client = -1;
		} catch (const std::exception& e) {
			error = e.what();
		}
		if (client >= 0) close(client);
	});

	auto& state = bt::impl();
	bt::dht_start();
	if (!state.dht_ok || !state.dht_proxied || !state.dht_transport.alive()) {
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
	bt::dht_poll(true, now_seconds());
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

HttpResponse http_get(const std::string& target, long, const std::atomic<bool>*,
                      const std::vector<std::string>& headers, size_t) {
	++http_calls;
	last_http_url = target;
	last_http_headers = headers;
	HttpResponse response;
	if (target.find("/scrape") != std::string::npos) {
		response.status = 200;
		response.body = "d5:filesd20:" + std::string(20, 'S') + "d8:completei9e10:downloadedi12e10:incompletei2eeee";
	}
	return response;
}
bool http_local_redirect_target(const std::string& url) { return url.find("127.0.0.1") != std::string::npos; }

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
bool proxy_credentials(std::string& user, std::string& password) {
	user = "stremio";
	password = "test-token";
	return ::healthy;
}
uint16_t forwarded_port() { return 0; }
uint16_t tunnel_udp_port() { return 0; }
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
		bt::impl().peer_id = std::string(20, 'P');
		test_vpn_bootstrap_resolution();
		test_peer_reported_ip();
		healthy = false;
		bt::Torrent blocked;
		sockaddr_in target{}; target.sin_family = AF_INET; target.sin_port = htons(6881);
		target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bt::connect_peer(&blocked, target, now_seconds());
		require(blocked.peers.empty(), "unhealthy VPN cannot connect directly");
		std::vector<sockaddr_in> peers;
		int interval = 0;
		bt::TrackerUdp udp;
		require(!bt::announce_udp(&blocked, udp, "udp://127.0.0.1:9", true, peers, &interval),
		        "unhealthy VPN blocks UDP trackers");
		bt::announce_http(&blocked, "http://127.0.0.1:9", true, peers, &interval);
		require(http_calls == 0, "unhealthy VPN blocks HTTP trackers");
		healthy = true;
		bt::announce_http(&blocked, "http://127.0.0.1:9", true, peers, &interval);
		require(http_calls == 0, "VPN rejects local tracker URLs");
		bt::announce_http(&blocked, "https://tracker.invalid.example/announce", true, peers, &interval);
		require(http_calls == 1 && last_http_headers == std::vector<std::string>{"User-Agent: Stremio-PS5/1.0"},
		        "HTTP announces use the shared transport with a non-browser tracker user agent");
		require(bt::scrape_url("https://t.example/x/announce.php?passkey=k") == "https://t.example/x/scrape.php?passkey=k" &&
		        bt::scrape_url("https://t.example/announce") == "https://t.example/scrape" &&
		        bt::scrape_url("https://t.example/a/b") == "" && bt::scrape_url("https://t.example/") == "",
		        "BEP 48 scrape URL derivation");
		memset(blocked.ih, 'S', sizeof(blocked.ih));
		bt::SwarmCounts scraped;
		require(bt::scrape_http(&blocked, "https://tracker.invalid.example/announce", scraped) && http_calls == 2 &&
		        scraped.seeders == 9 && scraped.leechers == 2 && scraped.completed == 12 &&
		        last_http_url.rfind("https://tracker.invalid.example/scrape?info_hash=SSSS", 0) == 0 &&
		        last_http_headers == std::vector<std::string>{"User-Agent: Stremio-PS5/1.0"},
		        "HTTP scrape uses the shared HTTP transport");
		require(!bt::scrape_http(&blocked, "https://tracker.invalid.example/a", scraped) && http_calls == 2,
		        "tracker without a scrape URL is not scraped");
		require(!bt::scrape_http(&blocked, "http://127.0.0.1:9/announce", scraped) && http_calls == 2,
		        "VPN rejects local scrape URLs");
		healthy = false;
		require(!bt::scrape_http(&blocked, "https://tracker.invalid.example/announce", scraped) && http_calls == 2,
		        "unhealthy VPN blocks scrapes");
		healthy = true;
		memset(blocked.ih, 0, sizeof(blocked.ih));
		healthy = false;
		require(bt::announce_port() == 0, "VPN does not announce a direct port");
		bt::open_listener();
		require(!bt::impl().listener.is_open(), "unhealthy VPN does not open listener");
		healthy = true;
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
		test_upload_verified_cache();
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
		authenticate(accepted);
		require(read_exact(accepted, 10) == std::string("\x05\x01\x00\x01\x01\x02\x03\x04\x1a\xe1", 10),
		        "SOCKS CONNECT target");
		auto* peer = blocked.peers[0].get();
		write_bytes(accepted, std::string("\x05\x00\x00", 3));
		bt::on_writable(&blocked, peer, now_seconds());
		require(peer->state == bt::Peer::Connecting && peer->out.empty(), "wait for fragmented SOCKS reply");
		write_bytes(accepted, std::string("\x01\0\0\0\0\0\0", 7));
		pollfd ready{peer->fd, POLLIN, 0};
		require(poll(&ready, 1, 2000) > 0, "SOCKS reply ready");
		bt::on_writable(&blocked, peer, now_seconds());
		while (peer->state == bt::Peer::Connecting && poll(&ready, 1, 2000) > 0)
			bt::on_writable(&blocked, peer, now_seconds());
		require(peer->state == bt::Peer::Handshaking, "BitTorrent handshake follows SOCKS success");
		require(read_exact(accepted, 68).size() == 68, "BitTorrent handshake sent");
		healthy = false;
		bt::on_writable(&blocked, peer, now_seconds());
		require(peer->dead, "unhealthy VPN drops existing peer");
		bt::close_peer(&blocked, peer, now_seconds());
		close(accepted); close(listener);

		enabled = false;
		auto& impl = bt::impl();
		bt::open_listener();
		require(impl.listener.is_open(), "direct listener");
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
			closed = !impl.listener.is_open() && live->peers.empty();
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
		bt::on_writable(&blocked, &stale, now_seconds());
		require(stale.dead, "rapid route changes invalidate old peers");

		enabled = true;
		healthy = false;
		impl.quit = false;
		auto stopped = std::make_shared<bt::Torrent>();
		stopped->stopped = true;
		auto current = std::make_shared<bt::Torrent>();
		std::promise<void> release;
		stopped->discovery_workers.push_back(std::async(std::launch::async, [done = release.get_future()] {
			done.wait();  // model noninterruptible DNS on the stopped torrent
		}));
		impl.torrents = {stopped, current};
		std::thread next_network(bt::net_loop);
		auto observer = std::async(std::launch::async, [&] {
			std::unique_lock<std::mutex> lock(impl.mu);
			return impl.cv.wait_for(lock, std::chrono::seconds(1), [&] {
				return impl.torrents.size() == 1 && impl.torrents.front() == current;
			});
		});
		const bool retired_while_blocked = observer.wait_for(std::chrono::seconds(2)) == std::future_status::ready &&
		    observer.get();
		release.set_value();
		{
			std::lock_guard<std::mutex> lock(impl.mu);
			impl.quit = true;
		}
		next_network.join();
		require(retired_while_blocked, "blocked discovery must not hold up the next torrent");
		std::cout << "PASS: SOCKS5 negotiation and VPN fail-closed routing\n";
		return 0;
	} catch (const std::exception& e) {
		std::cerr << "FAIL: " << e.what() << '\n';
		return 1;
	}
}
