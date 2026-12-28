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
		bt::Torrent blocked;
		sockaddr_in target{}; target.sin_family = AF_INET; target.sin_port = htons(6881);
		target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bt::connect_peer(&blocked, target, now_seconds());
		require(blocked.peers.empty(), "unhealthy VPN cannot connect directly");
		std::vector<sockaddr_in> peers;
		int interval = 0;
		require(!bt::announce_udp(&blocked, "udp://127.0.0.1:9", true, peers, &interval),
		        "UDP trackers disabled");
		bt::announce_http(&blocked, "http://127.0.0.1:9", true, peers, &interval);
		require(http_calls == 1, "HTTP trackers use the shared HTTP transport");
		require(bt::announce_port() == 0, "VPN does not announce a direct port");
		bt::open_listener();
		require(bt::impl().listen_fd < 0, "VPN does not open listener");
#ifdef HAVE_DHT
		bt::dht_start();
		require(bt::impl().dht_fd < 0, "VPN does not open DHT socket");
		errno = 0;
		require(dht_sendto(-1, "", 0, 0, nullptr, 0) == -1 && errno == EACCES, "VPN blocks DHT sends");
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
