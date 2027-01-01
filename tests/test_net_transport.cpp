#include "net_transport.h"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {
std::atomic<bool> vpn_enabled{false};
std::atomic<bool> vpn_healthy{false};
std::atomic<uint64_t> generation{1};
std::string configured_proxy_url;

void exact_read(int fd, void* output, size_t size) {
	auto* bytes = static_cast<char*>(output);
	size_t offset = 0;
	while (offset < size) {
		const ssize_t n = recv(fd, bytes + offset, size - offset, 0);
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
			pollfd ready{fd, POLLIN, 0};
			assert(poll(&ready, 1, 2000) > 0);
			continue;
		}
		if (n <= 0) std::fprintf(stderr, "transport test read ended: wanted=%zu errno=%d\n", size, errno);
		assert(n > 0);
		offset += static_cast<size_t>(n);
	}
}

std::string exact_read(int fd, size_t size) {
	std::string result(size, '\0');
	exact_read(fd, result.data(), size);
	return result;
}

void exact_write(int fd, const void* data, size_t size) {
	const auto* bytes = static_cast<const char*>(data);
	size_t offset = 0;
	while (offset < size) {
		const ssize_t n = send(fd, bytes + offset, size - offset, MSG_NOSIGNAL);
		assert(n > 0);
		offset += static_cast<size_t>(n);
	}
}

int loopback_socket(int type, sockaddr_in& address) {
	const int fd = socket(AF_INET, type, 0);
	assert(fd >= 0);
	address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
	socklen_t size = sizeof(address);
	assert(getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) == 0);
	return fd;
}

int listen_loopback(sockaddr_in& address) {
	const int fd = loopback_socket(SOCK_STREAM, address);
	assert(listen(fd, 4) == 0);
	return fd;
}

void set_vpn(bool enabled, bool healthy, const std::string& url = {}) {
	vpn_enabled.store(enabled);
	vpn_healthy.store(healthy);
	configured_proxy_url = url;
	++generation;
}

void socks_auth_and_request(int client, unsigned char command, sockaddr_in* request_target = nullptr) {
	assert(exact_read(client, 3) == std::string("\x05\x01\x02", 3));
	const unsigned char selected[] = {5, 2};
	exact_write(client, selected, sizeof(selected));
	assert(exact_read(client, 2) == std::string("\x01\x07", 2));
	assert(exact_read(client, 7) == "stremio");
	assert(exact_read(client, 1) == std::string("\x20", 1));
	assert(exact_read(client, 32) == "0123456789abcdef0123456789abcdef");
	const unsigned char authenticated[] = {1, 0};
	exact_write(client, authenticated, sizeof(authenticated));
	assert(exact_read(client, 4) == std::string({char(5), char(command), char(0), char(1)}));
	const std::string address = exact_read(client, 6);
	if (request_target) {
		request_target->sin_family = AF_INET;
		memcpy(&request_target->sin_addr.s_addr, address.data(), 4);
		memcpy(&request_target->sin_port, address.data() + 4, 2);
	}
}

std::string socks_reply(const sockaddr_in& address) {
	std::string reply("\x05\x00\x00\x01", 4);
	reply.append(reinterpret_cast<const char*>(&address.sin_addr.s_addr), 4);
	reply.append(reinterpret_cast<const char*>(&address.sin_port), 2);
	return reply;
}

void test_direct_tcp() {
	set_vpn(false, false);
	sockaddr_in address{};
	const int listener = listen_loopback(address);
	std::thread server([&] {
		const int client = accept(listener, nullptr, nullptr);
		assert(client >= 0);
		const std::string request = exact_read(client, 4);
		assert(request == "ping");
		exact_write(client, "pong", 4);
		close(client);
	});
	const int client = net::connect_tcp(address, 2000, nullptr);
	assert(client >= 0);
	exact_write(client, "ping", 4);
	assert(exact_read(client, 4) == "pong");
	close(client);
	server.join();
	close(listener);
}

void test_authenticated_tcp_connect() {
	sockaddr_in proxy{};
	const int listener = listen_loopback(proxy);
	set_vpn(true, true, "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port)));
	sockaddr_in target{};
	target.sin_family = AF_INET;
	target.sin_addr.s_addr = htonl(0x08080808);
	target.sin_port = htons(443);
	std::thread server([&] {
		const int client = accept(listener, nullptr, nullptr);
		assert(client >= 0);
		socks_auth_and_request(client, 1);
		const std::string response = socks_reply(target);
		exact_write(client, response.data(), response.size());
		assert(exact_read(client, 4) == "data");
		exact_write(client, "back", 4);
		close(client);
	});
	const int client = net::connect_tcp(target, 2000, nullptr);
	assert(client >= 0);
	exact_write(client, "data", 4);
	assert(exact_read(client, 4) == "back");
	close(client);
	server.join();
	close(listener);
}

void test_bidirectional_udp_association() {
	sockaddr_in proxy{}, relay{};
	const int listener = listen_loopback(proxy);
	const int relay_fd = loopback_socket(SOCK_DGRAM, relay);
	set_vpn(true, true, "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port)));
	std::thread server([&] {
		const int control = accept(listener, nullptr, nullptr);
		assert(control >= 0);
		sockaddr_in request{};
		socks_auth_and_request(control, 3, &request);
		assert(request.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && request.sin_port != 0);
		const std::string response = socks_reply(relay);
		exact_write(control, response.data(), response.size());
		for (int i = 0; i < 2; ++i) {
			char packet[128];
			sockaddr_in from{};
			socklen_t size = sizeof(from);
			const ssize_t n = recvfrom(relay_fd, packet, sizeof(packet), 0,
			                           reinterpret_cast<sockaddr*>(&from), &size);
			assert(n >= 13);
			assert(from.sin_port == request.sin_port);
			sockaddr_in destination{};
			size_t header = 0;
			assert(net::parse_udp_frame(packet, static_cast<size_t>(n), destination, header));
			assert(destination.sin_port == htons(static_cast<uint16_t>(9000 + i)));
			std::string reply("\0\0\0\x01", 4);
			reply.append(reinterpret_cast<const char*>(&destination.sin_addr.s_addr), 4);
			reply.append(reinterpret_cast<const char*>(&destination.sin_port), 2);
			reply.append(packet + header, static_cast<size_t>(n) - header);
			assert(sendto(relay_fd, reply.data(), reply.size(), 0,
			              reinterpret_cast<sockaddr*>(&from), size) == ssize_t(reply.size()));
		}
		char end;
		assert(recv(control, &end, 1, 0) == 0);
		close(control);
	});
	net::UdpSocket udp;
	assert(udp.open(0, 2000, nullptr));
	for (int i = 0; i < 2; ++i) {
		sockaddr_in target{};
		target.sin_family = AF_INET;
		target.sin_addr.s_addr = htonl(0x08080808 + static_cast<uint32_t>(i));
		target.sin_port = htons(static_cast<uint16_t>(9000 + i));
		const std::string payload = i ? "two" : "one";
		assert(udp.send_to(target, payload.data(), payload.size()));
		pollfd ready{udp.fd(), POLLIN, 0};
		assert(poll(&ready, 1, 2000) == 1);
		char buffer[128];
		char* received = nullptr;
		sockaddr_in from{};
		const ssize_t count = udp.receive(buffer, sizeof(buffer), from, &received);
		assert(count == ssize_t(payload.size()) && std::string(received, size_t(count)) == payload);
		assert(from.sin_addr.s_addr == target.sin_addr.s_addr && from.sin_port == target.sin_port);
	}
	udp.close();
	server.join();
	close(listener);
	close(relay_fd);
}

std::string stun_success(const std::string& request, uint16_t attribute, uint32_t address) {
	std::string response("\x01\x01\x00\x0c", 4);
	response.append(request, 4, 16);
	const uint32_t value = attribute == 0x0020 ? htonl(address ^ 0x2112A442u) : htonl(address);
	response.append({char(attribute >> 8), char(attribute & 0xff), 0, 8, 0, 1, 0x12, 0x34});
	response.append(reinterpret_cast<const char*>(&value), 4);
	return response;
}

void test_stun_parser() {
	const unsigned char transaction[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
	const std::string request = net::stun_binding_request(transaction);
	assert(request.size() == 20 && request[1] == 1);
	in_addr mapped{};
	std::string response = stun_success(request, 0x0020, 0xcb007107);
	assert(net::parse_stun_binding_response(response.data(), response.size(), transaction, mapped));
	assert(mapped.s_addr == htonl(0xcb007107));
	response = stun_success(request, 0x0001, 0xc6336401);
	assert(net::parse_stun_binding_response(response.data(), response.size(), transaction, mapped));
	assert(mapped.s_addr == htonl(0xc6336401));
	const unsigned char other[12] = {};
	assert(!net::parse_stun_binding_response(response.data(), response.size(), other, mapped));
	assert(!net::parse_stun_binding_response(response.data(), response.size() - 1, transaction, mapped));
}

void test_direct_stun_probe() {
	set_vpn(false, false);
	sockaddr_in server{};
	const int fd = loopback_socket(SOCK_DGRAM, server);
	std::thread responder([&] {
		char packet[128];
		sockaddr_in from{};
		socklen_t size = sizeof(from);
		const ssize_t n = recvfrom(fd, packet, sizeof(packet), 0, reinterpret_cast<sockaddr*>(&from), &size);
		assert(n == 20);
		const std::string response = stun_success(std::string(packet, 20), 0x0020, 0xcb007107);
		assert(sendto(fd, response.data(), response.size(), 0, reinterpret_cast<sockaddr*>(&from), size) ==
		       ssize_t(response.size()));
	});
	assert(net::stun_public_ipv4(server, 2000, nullptr) == "203.0.113.7");
	responder.join();
	close(fd);
}

void test_closed_route_never_falls_back() {
	set_vpn(true, false, "socks5h://127.0.0.1:1");
	sockaddr_in target{};
	target.sin_family = AF_INET;
	target.sin_addr.s_addr = htonl(0x08080808);
	target.sin_port = htons(443);
	assert(net::connect_tcp(target, 50, nullptr) < 0);
	std::vector<sockaddr_in> resolved;
	assert(!net::resolve_ipv4("example.com", 443, resolved) && resolved.empty());
	net::UdpSocket udp;
	assert(!udp.open(0, 50, nullptr));
}

}  // namespace

namespace vpn {
bool enabled() { return vpn_enabled.load(); }
bool healthy() { return vpn_healthy.load(); }
std::string proxy_url() { return configured_proxy_url; }
bool proxy_credentials(std::string& user, std::string& password) {
	if (!healthy()) return false;
	user = "stremio";
	password = "0123456789abcdef0123456789abcdef";
	return true;
}
uint16_t forwarded_port() { return 0; }
uint16_t tunnel_udp_port() { return 0; }
uint64_t routing_generation() { return generation.load(); }
bool resolve_ipv4(const std::string&, std::vector<std::string>& out) {
	out.clear();
	return false;
}
}  // namespace vpn

int main() {
	test_direct_tcp();
	test_authenticated_tcp_connect();
	test_bidirectional_udp_association();
	test_stun_parser();
	test_direct_stun_probe();
	test_closed_route_never_falls_back();
	sockaddr_in target{};
	target.sin_family = AF_INET;
	target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sin_port = htons(3478);
	assert(net::stun_public_ipv4(target, 50, nullptr).empty());
}
