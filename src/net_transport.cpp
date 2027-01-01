#include "net_transport.h"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <random>

#include "vpn.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#ifdef PLATFORM_PS5_NATIVE
extern "C" int vpn_native_socket_guard_allow_relay_port(uint16_t port);
extern "C" void vpn_native_socket_guard_release_relay_port(uint16_t port);
#endif

namespace net {
namespace {

constexpr unsigned char kConnect = 1, kBind = 2, kAssociate = 3;
constexpr size_t kReplySize = 10;

bool set_nonblocking(int fd) {
	const int flags = fcntl(fd, F_GETFL, 0);
	return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

void no_sigpipe(int fd) {
#ifdef SO_NOSIGPIPE
	int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
	(void)fd;
#endif
}

// The sidecar's SOCKS5 endpoint: a numeric loopback address only, so that
// finding it can neither block nor leak DNS.
bool proxy_endpoint(sockaddr_in& address) {
	const std::string url = vpn::proxy_url();
	constexpr char prefix[] = "socks5h://127.0.0.1:";
	constexpr size_t length = sizeof(prefix) - 1;
	if (url.compare(0, length, prefix) != 0 || url.size() == length || url.size() > length + 5) return false;
	unsigned port = 0;
	for (size_t i = length; i < url.size(); ++i) {
		if (url[i] < '0' || url[i] > '9') return false;
		port = port * 10 + unsigned(url[i] - '0');
	}
	if (!port || port > 65535) return false;
	address = {};
	address.sin_family = AF_INET;
	address.sin_port = htons(uint16_t(port));
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return true;
}

void append_address(std::string& out, const sockaddr_in& address) {
	out += char(1);
	out.append(reinterpret_cast<const char*>(&address.sin_addr.s_addr), 4);
	out.append(reinterpret_cast<const char*>(&address.sin_port), 2);
}

// Greeting, RFC 1929 credentials and the request, sent back to back.
bool socks_request(unsigned char command, const sockaddr_in& address, std::string& out) {
	std::string user, password;
	if (!vpn::proxy_credentials(user, password) || user.empty() || password.empty() ||
	    user.size() > 255 || password.size() > 255) return false;
	out = socks_greeting();
	out += char(1);
	out += char(user.size());
	out += user;
	out += char(password.size());
	out += password;
	out += char(5);
	out += char(command);
	out += char(0);
	append_address(out, address);
	std::fill(password.begin(), password.end(), '\0');
	return true;
}

bool parse_reply(const unsigned char* reply, sockaddr_in& address) {
	if (reply[0] != 5 || reply[1] != 0 || reply[2] != 0 || reply[3] != 1) return false;
	address = {};
	address.sin_family = AF_INET;
	memcpy(&address.sin_addr.s_addr, reply + 4, 4);
	memcpy(&address.sin_port, reply + 8, 2);
	return true;
}

bool control_alive(int fd) {
	pollfd control{fd, POLLIN, 0};
	if (poll(&control, 1, 0) < 0) return false;
	// The sidecar never sends on an established association's control
	// connection; readability means it closed.
	return !(control.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL));
}

bool wait_status(TcpConnect& connection, int timeout_ms, const std::atomic<bool>* cancel) {
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	for (;;) {
		if ((cancel && cancel->load()) || std::chrono::steady_clock::now() >= deadline) {
			connection.close();
			return false;
		}
		if (connection.advance() != TcpConnect::Status::Pending) break;
		pollfd descriptor{connection.fd(), connection.events(), 0};
		const int result = poll(&descriptor, 1, 100);
		if (result < 0 && errno != EINTR) {
			connection.close();
			return false;
		}
	}
	return connection.status() == TcpConnect::Status::Connected;
}

}  // namespace

std::string socks_greeting() { return std::string("\x05\x01\x02", 3); }

bool Route::valid() const {
	return generation == vpn::routing_generation() && vpn == vpn::enabled() && (!vpn || vpn::healthy());
}

Route current_route() {
	Route route;
	route.vpn = vpn::enabled();
	route.generation = vpn::routing_generation();
	return route;
}

bool sidecar_mode() { return vpn::enabled(); }

TcpConnect::TcpConnect(TcpConnect&& other) noexcept { *this = std::move(other); }

TcpConnect& TcpConnect::operator=(TcpConnect&& other) noexcept {
	if (this == &other) return *this;
	close();
	phase_ = other.phase_;
	fd_ = other.fd_;
	proxied_ = other.proxied_;
	accept_ = other.accept_;
	status_ = other.status_;
	route_ = other.route_;
	remote_ = other.remote_;
	bound_ = other.bound_;
	out_ = std::move(other.out_);
	out_off_ = other.out_off_;
	memcpy(in_, other.in_, sizeof(in_));
	in_need_ = other.in_need_;
	in_have_ = other.in_have_;
	other.fd_ = -1;
	other.status_ = Status::Failed;
	other.phase_ = Phase::Done;
	return *this;
}

TcpConnect::~TcpConnect() { close(); }

bool TcpConnect::open_socket(const sockaddr_in& address) {
	fd_ = socket(AF_INET, SOCK_STREAM, 0);
	if (fd_ < 0) return false;
	if (!set_nonblocking(fd_)) return fail(), false;
	no_sigpipe(fd_);
	// Re-check immediately before the socket can leave the process.
	if (!route_.valid()) return fail(), false;
	const int result = ::connect(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
	if (result != 0 && errno != EINPROGRESS && errno != EINTR && errno != EWOULDBLOCK && errno != EAGAIN)
		return fail(), false;
	status_ = Status::Pending;
	phase_ = Phase::Connecting;
	return true;
}

bool TcpConnect::start(const sockaddr_in& target) {
	close();
	route_ = current_route();
	remote_ = target;
	accept_ = false;
	if (!route_.valid() || target.sin_family != AF_INET) return fail(), false;
	if (!route_.vpn) {
		proxied_ = false;
		return open_socket(target);
	}
	sockaddr_in proxy{};
	if (!proxy_endpoint(proxy) || !socks_request(kConnect, target, out_)) return fail(), false;
	proxied_ = true;
	in_need_ = 2 + 2 + kReplySize;
	return open_socket(proxy);
}

bool TcpConnect::start_accept() {
	close();
	route_ = current_route();
	accept_ = true;
	if (!route_.vpn || !route_.valid()) return fail(), false;
	sockaddr_in proxy{}, any{};
	any.sin_family = AF_INET;
	if (!proxy_endpoint(proxy) || !socks_request(kBind, any, out_)) return fail(), false;
	proxied_ = true;
	in_need_ = 2 + 2 + kReplySize;
	return open_socket(proxy);
}

bool TcpConnect::start_associate(const sockaddr_in& client) {
	close();
	route_ = current_route();
	accept_ = false;
	sockaddr_in proxy{};
	if (!route_.vpn || !route_.valid() || !proxy_endpoint(proxy) ||
	    !socks_request(kAssociate, client, out_)) return fail(), false;
	proxied_ = true;
	in_need_ = 2 + 2 + kReplySize;
	return open_socket(proxy);
}

short TcpConnect::events() const {
	switch (phase_) {
		case Phase::Connecting:
		case Phase::Sending: return POLLOUT;
		case Phase::Receiving:
		case Phase::Waiting: return POLLIN;
		case Phase::Done: break;
	}
	return 0;
}

TcpConnect::Status TcpConnect::fail() {
	if (fd_ >= 0) ::close(fd_);
	fd_ = -1;
	std::fill(out_.begin(), out_.end(), '\0');
	out_.clear();
	phase_ = Phase::Done;
	status_ = Status::Failed;
	return status_;
}

TcpConnect::Status TcpConnect::advance() {
	if (status_ != Status::Pending) return status_;
	if (!route_.valid()) return fail();
	if (phase_ == Phase::Connecting) {
		pollfd descriptor{fd_, POLLOUT, 0};
		if (poll(&descriptor, 1, 0) <= 0) return status_;
		int error = 0;
		socklen_t length = sizeof(error);
		if (getsockopt(fd_, SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error) return fail();
		if (!proxied_) {
			phase_ = Phase::Done;
			return status_ = Status::Connected;
		}
		phase_ = Phase::Sending;
	}
	if (phase_ == Phase::Sending) {
		while (out_off_ < out_.size()) {
			const ssize_t sent = send(fd_, out_.data() + out_off_, out_.size() - out_off_, MSG_NOSIGNAL);
			if (sent > 0) {
				out_off_ += size_t(sent);
				continue;
			}
			if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return status_;
			return fail();
		}
		std::fill(out_.begin(), out_.end(), '\0');
		out_.clear();
		out_off_ = 0;
		in_have_ = 0;
		phase_ = Phase::Receiving;
	}
	while (in_have_ < in_need_) {
		// Exact reads: bytes after the reply belong to the application.
		const ssize_t received = recv(fd_, in_ + in_have_, in_need_ - in_have_, 0);
		if (received > 0) {
			in_have_ += size_t(received);
			continue;
		}
		if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return status_;
		return fail();
	}
	if (phase_ == Phase::Receiving) {
		sockaddr_in reply{};
		if (in_[0] != 5 || in_[1] != 2 || in_[2] != 1 || in_[3] != 0 ||
		    !parse_reply(in_ + 4, reply)) return fail();
		bound_ = reply;
		if (accept_) {
			phase_ = Phase::Waiting;
			in_need_ = kReplySize;
			in_have_ = 0;
			return status_;
		}
	} else {
		sockaddr_in remote{};
		if (!parse_reply(in_, remote)) return fail();
		remote_ = remote;
	}
	if (!route_.valid()) return fail();
	phase_ = Phase::Done;
	return status_ = Status::Connected;
}

int TcpConnect::release() {
	if (status_ != Status::Connected || !route_.valid()) return -1;
	const int fd = fd_;
	fd_ = -1;
	phase_ = Phase::Done;
	return fd;
}

void TcpConnect::close() {
	if (fd_ >= 0) ::close(fd_);
	fd_ = -1;
	std::fill(out_.begin(), out_.end(), '\0');
	out_.clear();
	out_off_ = in_have_ = in_need_ = 0;
	phase_ = Phase::Done;
	status_ = Status::Failed;
}

int connect_tcp(const sockaddr_in& target, int timeout_ms, const std::atomic<bool>* cancel, Route* route) {
	TcpConnect connection;
	if (!connection.start(target) || !wait_status(connection, timeout_ms, cancel)) return -1;
	if (route) *route = connection.route();
	return connection.release();
}

bool TcpListener::open(uint16_t first_port, uint16_t last_port, size_t backlog) {
	close();
	route_ = current_route();
	if (!route_.valid()) return false;
	if (route_.vpn) {
		port_ = vpn::forwarded_port();
		if (!port_) return false;
		backlog_ = backlog ? backlog : 1;
		for (size_t i = 0; i < backlog_; ++i) {
			pending_.emplace_back();
			pending_.back().start_accept();
		}
		open_ = true;
		return true;
	}
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return false;
	int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	sockaddr_in address{};
	address.sin_family = AF_INET;
	for (unsigned port = first_port; port <= last_port && !port_; ++port) {
		address.sin_port = htons(uint16_t(port));
		if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0) port_ = uint16_t(port);
	}
	if (!port_ || listen(fd, 32) != 0 || !set_nonblocking(fd) || !route_.valid()) {
		::close(fd);
		port_ = 0;
		return false;
	}
	listen_fd_ = fd;
	open_ = true;
	return true;
}

size_t TcpListener::poll_fd_count() const {
	if (!open_) return 0;
	if (!route_.vpn) return 1;
	size_t count = 0;
	for (const auto& pending : pending_)
		if (pending.fd() >= 0) ++count;
	return count;
}

bool TcpListener::ready() const {
	return open_ && route_.valid() && (!route_.vpn ||
	    std::any_of(pending_.begin(), pending_.end(),
	                [](const TcpConnect& connection) { return connection.waiting_for_peer(); }));
}

void TcpListener::add_poll_fds(std::vector<pollfd>& fds) const {
	if (!open_) return;
	if (!route_.vpn) {
		fds.push_back({listen_fd_, POLLIN, 0});
		return;
	}
	for (const auto& pending : pending_)
		if (pending.fd() >= 0) fds.push_back({pending.fd(), pending.events(), 0});
}

void TcpListener::accept(std::vector<Accepted>& out, size_t max) {
	if (!open_) return;
	if (!route_.valid()) {
		close();
		return;
	}
	if (!route_.vpn) {
		while (out.size() < max) {
			sockaddr_in remote{};
			socklen_t length = sizeof(remote);
			const int fd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&remote), &length);
			if (fd < 0) return;
			if (!route_.valid()) {
				::close(fd);
				close();
				return;
			}
			if (!set_nonblocking(fd)) {
				::close(fd);
				continue;
			}
			no_sigpipe(fd);
			out.push_back({fd, remote});
		}
		return;
	}
	for (auto& pending : pending_) {
		if (out.size() >= max) break;
		const auto status = pending.advance();
		if (status == TcpConnect::Status::Connected) {
			const int fd = pending.release();
			if (fd >= 0) out.push_back({fd, pending.remote()});
			pending.start_accept();
		} else if (status == TcpConnect::Status::Failed && pending.fd() < 0) {
			// A refused or closed BIND is retried by the next service pass
			// at most once per call, which the caller paces.
			pending.start_accept();
		}
	}
}

void TcpListener::close() {
	if (listen_fd_ >= 0) ::close(listen_fd_);
	listen_fd_ = -1;
	pending_.clear();
	open_ = false;
	port_ = 0;
}

bool UdpSocket::open(uint16_t bind_port, int timeout_ms, const std::atomic<bool>* cancel) {
	close();
	route_ = current_route();
	if (!route_.valid()) return false;
	if (!route_.vpn) {
		fd_ = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd_ < 0) return false;
		sockaddr_in any{};
		any.sin_family = AF_INET;
		any.sin_port = htons(bind_port);
		bool bound = bind_port && bind(fd_, reinterpret_cast<sockaddr*>(&any), sizeof(any)) == 0;
		if (!bound) {
			any.sin_port = 0;
			bound = bind(fd_, reinterpret_cast<sockaddr*>(&any), sizeof(any)) == 0;
		}
		socklen_t length = sizeof(any);
		if (!bound || getsockname(fd_, reinterpret_cast<sockaddr*>(&any), &length) != 0 ||
		    !set_nonblocking(fd_) || !route_.valid()) {
			close();
			return false;
		}
		bound_port_ = ntohs(any.sin_port);
		return true;
	}
	const uint16_t forwarded = vpn::tunnel_udp_port();
	if (bind_port && bind_port != forwarded) return false;
	fd_ = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd_ < 0) return false;
	sockaddr_in local{};
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t length = sizeof(local);
	TcpConnect control;
	if (bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0 &&
	    getsockname(fd_, reinterpret_cast<sockaddr*>(&local), &length) == 0) {
		// The authenticated sidecar interprets 127.0.0.2 as a request to
		// bind its configured forwarded port; the port field pins our client.
		if (bind_port) local.sin_addr.s_addr = htonl(INADDR_LOOPBACK + 1);
		if (control.start_associate(local) && wait_status(control, timeout_ms, cancel)) {
			const auto& relay = control.bound();
			bool admitted = relay.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && relay.sin_port;
#ifdef PLATFORM_PS5_NATIVE
			// The guard admits this loopback port only for the association's lifetime.
			admitted = admitted && vpn_native_socket_guard_allow_relay_port(ntohs(relay.sin_port)) == 0;
#endif
			if (admitted) relay_port_ = ntohs(relay.sin_port);
			if (admitted &&
			    ::connect(fd_, reinterpret_cast<const sockaddr*>(&relay), sizeof(relay)) == 0 &&
			    set_nonblocking(fd_) && route_.valid() && (control_ = control.release()) >= 0) {
				bound_port_ = bind_port;
				return true;
			}
		}
	}
	close();
	return false;
}

bool UdpSocket::alive() const {
	return fd_ >= 0 && route_.valid() && (!route_.vpn || control_alive(control_));
}

bool UdpSocket::send_to(const sockaddr_in& to, const void* data, size_t size) {
	if (!alive() || to.sin_family != AF_INET || !to.sin_port ||
	    size > 65507u - (route_.vpn ? kReplySize : 0)) return false;
	if (!route_.vpn)
		return sendto(fd_, data, size, MSG_NOSIGNAL, reinterpret_cast<const sockaddr*>(&to), sizeof(to)) == ssize_t(size);
	unsigned char header[kReplySize] = {0, 0, 0, 1};
	memcpy(header + 4, &to.sin_addr.s_addr, 4);
	memcpy(header + 8, &to.sin_port, 2);
	iovec parts[2] = {{header, sizeof(header)}, {const_cast<void*>(data), size}};
	msghdr message{};
	message.msg_iov = parts;
	message.msg_iovlen = 2;
	return sendmsg(fd_, &message, MSG_NOSIGNAL) == ssize_t(sizeof(header) + size);
}

bool parse_udp_frame(const char* data, size_t size, sockaddr_in& from, size_t& header) {
	if (size < kReplySize || data[0] || data[1] || data[2] || data[3] != 1) return false;
	from = {};
	from.sin_family = AF_INET;
	memcpy(&from.sin_addr.s_addr, data + 4, 4);
	memcpy(&from.sin_port, data + 8, 2);
	header = kReplySize;
	return from.sin_port != 0 && from.sin_addr.s_addr != htonl(INADDR_ANY);
}

ssize_t UdpSocket::receive(char* buffer, size_t capacity, sockaddr_in& from, char** payload) {
	if (fd_ < 0) return -1;
	if (!route_.vpn) {
		socklen_t length = sizeof(from);
		const ssize_t n = recvfrom(fd_, buffer, capacity, 0, reinterpret_cast<sockaddr*>(&from), &length);
		if (n < 0) return -1;
		if (!alive() || length < socklen_t(sizeof(sockaddr_in)) || from.sin_family != AF_INET) return 0;
		*payload = buffer;
		return n;
	}
	const ssize_t n = recv(fd_, buffer, capacity, 0);
	if (n < 0) return -1;
	size_t header = 0;
	if (!alive() || !parse_udp_frame(buffer, size_t(n), from, header)) return 0;
	*payload = buffer + header;
	return n - ssize_t(header);
}

void UdpSocket::close() {
	if (fd_ >= 0) ::close(fd_);
	if (control_ >= 0) ::close(control_);
#ifdef PLATFORM_PS5_NATIVE
	if (relay_port_) vpn_native_socket_guard_release_relay_port(relay_port_);
#endif
	fd_ = control_ = -1;
	bound_port_ = relay_port_ = 0;
}

bool resolve_ipv4(const std::string& host, uint16_t port, std::vector<sockaddr_in>& out) {
	out.clear();
	const Route route = current_route();
	if (!route.valid() || host.empty() || host.size() > 253 || !port) return false;
	sockaddr_in address{};
	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	if (inet_pton(AF_INET, host.c_str(), &address.sin_addr) == 1) {
		out.push_back(address);
		return true;
	}
	if (route.vpn) {
		std::vector<std::string> addresses;
		if (!vpn::resolve_ipv4(host, addresses)) return false;
		for (const auto& value : addresses)
			if (inet_pton(AF_INET, value.c_str(), &address.sin_addr) == 1) out.push_back(address);
	} else {
		addrinfo hints{}, *result = nullptr;
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host.c_str(), nullptr, &hints, &result) != 0 || !result) return false;
		for (addrinfo* entry = result; entry; entry = entry->ai_next) {
			if (entry->ai_family != AF_INET) continue;
			address.sin_addr = reinterpret_cast<sockaddr_in*>(entry->ai_addr)->sin_addr;
			out.push_back(address);
		}
		freeaddrinfo(result);
	}
	if (!route.valid()) out.clear();
	return !out.empty();
}

bool configure_curl(void* handle) {
	auto* curl = static_cast<CURL*>(handle);
	const Route route = current_route();
	if (!curl || !route.valid()) return false;
	if (!route.vpn) return true;
	sockaddr_in proxy{};
	std::string user, password;
	if (!proxy_endpoint(proxy) || !vpn::proxy_credentials(user, password)) return false;
	const std::string url = "socks5h://127.0.0.1:" + std::to_string(ntohs(proxy.sin_port));
	// An empty proxy would mean direct routing; socks5h resolves in the tunnel.
	const bool ok = curl_easy_setopt(curl, CURLOPT_PROXY, url.c_str()) == CURLE_OK &&
	                curl_easy_setopt(curl, CURLOPT_PROXYTYPE, CURLPROXY_SOCKS5_HOSTNAME) == CURLE_OK &&
	                curl_easy_setopt(curl, CURLOPT_PROXYUSERNAME, user.c_str()) == CURLE_OK &&
	                curl_easy_setopt(curl, CURLOPT_PROXYPASSWORD, password.c_str()) == CURLE_OK &&
	                curl_easy_setopt(curl, CURLOPT_NOPROXY, "") == CURLE_OK;
	std::fill(password.begin(), password.end(), '\0');
	return ok && route.valid();
}

namespace {
constexpr uint32_t kStunMagic = 0x2112A442;
}

std::string stun_binding_request(const unsigned char transaction[12]) {
	std::string request(20, '\0');
	request[1] = 1;  // Binding request, no attributes
	const uint32_t magic = htonl(kStunMagic);
	memcpy(&request[4], &magic, 4);
	memcpy(&request[8], transaction, 12);
	return request;
}

bool parse_stun_binding_response(const char* data, size_t size, const unsigned char transaction[12], in_addr& mapped) {
	const auto* bytes = reinterpret_cast<const unsigned char*>(data);
	if (size < 20 || bytes[0] != 0x01 || bytes[1] != 0x01) return false;
	uint32_t magic = 0;
	memcpy(&magic, bytes + 4, 4);
	if (ntohl(magic) != kStunMagic || memcmp(bytes + 8, transaction, 12) != 0) return false;
	const size_t length = size_t(bytes[2]) << 8 | bytes[3];
	if (length % 4 || 20 + length > size) return false;
	bool found_plain = false;
	in_addr plain{};
	for (size_t at = 20; at + 4 <= 20 + length;) {
		const unsigned type = unsigned(bytes[at]) << 8 | bytes[at + 1];
		const size_t value = size_t(bytes[at + 2]) << 8 | bytes[at + 3];
		const size_t next = at + 4 + ((value + 3) & ~size_t(3));
		if (next > 20 + length) return false;
		if ((type == 0x0020 || type == 0x0001) && value >= 8 && bytes[at + 5] == 0x01) {
			uint32_t address = 0;
			memcpy(&address, bytes + at + 8, 4);
			if (type == 0x0020) {
				mapped.s_addr = address ^ htonl(kStunMagic);
				return true;
			}
			plain.s_addr = address;
			found_plain = true;
		}
		at = next;
	}
	if (found_plain) mapped = plain;
	return found_plain;
}

std::string stun_public_ipv4(const sockaddr_in& server, int timeout_ms, const std::atomic<bool>* cancel) {
	UdpSocket udp;
	if (!udp.open(0, timeout_ms, cancel)) return {};
	unsigned char transaction[12];
	std::random_device random;
	for (auto& byte : transaction) byte = static_cast<unsigned char>(random());
	const std::string request = stun_binding_request(transaction);
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	auto resend = std::chrono::steady_clock::now();
	while (!(cancel && cancel->load()) && udp.alive()) {
		const auto now = std::chrono::steady_clock::now();
		if (now >= deadline) break;
		if (now >= resend) {
			if (!udp.send_to(server, request.data(), request.size())) return {};
			resend = now + std::chrono::milliseconds(std::max(250, timeout_ms / 4));
		}
		const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(std::min(deadline, resend) - now);
		pollfd ready{udp.fd(), POLLIN, 0};
		if (poll(&ready, 1, int(std::max<int64_t>(1, std::min<int64_t>(wait.count(), 100)))) <= 0) continue;
		char buffer[1500];
		char* payload = nullptr;
		sockaddr_in from{};
		const ssize_t n = udp.receive(buffer, sizeof(buffer), from, &payload);
		if (n <= 0 || from.sin_addr.s_addr != server.sin_addr.s_addr || from.sin_port != server.sin_port) continue;
		in_addr mapped{};
		if (!parse_stun_binding_response(payload, size_t(n), transaction, mapped)) continue;
		char text[INET_ADDRSTRLEN] = {};
		return inet_ntop(AF_INET, &mapped, text, sizeof(text)) && udp.alive() ? std::string(text) : std::string();
	}
	return {};
}

}  // namespace net
