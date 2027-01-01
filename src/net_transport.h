#pragma once

// The one network transport used by Stremio's own networking (torrent peers,
// trackers, DHT, inbound peers, DNS and curl). The mode is decided once, by
// vpn::configure() during App::init before any worker starts:
//
//   Direct  - ordinary sockets (VPN disabled).
//   Sidecar - every operation goes through the WireGuard sidecar's
//             authenticated loopback SOCKS5 endpoint: CONNECT for outgoing
//             TCP, BIND for TCP accepted inside the tunnel, UDP ASSOCIATE for
//             UDP in both directions, and the sidecar's tunnel DNS.
//
// Components never choose a mode. Every handle records the Route it was
// opened under and fails closed once that route is no longer valid (VPN
// unhealthy, sidecar restarted, configuration changed). There is no fallback
// from Sidecar to Direct.

#include <netinet/in.h>
#include <poll.h>
#include <sys/types.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace net {

struct Route {
	uint64_t generation = 0;
	bool vpn = false;
	// Still the current route, and usable (in VPN mode: tunnel connected).
	bool valid() const;
};

Route current_route();

// ConnectTCP / AcceptTCP (tunnel side): a non-blocking connection set-up that
// the caller polls. In Sidecar mode the SOCKS5 exchange is pipelined and
// read byte-exactly, so no application data is consumed by the handshake.
class TcpConnect {
public:
	enum class Status { Pending, Connected, Failed };
	TcpConnect() = default;
	TcpConnect(const TcpConnect&) = delete;
	TcpConnect& operator=(const TcpConnect&) = delete;
	TcpConnect(TcpConnect&& other) noexcept;
	TcpConnect& operator=(TcpConnect&& other) noexcept;
	~TcpConnect();

	bool start(const sockaddr_in& target);
	// Sidecar mode only: wait for one inbound connection on the forwarded port.
	bool start_accept();
	bool start_associate(const sockaddr_in& client);
	short events() const;
	// Advances after poll readiness; safe to call at any time.
	Status advance();
	Status status() const { return status_; }
	int fd() const { return fd_; }
	int release();  // the connected socket now belongs to the caller
	void close();   // Cancel and Close
	const Route& route() const { return route_; }
	const sockaddr_in& remote() const { return remote_; }
	const sockaddr_in& bound() const { return bound_; }
	bool waiting_for_peer() const { return phase_ == Phase::Waiting; }

private:
	bool open_socket(const sockaddr_in& address);
	Status fail();
	enum class Phase { Connecting, Sending, Receiving, Waiting, Done } phase_ = Phase::Done;
	int fd_ = -1;
	bool proxied_ = false, accept_ = false;
	Status status_ = Status::Failed;
	Route route_;
	sockaddr_in remote_{}, bound_{};
	std::string out_;
	size_t out_off_ = 0;
	unsigned char in_[16] = {};
	size_t in_need_ = 0, in_have_ = 0;
};

// Blocking ConnectTCP for worker threads. Returns a connected non-blocking
// socket or -1. cancel may be null.
int connect_tcp(const sockaddr_in& target, int timeout_ms, const std::atomic<bool>* cancel, Route* route = nullptr);

// ListenTCP / AcceptTCP. Direct mode listens on the first free port of a
// range. Sidecar mode keeps a small pool of BIND requests so connections
// accepted inside the tunnel on the provider-forwarded port reach us with the
// remote address preserved. Without a forwarded port it does not open.
class TcpListener {
public:
	struct Accepted {
		int fd;
		sockaddr_in remote;
	};
	TcpListener() = default;
	TcpListener(const TcpListener&) = delete;
	TcpListener& operator=(const TcpListener&) = delete;
	~TcpListener() { close(); }
	bool open(uint16_t first_port, uint16_t last_port, size_t backlog = 8);
	bool is_open() const { return open_; }
	bool ready() const;
	uint16_t port() const { return port_; }
	const Route& route() const { return route_; }
	void add_poll_fds(std::vector<pollfd>& fds) const;
	size_t poll_fd_count() const;
	// Non-blocking; appends at most max accepted connections.
	void accept(std::vector<Accepted>& out, size_t max);
	void close();

private:
	bool open_ = false;
	int listen_fd_ = -1;
	uint16_t port_ = 0;
	size_t backlog_ = 0;
	Route route_;
	std::vector<TcpConnect> pending_;
};

// OpenUDP / SendUDP / ReceiveUDP. In Sidecar mode the socket is a SOCKS5 UDP
// association: one tunnel-side socket reaching any number of destinations and
// receiving from any remote host. bind_port 0 picks a port; a nonzero port
// is bound if possible (in Sidecar mode only the forwarded port can be).
class UdpSocket {
public:
	UdpSocket() = default;
	UdpSocket(const UdpSocket&) = delete;
	UdpSocket& operator=(const UdpSocket&) = delete;
	~UdpSocket() { close(); }
	bool open(uint16_t bind_port, int timeout_ms, const std::atomic<bool>* cancel);
	int fd() const { return fd_; }
	bool is_open() const { return fd_ >= 0; }
	uint16_t bound_port() const { return bound_port_; }
	const Route& route() const { return route_; }
	// Route still valid and, in Sidecar mode, the association still held.
	bool alive() const;
	// The payload is passed to the kernel without an intermediate copy.
	bool send_to(const sockaddr_in& to, const void* data, size_t size);
	// Returns the payload size (payload points inside buffer), 0 for a
	// datagram to ignore, or -1 when nothing is available or on error.
	ssize_t receive(char* buffer, size_t capacity, sockaddr_in& from, char** payload);
	void close();

private:
	int fd_ = -1, control_ = -1;
	uint16_t bound_port_ = 0;
	uint16_t relay_port_ = 0;  // loopback relay port admitted by the native guard
	Route route_;
};

// ResolveHost: IPv4 addresses for a host name. In Sidecar mode only the
// tunnel's DNS is used; the system resolver is never consulted.
bool resolve_ipv4(const std::string& host, uint16_t port, std::vector<sockaddr_in>& out);

// Routes a curl handle: unchanged in Direct mode, through the authenticated
// SOCKS5 endpoint (remote DNS) in Sidecar mode. False means do not perform.
bool configure_curl(void* curl);

// The public IPv4 address a STUN server (RFC 5389 Binding) saw for one UDP
// datagram sent through this transport, the path used by the DHT and UDP
// trackers. Empty on timeout, cancel or route loss.
std::string stun_public_ipv4(const sockaddr_in& server, int timeout_ms, const std::atomic<bool>* cancel);

// True when the process runs in VPN (Sidecar) mode, fixed at start-up.
bool sidecar_mode();

// SOCKS5 frames, exposed for tests.
std::string socks_greeting();
bool parse_udp_frame(const char* data, size_t size, sockaddr_in& from, size_t& header);
// STUN frames, exposed for tests.
std::string stun_binding_request(const unsigned char transaction[12]);
bool parse_stun_binding_response(const char* data, size_t size, const unsigned char transaction[12], in_addr& mapped);

}  // namespace net
