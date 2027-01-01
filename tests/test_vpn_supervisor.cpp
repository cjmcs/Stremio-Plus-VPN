#include <algorithm>
#include "vpn.h"
#include "http.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;

namespace {
std::atomic<int> socket_setup_calls{0};
std::atomic<bool> reachable{true};
std::atomic<bool> allow_launch{false};
#ifdef PLATFORM_PS5_NATIVE
std::atomic<int> socket_guard_enabled{0};
#endif
std::mutex events_mutex;
std::vector<std::string> events;
std::string health_body =
    R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})";
std::string stats_body = R"({"bytes_in":0,"bytes_out":0})";
std::string loader_bytes;
std::string sidecar_token = "0123456789abcdef0123456789abcdef";

void record(const std::string& event) {
	std::lock_guard lock(events_mutex);
	events.push_back(event);
}

void set_health(const std::string& body) {
	std::lock_guard lock(events_mutex);
	health_body = body;
}

bool wait_until(const std::function<bool()>& condition, std::chrono::milliseconds timeout = 5s) {
	const auto deadline = std::chrono::steady_clock::now() + timeout;
	do {
		if (condition()) return true;
		std::this_thread::sleep_for(10ms);
	} while (std::chrono::steady_clock::now() < deadline);
	return condition();
}

class HealthServer {
public:
	HealthServer() {
		fd_ = socket(AF_INET, SOCK_STREAM, 0);
		assert(fd_ >= 0);
		int reuse = 1;
		assert(setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0);
		sockaddr_in address{};
		address.sin_family = AF_INET;
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		address.sin_port = htons(9023);
		assert(bind(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
		assert(listen(fd_, 8) == 0);
		thread_ = std::thread([this] { serve(); });
	}
	~HealthServer() {
		stopping_ = true;
		shutdown(fd_, SHUT_RDWR);
		thread_.join();
		close(fd_);
	}

private:
	void serve() {
		while (!stopping_) {
			const int client = accept(fd_, nullptr, nullptr);
			if (client < 0) continue;
			std::string request;
			char buffer[1024];
			while (request.find("\r\n\r\n") == std::string::npos) {
				const ssize_t count = recv(client, buffer, sizeof(buffer), 0);
				if (count <= 0) break;
				request.append(buffer, static_cast<size_t>(count));
			}
			record(request);
			if (reachable.load()) {
				std::string body;
				const std::string authorization = "Authorization: Bearer " + sidecar_token;
				const bool authenticated = request.find(authorization) != std::string::npos;
				{
					std::lock_guard lock(events_mutex);
					body = request.find("GET /stats ") == 0 ? stats_body : health_body;
				}
				if (request.find("GET /resolve?host=router.example ") == 0)
					body = R"({"addresses":["8.8.8.8","1.1.1.1"]})";
				if (request.find("POST /stop ") == 0) body = "{}";
				const std::string response = std::string(authenticated ? "HTTP/1.1 200 OK\r\n" :
				    "HTTP/1.1 401 Unauthorized\r\n") +
				    "Connection: close\r\nContent-Length: " +
				    std::to_string(body.size()) + "\r\n\r\n" + body;
				(void)send(client, response.data(), response.size(), MSG_NOSIGNAL);
			}
			close(client);
		}
	}
	int fd_ = -1;
	std::atomic<bool> stopping_{false};
	std::thread thread_;
};
}

void http_setup_handle(void* handle) {
	assert(handle);
	++socket_setup_calls;
}

#ifdef PLATFORM_PS5_NATIVE
extern "C" int sceNetSocket(const char*, int, int, int) { return allow_launch ? 42 : -1; }
extern "C" int sceNetSetsockopt(int, int, int, const void*, std::uint32_t) { return 0; }
extern "C" int sceNetConnect(int, const void* address, std::uint32_t length) {
	const auto* bytes = static_cast<const std::uint8_t*>(address);
	assert(bytes && length == 16);
	assert(bytes[0] == 16 && bytes[1] == AF_INET);
	assert(bytes[2] == 0x23 && bytes[3] == 0x3d);
	assert(bytes[4] == 127 && bytes[5] == 0 && bytes[6] == 0 && bytes[7] == 1);
	return 0;
}
extern "C" int sceNetSend(int, const void* data, std::size_t length, int) {
	{
		std::lock_guard lock(events_mutex);
		loader_bytes.append(static_cast<const char*>(data), length);
	}
	reachable = true;
	return static_cast<int>(length);
}
extern "C" int sceNetSocketClose(int) {
	record("loader close");
	return 0;
}
#endif

#ifdef PLATFORM_PS5_NATIVE
extern "C" void vpn_native_socket_guard_set_enabled(int enabled) {
	socket_guard_enabled = enabled;
}
extern "C" int vpn_native_outbound_blocked() {
	return socket_guard_enabled ? 1 : 0;
}
extern "C" int vpn_native_socket_guard_sce_net_connect(
	int socket, const struct sockaddr* address, std::uint32_t length) {
	return sceNetConnect(socket, address, length);
}
#endif

int main() {
	HealthServer server;
	const std::string root = "build/tests/supervisor-private-" + std::to_string(getpid());
	const std::string app = root + "/app-path-secret";
	const std::string data = root + "/config-path-secret";
	std::filesystem::create_directories(app);
	std::filesystem::create_directories(data);
	const std::string elf(128, 'E');
	{ std::ofstream file(app + "/wireguard-sidecar.elf", std::ios::binary); file << elf; }
	{ std::ofstream file(data + "/wireguard.conf"); file << "PRIVATE-CONFIG-SECRET"; }
	const auto install_config = [&](const char* fixture) {
		std::filesystem::copy_file(std::string("tests/fixtures/wireguard/") + fixture, data + "/wg.conf",
		                           std::filesystem::copy_options::overwrite_existing);
		std::filesystem::permissions(data + "/wg.conf",
		                             std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
	};
	install_config("valid-default.conf");
	{
		std::ofstream file(data + "/wg-sidecar.conf");
		file << "token=" << sidecar_token << "\nforwarded_port=0\nmax_connections=512\n";
	}
	std::filesystem::permissions(data + "/wg-sidecar.conf",
	                             std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);

	vpn::configure(false, data, app, false);
	assert(!vpn::enabled() && !vpn::healthy() && vpn::proxy_url().empty());
	const auto off_generation = vpn::routing_generation();
	vpn::set_enabled(true);
	assert(!vpn::enabled() && vpn::routing_generation() == off_generation);
	assert(vpn::status_text().find("Restart app to enable VPN") != std::string::npos);
	vpn::set_enabled(false);

	vpn::configure(true, data, app, false);
	assert(vpn::enabled() && !vpn::healthy() && vpn::proxy_url().empty());
#ifdef PLATFORM_PS5_NATIVE
	assert(socket_guard_enabled == 1);
#endif
	const auto enabled_generation = vpn::routing_generation();
	vpn::set_enabled(false);
	assert(vpn::enabled() && vpn::routing_generation() == enabled_generation);
	assert(vpn::status_text().find("Restart app to disable VPN") != std::string::npos);
	vpn::set_enabled(true);
	reachable = false;
#ifdef PLATFORM_PS5_NATIVE
	// Refuse a sidecar executable symlink, including one targeting private data.
	std::filesystem::remove(app + "/wireguard-sidecar.elf");
	std::filesystem::create_symlink(std::filesystem::absolute(data + "/wireguard.conf"),
	                                app + "/wireguard-sidecar.elf");
	allow_launch = true;
	assert(!vpn::ensure_sidecar_running());
	assert(loader_bytes.empty());
	std::filesystem::remove(app + "/wireguard-sidecar.elf");
	{ std::ofstream file(app + "/wireguard-sidecar.elf", std::ios::binary); file << elf; }
	allow_launch = false;
#endif
	assert(!vpn::ensure_sidecar_running());
	assert(vpn::enabled() && !vpn::healthy() && vpn::proxy_url().empty());
	assert(vpn::status_text().find("app-path-secret") == std::string::npos);
	assert(vpn::status_text().find("config-path-secret") == std::string::npos);
	reachable = true;
	setenv("http_proxy", "http://127.0.0.1:1", 1);
	setenv("no_proxy", "", 1);
	assert(vpn::ensure_sidecar_running());
	assert(vpn::healthy() && vpn::proxy_url() == "socks5h://127.0.0.1:9022");
	assert(socket_setup_calls > 0);
	std::vector<std::string> resolved;
	assert(vpn::resolve_ipv4("router.example", resolved));
	assert(resolved.size() == 2 && resolved[0] == "8.8.8.8" && resolved[1] == "1.1.1.1");
	assert(!vpn::resolve_ipv4("router.example/invalid", resolved) && resolved.empty());

	const std::string initial_health = health_body;
	const auto before_restart = vpn::routing_generation();
	std::string restarted = initial_health;
	restarted.replace(restarted.find("test-instance"), sizeof("test-instance") - 1, "new-instance");
	set_health(restarted);
	assert(vpn::ensure_sidecar_running() && vpn::routing_generation() > before_restart);

	std::string wrong_version = initial_health;
	wrong_version.replace(wrong_version.find("2.0.0"), 5, "1.0.0");
	set_health(wrong_version);
	assert(!vpn::ensure_sidecar_running() && vpn::state() == vpn::State::Blocked);
	set_health(initial_health);
	assert(vpn::ensure_sidecar_running());

	std::string stale_data = initial_health;
	const std::string dataplane_key = "\"dataplane_age_s\":";
	stale_data.replace(stale_data.find(dataplane_key) + dataplane_key.size(), 1, "91");
	set_health(stale_data);
	std::thread data_waiter([] { assert(vpn::ensure_sidecar_running()); });
	assert(wait_until([] { return vpn::state() == vpn::State::Reconnecting; }, 2s));
	set_health(initial_health);
	data_waiter.join();

	// A mismatched proxy binding never makes the VPN healthy.
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"0.0.0.0:9022"})");
	assert(!vpn::ensure_sidecar_running());
	assert(!vpn::healthy() && vpn::proxy_url().empty());
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	assert(vpn::ensure_sidecar_running() && vpn::healthy());

	// Reconfiguring invalidates in-flight work even when the preference is unchanged.
	const auto connected_generation = vpn::routing_generation();
	vpn::configure(true, data, app, false);
	assert(!vpn::healthy() && vpn::routing_generation() > connected_generation);
	assert(vpn::ensure_sidecar_running());

	// A stale handshake must revoke readiness before the retry loop completes.
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":181,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	const auto before_stale = vpn::routing_generation();
	std::atomic<bool> ensure_result{false};
	std::thread waiter([&] { ensure_result = vpn::ensure_sidecar_running(); });
	assert(wait_until([] { return !vpn::healthy(); }, 2s));
	assert(vpn::enabled() && vpn::proxy_url().empty());
	assert(vpn::routing_generation() > before_stale);
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":180,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	waiter.join();
	assert(ensure_result && vpn::healthy());

	// A fresh handshake cannot override a proxy binding that changes during polling.
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":181,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	std::atomic<bool> proxy_recheck_result{true};
	std::thread proxy_waiter([&] { proxy_recheck_result = vpn::ensure_sidecar_running(); });
	assert(wait_until([] { return !vpn::healthy(); }, 2s));
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"0.0.0.0:9022"})");
	proxy_waiter.join();
	assert(!proxy_recheck_result && !vpn::healthy());
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	assert(vpn::ensure_sidecar_running() && vpn::healthy());

	// Malformed responses cannot make the proxy ready.
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":"0","dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	std::thread invalid_waiter([] { (void)vpn::ensure_sidecar_running(); });
	assert(wait_until([] { return !vpn::healthy(); }, 2s));
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	invalid_waiter.join();
	assert(vpn::healthy());

	// Monitor detects loss, invalidates the routing generation and recovers.
	{
		std::lock_guard lock(events_mutex);
		stats_body = R"({"bytes_in":1234,"bytes_out":5678})";
	}
	vpn::configure(true, data, app, true);
	// Startup never blocks on the tunnel; the monitor connects asynchronously.
	assert(wait_until([] { return vpn::healthy(); }, 3s));
	assert(wait_until([] {
		const auto status = vpn::status_text();
		return status.find("1234 B ingress (upload) / 5678 B egress (download)") !=
		    std::string::npos;
	}, 3s));
	const auto before_loss = vpn::routing_generation();
	reachable = false;
	assert(wait_until([] { return !vpn::healthy(); }, 4s));
	assert(vpn::enabled() && vpn::proxy_url().empty());
	assert(vpn::routing_generation() > before_loss);
#ifdef PLATFORM_PS5_NATIVE
	allow_launch = true;
#else
	reachable = true;
#endif
	assert(wait_until([] { return vpn::healthy(); }, 8s));
	assert(vpn::routing_generation() > before_loss);

	// Statistics come from the sidecar; without a forwarded port there is no
	// incoming reachability to report.
	assert(wait_until([] { return vpn::stats().available && vpn::stats().bytes_up == 1234; }, 3s));
	assert(vpn::stats().bytes_down == 5678);
	assert(vpn::incoming_tcp() == vpn::Reachability::NotForwarded);
	assert(vpn::incoming_udp() == vpn::Reachability::NotForwarded);

	// Missing or invalid configuration: fail closed, never launch, stop any
	// stale sidecar, and recover only by user action.
	std::filesystem::remove(data + "/wg.conf");
	const auto before_invalid = vpn::routing_generation();
	{
		std::lock_guard lock(events_mutex);
		events.clear();
	}
	vpn::retry();
	assert(wait_until([] { return vpn::state() == vpn::State::InvalidConfig; }, 3s));
	assert(!vpn::healthy() && vpn::proxy_url().empty() && vpn::routing_generation() > before_invalid);
	assert(vpn::status_text().find("No WireGuard configuration is installed") != std::string::npos);
	assert(std::string(vpn::state_name(vpn::state())) == "INVALID_CONFIG");
	assert(wait_until([] {
		std::lock_guard lock(events_mutex);
		return std::find(events.begin(), events.end(), "POST /stop ") != events.end() ||
		       std::any_of(events.begin(), events.end(), [](const std::string& e) { return e.find("POST /stop ") == 0; });
	}, 2s));
	std::this_thread::sleep_for(1500ms);
	assert(vpn::state() == vpn::State::InvalidConfig);  // no retry loop on its own
	install_config("invalid-split-tunnel.conf");
	vpn::retry();
	assert(wait_until([] { return vpn::status_text().find("Split tunnels") != std::string::npos; }, 3s));
	assert(vpn::state() == vpn::State::InvalidConfig && !vpn::healthy());
	std::filesystem::permissions(data + "/wg.conf", std::filesystem::perms::owner_read |
	                             std::filesystem::perms::owner_write | std::filesystem::perms::group_read);
	install_config("valid-default.conf");
	std::filesystem::permissions(data + "/wg.conf", std::filesystem::perms::owner_read |
	                             std::filesystem::perms::owner_write | std::filesystem::perms::others_read);
	vpn::retry();
	assert(wait_until([] { return vpn::status_text().find("private file") != std::string::npos; }, 3s));
	install_config("valid-default.conf");
	vpn::retry();
	assert(wait_until([] { return vpn::healthy(); }, 5s));

	// Replacing the configuration retires the running sidecar instance; it is
	// not accepted again while it shuts down, only its successor is.
	install_config("valid-dual-stack.conf");
	const auto before_reload = vpn::routing_generation();
	vpn::reload_config();
	assert(!vpn::healthy() && vpn::routing_generation() > before_reload);
	std::this_thread::sleep_for(1500ms);
	assert(!vpn::healthy());
	assert(vpn::status_text().find("Restarting the WireGuard sidecar") != std::string::npos);
	const std::string successor = R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance-2","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})";
	set_health(successor);
	assert(wait_until([] { return vpn::healthy(); }, 5s));

	// Incoming reachability needs evidence of arrived traffic, not a listener.
	const std::string forwarded = R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance-3","generation":1,"tunnel":"up","handshake_age_s":0,"dataplane_age_s":0,"inbound_port":51413,"tunnel_tcp_port":51413,"tunnel_udp_port":51413,"proxy_listen":"127.0.0.1:9022"})";
	set_health(forwarded);
	{
		std::lock_guard lock(events_mutex);
		stats_body = R"({"bytes_in":1,"bytes_out":2,"connections_active":1,"inbound_tcp":0,"inbound_udp":0})";
	}
	vpn::configure(true, data, app, true, 51413);
	assert(wait_until([] { return vpn::healthy() && vpn::stats().available; }, 5s));
	assert(vpn::incoming_tcp() == vpn::Reachability::Unverified);
	assert(vpn::incoming_udp() == vpn::Reachability::Unverified);
	{
		std::lock_guard lock(events_mutex);
		stats_body = R"({"bytes_in":1,"bytes_out":2,"connections_active":1,"inbound_tcp":2,"inbound_udp":0})";
	}
	assert(wait_until([] { return vpn::incoming_tcp() == vpn::Reachability::Verified; }, 3s));
	assert(vpn::incoming_udp() == vpn::Reachability::Unverified);
	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance-3","generation":1,"tunnel":"down","handshake_age_s":400,"dataplane_age_s":0,"inbound_port":51413,"tunnel_tcp_port":51413,"tunnel_udp_port":51413,"proxy_listen":"127.0.0.1:9022"})");
	assert(wait_until([] { return !vpn::healthy(); }, 3s));
	assert(vpn::incoming_tcp() == vpn::Reachability::Unverified);
	set_health(successor);
	{
		std::lock_guard lock(events_mutex);
		stats_body = R"({"bytes_in":1234,"bytes_out":5678})";
	}
	vpn::configure(true, data, app, true);
	assert(wait_until([] { return vpn::healthy(); }, 5s));

	set_health(R"({"service":"stremio-wireguard-sidecar","version":"2.0.0","protocol":2,"instance":"test-instance","generation":1,"tunnel":"up","handshake_age_s":181,"dataplane_age_s":0,"inbound_port":0,"proxy_listen":"127.0.0.1:9022"})");
	std::atomic<bool> stopped_ensure_result{true};
	std::thread stopping_waiter([&] { stopped_ensure_result = vpn::ensure_sidecar_running(); });
	assert(wait_until([] { return !vpn::healthy(); }, 2s));
	vpn::stop_sidecar();
	stopping_waiter.join();
	assert(!stopped_ensure_result);
	assert(!vpn::enabled() && !vpn::healthy() && vpn::proxy_url().empty());
	assert(vpn::status_text() == "VPN off");
#ifdef PLATFORM_PS5_NATIVE
	assert(socket_guard_enabled == 1);
	vpn::configure(false, data, app, false);
	assert(socket_guard_enabled == 0);
#endif
	{
		std::lock_guard lock(events_mutex);
		bool stop_seen = false;
		bool loader_closed_after_stop = false;
		for (const auto& event : events) {
			if (event == "loader close") {
				if (stop_seen) loader_closed_after_stop = true;
				continue;
			}
			assert(event.find("GET /health ") == 0 || event.find("GET /stats ") == 0 ||
			       event.find("GET /resolve?host=router.example ") == 0 ||
			       event.find("POST /stop ") == 0);
			assert(event.find("PRIVATE-CONFIG-SECRET") == std::string::npos);
			assert(event.find("config-path-secret") == std::string::npos);
			assert(event.find("app-path-secret") == std::string::npos);
			if (event.find("POST /stop ") == 0) stop_seen = true;
		}
		assert(stop_seen);
#ifdef PLATFORM_PS5_NATIVE
		assert(loader_closed_after_stop);
		assert(loader_bytes == elf);
#else
		(void)loader_closed_after_stop;
#endif
	}
	std::filesystem::remove_all(root);
	return 0;
}
