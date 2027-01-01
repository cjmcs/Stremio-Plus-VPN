#include "vpn.h"

#include <arpa/inet.h>
#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#include "http.h"
#include "util.h"

#ifdef PLATFORM_PS5_NATIVE
extern "C" void vpn_native_socket_guard_set_enabled(int enabled);
extern "C" int vpn_native_outbound_blocked(void);
extern "C" int vpn_native_socket_guard_sce_net_connect(
	int socket, const struct sockaddr* address, std::uint32_t address_length);
extern "C" {
int sceNetSend(int socket, const void* data, std::size_t length, int flags);
int sceNetSetsockopt(int socket, int level, int option, const void* value, std::uint32_t length);
int sceNetSocket(const char* name, int domain, int type, int protocol);
int sceNetSocketClose(int socket);
}
#endif

namespace vpn {
namespace {

constexpr char kApiBase[] = "http://127.0.0.1:9023";
constexpr char kProxyUrl[] = "socks5h://127.0.0.1:9022";
constexpr char kExpectedProxyListen[] = "127.0.0.1:9022";
constexpr size_t kReplyLimit = 16u << 10;
#ifdef PLATFORM_PS5_NATIVE
constexpr int64_t kSidecarLimit = 16ll << 20;
#endif

std::atomic<bool> g_enabled{false};
std::atomic<bool> g_desired{false};
std::atomic<bool> g_healthy{false};
std::atomic<bool> g_stop_monitor{true};
std::atomic<uint64_t> g_generation{1};
std::mutex g_mutex;
std::mutex g_supervisor_mutex;
std::string g_app_dir;
std::string g_status = "VPN off";
struct ProxyStats {
	uint64_t bytes_in = 0;
	uint64_t bytes_out = 0;
	bool available = false;
};
ProxyStats g_proxy_stats;
bool g_launched = false;
std::thread g_monitor;
std::chrono::steady_clock::time_point g_next_launch_attempt{};
std::chrono::seconds g_retry_delay{2};
#ifdef PLATFORM_PS5_NATIVE
int g_loader_socket = -1;
#endif

struct Reply {
	std::string body;
	bool too_large = false;
};

size_t receive_body(char* data, size_t size, size_t count, void* userdata) {
	auto* reply = static_cast<Reply*>(userdata);
	if (size && count > SIZE_MAX / size) return 0;
	const size_t bytes = size * count;
	if (bytes > kReplyLimit - std::min(kReplyLimit, reply->body.size())) {
		reply->too_large = true;
		return 0;
	}
	reply->body.append(data, bytes);
	return bytes;
}

bool control_request(const char* method, const char* path, std::string* response = nullptr,
                     long* http_status = nullptr, long timeout_ms = 1500L) {
	CURL* curl = curl_easy_init();
	if (!curl) return false;
	Reply reply;
	const std::string url = std::string(kApiBase) + path;
	bool options_ok = true;
	auto set = [&](CURLoption option, auto value) {
		if (curl_easy_setopt(curl, option, value) != CURLE_OK) options_ok = false;
	};
	set(CURLOPT_URL, url.c_str());
	set(CURLOPT_CUSTOMREQUEST, method);
	set(CURLOPT_FOLLOWLOCATION, 0L);
#if LIBCURL_VERSION_NUM >= 0x075500
	set(CURLOPT_PROTOCOLS_STR, "http");
	set(CURLOPT_REDIR_PROTOCOLS_STR, "http");
#else
	set(CURLOPT_PROTOCOLS, long(CURLPROTO_HTTP));
	set(CURLOPT_REDIR_PROTOCOLS, long(CURLPROTO_HTTP));
#endif
	// The control endpoint is a fixed loopback IP. Ignore all inherited proxy
	// variables here; this is never an external application request.
	set(CURLOPT_PROXY, "");
	set(CURLOPT_NOPROXY, "*");
	set(CURLOPT_CONNECTTIMEOUT_MS, 500L);
	set(CURLOPT_TIMEOUT_MS, timeout_ms);
	set(CURLOPT_NOSIGNAL, 1L);
	set(CURLOPT_WRITEFUNCTION, receive_body);
	set(CURLOPT_WRITEDATA, &reply);
	http_setup_handle(curl);
	if (!options_ok) {
		curl_easy_cleanup(curl);
		return false;
	}
	const CURLcode result = curl_easy_perform(curl);
	long status = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);
	if (http_status) *http_status = status;
	if (result != CURLE_OK || reply.too_large || status < 200 || status >= 300) return false;
	if (response) *response = std::move(reply.body);
	return true;
}

bool launch_sidecar() {
#ifdef PLATFORM_PS5_NATIVE
	std::string path;
	{
		std::lock_guard lock(g_mutex);
		path = g_app_dir + "/wireguard-sidecar.elf";
	}
	const int file = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
	if (file < 0) return false;
	struct File {
		int fd;
		~File() { if (fd >= 0) ::close(fd); }
	} source{file};
	struct stat info{};
	if (::fstat(file, &info) || !S_ISREG(info.st_mode) || info.st_size < 64 ||
	    info.st_size > kSidecarLimit) return false;

	const int socket = sceNetSocket("stremio_wireguard", 2, 1, 6);
	if (socket < 0) return false;
	constexpr int level = 0xffff;
	constexpr int timeout_us = 5'000'000;
	if (sceNetSetsockopt(socket, level, 0x1105, &timeout_us, sizeof(timeout_us)) < 0 ||
	    sceNetSetsockopt(socket, level, 0x1106, &timeout_us, sizeof(timeout_us)) < 0 ||
	    sceNetSetsockopt(socket, level, 0x1109, &timeout_us, sizeof(timeout_us)) < 0) {
		(void)sceNetSocketClose(socket);
		return false;
	}
	struct Address {
		std::uint8_t length;
		std::uint8_t family;
		std::uint16_t port;
		std::uint32_t address;
		std::uint16_t virtual_port;
		std::uint8_t zero[6];
	};
	const Address address{sizeof(Address), 2, static_cast<std::uint16_t>((9021u << 8) | (9021u >> 8)),
	                      0x0100007f, 0, {0}};
	if (vpn_native_socket_guard_sce_net_connect(socket,
	        reinterpret_cast<const struct sockaddr*>(&address), sizeof(address)) < 0) {
		(void)sceNetSocketClose(socket);
		return false;
	}
	char buffer[64u << 10];
	int64_t sent = 0;
	while (sent < info.st_size) {
		const size_t wanted = static_cast<size_t>(std::min<int64_t>(sizeof(buffer), info.st_size - sent));
		const ssize_t count = ::read(file, buffer, wanted);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) {
			(void)sceNetSocketClose(socket);
			return false;
		}
		size_t offset = 0;
		while (offset < static_cast<size_t>(count)) {
			const int result = sceNetSend(socket, buffer + offset, static_cast<size_t>(count) - offset, 0);
			if (result <= 0 || static_cast<size_t>(result) > static_cast<size_t>(count) - offset) {
				(void)sceNetSocketClose(socket);
				return false;
			}
			offset += static_cast<size_t>(result);
		}
		sent += count;
	}
	// elfldr hands the same connection to the loaded payload. Keep it open for
	// the sidecar's lifetime, just like the resident download-writer helper.
	std::lock_guard lock(g_mutex);
	if (g_loader_socket >= 0) (void)sceNetSocketClose(g_loader_socket);
	g_loader_socket = socket;
	g_launched = true;
	return true;
#else
	return false;
#endif
}

struct Health {
	bool reachable = false;
	bool tunnel = false;
	bool handshake_fresh = false;
	bool proxy_listening = false;
};

Health query_health() {
	Health result;
	std::string response;
	long status = 0;
	const bool ok = control_request("GET", "/health", &response, &status);
	if (!ok && status == 0) return result;
	result.reachable = true;
	if (!ok) return result;
	const json health = json::parse(response, nullptr, false);
	if (!health.is_object()) return result;
	const auto tunnel = health.find("tunnel");
	const auto age = health.find("handshake_age_s");
	const auto proxy = health.find("proxy_listen");
	if (tunnel != health.end() && tunnel->is_string())
		result.tunnel = tunnel->get<std::string>() == "up";
	if (proxy != health.end() && proxy->is_string())
		result.proxy_listening = proxy->get<std::string>() == kExpectedProxyListen;
	if (age != health.end() && age->is_number_integer()) {
		const auto seconds = age->get<int64_t>();
		result.handshake_fresh = seconds >= 0 && seconds <= 180;
	}
	return result;
}

bool query_proxy_stats(ProxyStats* stats) {
	std::string response;
	if (!control_request("GET", "/stats", &response)) return false;
	const json value = json::parse(response, nullptr, false);
	if (!value.is_object()) return false;
	const auto bytes_in = value.find("bytes_in");
	const auto bytes_out = value.find("bytes_out");
	if (bytes_in == value.end() || bytes_out == value.end() ||
	    !bytes_in->is_number_unsigned() || !bytes_out->is_number_unsigned())
		return false;
	stats->bytes_in = bytes_in->get<uint64_t>();
	stats->bytes_out = bytes_out->get<uint64_t>();
	stats->available = true;
	return true;
}

void store_result(bool ready, const std::string& status) {
	const bool previous = g_healthy.exchange(ready);
	if (previous != ready) g_generation.fetch_add(1);
	std::lock_guard lock(g_mutex);
	g_status = status;
}

void schedule_launch_retry() {
	g_next_launch_attempt = std::chrono::steady_clock::now() + g_retry_delay;
	g_retry_delay = std::min(g_retry_delay * 2, std::chrono::seconds(60));
}

bool ensure_sidecar_running_impl(bool respect_backoff) {
	std::lock_guard attempt_lock(g_supervisor_mutex);
	if (!g_enabled.load() || g_stop_monitor.load()) return false;
	if (respect_backoff && std::chrono::steady_clock::now() < g_next_launch_attempt)
		return false;

	Health state = query_health();
	if (!g_enabled.load() || g_stop_monitor.load()) return false;
	if (!state.reachable) {
		store_result(false, "WireGuard sidecar is unreachable; retrying");
		if (!launch_sidecar()) {
			schedule_launch_retry();
#ifdef PLATFORM_PS5_NATIVE
			store_result(false, "Sidecar unavailable; could not start wireguard-sidecar.elf via elfldr");
#else
			store_result(false, "Sidecar is not running (automatic launch is PS5-only)");
#endif
			return false;
		}
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
		do {
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
			if (!g_enabled.load() || g_stop_monitor.load()) return false;
			state = query_health();
			if (state.reachable) break;
		} while (std::chrono::steady_clock::now() < deadline);
		if (!state.reachable) {
			schedule_launch_retry();
			store_result(false, "WireGuard sidecar did not start");
			return false;
		}
	}
	if (!state.proxy_listening) {
		store_result(false, "SOCKS proxy is not listening on 127.0.0.1:9022");
		return false;
	}
	if (!state.tunnel) {
		store_result(false, "WireGuard tunnel is down");
		return false;
	}
	if (!state.handshake_fresh) {
		store_result(false, "Waiting for a fresh WireGuard handshake");
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		do {
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
			if (!g_enabled.load() || g_stop_monitor.load()) return false;
			state = query_health();
			if (state.reachable && state.tunnel && state.handshake_fresh) break;
		} while (std::chrono::steady_clock::now() < deadline);
	}
	if (!state.reachable || !state.proxy_listening || !state.tunnel || !state.handshake_fresh) {
		if (!state.proxy_listening) {
			store_result(false, "SOCKS proxy is not listening on 127.0.0.1:9022");
			return false;
		}
		store_result(false, "Waiting for a fresh WireGuard handshake");
		return false;
	}
	if (!g_enabled.load() || g_stop_monitor.load()) return false;
	g_next_launch_attempt = {};
	g_retry_delay = std::chrono::seconds(2);
	store_result(true, "VPN connected");
	return true;
}

void monitor_sidecar() {
	while (!g_stop_monitor.load()) {
		std::this_thread::sleep_for(std::chrono::seconds(1));
		if (g_stop_monitor.load() || !g_enabled.load()) continue;
		bool retry = false;
		{
			std::lock_guard attempt_lock(g_supervisor_mutex);
			if (g_stop_monitor.load() || !g_enabled.load()) continue;
			const Health state = query_health();
			if (g_stop_monitor.load() || !g_enabled.load()) continue;
			if (state.reachable) {
				ProxyStats stats;
				if (query_proxy_stats(&stats)) {
					std::lock_guard lock(g_mutex);
					g_proxy_stats = stats;
				}
			}
			if (!state.reachable) {
				store_result(false, "WireGuard sidecar is unreachable; retrying");
				retry = true;
			} else if (!state.proxy_listening) {
				store_result(false, "SOCKS proxy is not listening on 127.0.0.1:9022");
			} else if (state.tunnel && state.handshake_fresh) {
				g_next_launch_attempt = {};
				g_retry_delay = std::chrono::seconds(2);
				store_result(true, "VPN connected");
			} else {
				store_result(false, !state.tunnel
				    ? "WireGuard tunnel is down" : "Waiting for a fresh WireGuard handshake");
			}
		}
		if (retry) (void)ensure_sidecar_running_impl(true);
	}
}

}  // namespace

bool enabled() { return g_enabled.load(); }
bool healthy() { return g_enabled.load() && g_healthy.load(); }
std::string proxy_url() { return healthy() ? kProxyUrl : ""; }
std::string status_text() {
	std::lock_guard lock(g_mutex);
	std::string status = g_status;
	if (g_proxy_stats.available)
		status += " — Traffic: " + std::to_string(g_proxy_stats.bytes_in) +
		    " B ingress (upload) / " + std::to_string(g_proxy_stats.bytes_out) +
		    " B egress (download)";
	if (g_desired.load() != g_enabled.load())
		return std::string(g_desired.load() ? "Restart app to enable VPN" : "Restart app to disable VPN")
		    + " — " + status;
	return status;
}
uint64_t routing_generation() { return g_generation.load(); }

bool resolve_ipv4(const std::string& hostname, std::vector<std::string>& addresses) {
	addresses.clear();
	if (!enabled() || !healthy() || hostname.empty() || hostname.size() > 253) return false;
	for (unsigned char c : hostname)
		if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
		    !(c >= '0' && c <= '9') && c != '.' && c != '-') return false;
	const uint64_t generation = routing_generation();
	std::string response;
	if (!control_request("GET", (std::string("/resolve?host=") + hostname).c_str(), &response, nullptr, 6000L) ||
	    !enabled() || !healthy() || generation != routing_generation()) return false;
	const json result = json::parse(response, nullptr, false);
	if (!result.is_object()) return false;
	const auto found = result.find("addresses");
	if (found == result.end() || !found->is_array()) return false;
	for (const auto& address : *found) {
		if (!address.is_string()) continue;
		const std::string value = address.get<std::string>();
		in_addr parsed{};
		if (inet_pton(AF_INET, value.c_str(), &parsed) == 1) addresses.push_back(value);
	}
	return !addresses.empty() && enabled() && healthy() && generation == routing_generation();
}

void configure(bool should_enable, const std::string&, const std::string& app_dir, bool start_sidecar) {
#ifdef PLATFORM_PS5_NATIVE
	vpn_native_socket_guard_set_enabled(should_enable ? 1 : 0);
#endif
	{
		std::lock_guard lock(g_mutex);
		g_app_dir = app_dir;
		g_proxy_stats = {};
	}
	const bool previous = g_enabled.exchange(should_enable);
	g_desired.store(should_enable);
	if (previous != should_enable) g_generation.fetch_add(1);
	store_result(false, should_enable ? "Starting VPN" : "VPN off");
	if (!should_enable) {
		g_stop_monitor.store(true);
		if (g_monitor.joinable()) g_monitor.join();
		return;
	}
	g_stop_monitor.store(false);
	if (!start_sidecar) return;
	(void)ensure_sidecar_running();
	std::lock_guard attempt_lock(g_supervisor_mutex);
	if (g_enabled.load() && !g_stop_monitor.load() && !g_monitor.joinable())
		g_monitor = std::thread(monitor_sidecar);
}

bool ensure_sidecar_running() {
	return ensure_sidecar_running_impl(false);
}

void set_enabled(bool should_enable) {
	g_desired.store(should_enable);
}

void stop_sidecar() {
	g_stop_monitor.store(true);
	const bool was_enabled = g_enabled.exchange(false);
	g_desired.store(false);
	if (g_monitor.joinable()) g_monitor.join();
	std::lock_guard attempt_lock(g_supervisor_mutex);
	g_healthy.store(false);
	g_generation.fetch_add(1);
	bool launched;
	{
		std::lock_guard lock(g_mutex);
		g_proxy_stats = {};
		launched = g_launched;
	}
	if (was_enabled || launched) (void)control_request("POST", "/stop");
#ifdef PLATFORM_PS5_NATIVE
	{
		std::lock_guard lock(g_mutex);
		if (g_loader_socket >= 0) {
			(void)sceNetSocketClose(g_loader_socket);
			g_loader_socket = -1;
		}
		g_launched = false;
	}
#endif
	store_result(false, "VPN off");
}

}  // namespace vpn

extern "C" int vpn_native_dns_blocked() {
#ifdef PLATFORM_PS5_NATIVE
	return vpn_native_outbound_blocked();
#else
	return vpn::enabled() ? 1 : 0;
#endif
}
