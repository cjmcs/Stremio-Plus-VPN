#include "vpn.h"

#include <arpa/inet.h>
#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#include "http.h"
#include "util.h"
#include "vpn_config.h"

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
constexpr char kService[] = "stremio-wireguard-sidecar";
constexpr char kSidecarVersion[] = "2.0.0";
constexpr int kProtocol = 2;
constexpr int64_t kHandshakeFreshness = 180;
constexpr int64_t kDataplaneFreshness = 90;
constexpr char kSocksUser[] = "stremio";
constexpr unsigned kMaxConnections = 512;
#ifdef PLATFORM_PS5_NATIVE
constexpr int64_t kSidecarLimit = 16ll << 20;
#endif

std::atomic<bool> g_enabled{false};
std::atomic<bool> g_desired{false};
std::atomic<State> g_state{State::Disabled};
std::atomic<bool> g_was_connected{false};
std::atomic<uint16_t> g_forwarded_port{0};
std::atomic<uint16_t> g_tunnel_tcp_port{0}, g_tunnel_udp_port{0};
std::atomic<bool> g_stop_monitor{true};
std::atomic<uint64_t> g_generation{1};
std::mutex g_mutex;
std::mutex g_supervisor_mutex;
std::string g_app_dir;
std::string g_data_dir;
std::string g_token;
std::string g_instance;
uint64_t g_sidecar_generation = 0;
std::string g_status = "VPN off";
struct ProxyStats {
	uint64_t bytes_in = 0;   // sent into the tunnel (upload)
	uint64_t bytes_out = 0;  // received from the tunnel (download)
	int64_t connections = 0;
	uint64_t inbound_tcp = 0, inbound_udp = 0;
	bool available = false;
};
ProxyStats g_proxy_stats;
std::atomic<bool> g_retry_requested{false};
// A sidecar told to stop (to load a new configuration) must not be accepted
// again while it shuts down.
std::string g_retired_instance;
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
	std::string token;
	{
		std::lock_guard lock(g_mutex);
		token = g_token;
	}
	std::string authorization = "Authorization: Bearer " + token;
	curl_slist* headers = curl_slist_append(nullptr, authorization.c_str());
	std::fill(authorization.begin(), authorization.end(), '\0');
	std::fill(token.begin(), token.end(), '\0');
	if (!headers) options_ok = false;
	set(CURLOPT_HTTPHEADER, headers);
	http_setup_handle(curl);
	if (!options_ok) {
		curl_easy_cleanup(curl);
		curl_slist_free_all(headers);
		return false;
	}
	const CURLcode result = curl_easy_perform(curl);
	long status = 0;
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	curl_easy_cleanup(curl);
	curl_slist_free_all(headers);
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

bool valid_token(const std::string& token) {
	if (token.size() < 32 || token.size() > 128 || token.size() % 2) return false;
	return std::all_of(token.begin(), token.end(), [](unsigned char c) {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
	});
}

bool create_token(std::string& token) {
	unsigned char bytes[16];
	const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd < 0) return false;
	size_t have = 0;
	while (have < sizeof(bytes)) {
		const ssize_t count = ::read(fd, bytes + have, sizeof(bytes) - have);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) break;
		have += static_cast<size_t>(count);
	}
	::close(fd);
	if (have != sizeof(bytes)) return false;
	static constexpr char digits[] = "0123456789abcdef";
	token.clear();
	token.reserve(sizeof(bytes) * 2);
	for (unsigned char byte : bytes) {
		token.push_back(digits[byte >> 4]);
		token.push_back(digits[byte & 15]);
	}
	std::memset(bytes, 0, sizeof(bytes));
	return true;
}

bool read_settings_token(const std::string& path, std::string& token) {
	const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) return false;
	struct stat info{};
	if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || (info.st_mode & 077) != 0 ||
	    info.st_size <= 0 || info.st_size > 4096) {
		::close(fd);
		return false;
	}
	char buffer[4096];
	const ssize_t count = ::read(fd, buffer, sizeof(buffer));
	::close(fd);
	if (count <= 0 || count == ssize_t(sizeof(buffer))) return false;
	const std::string contents(buffer, static_cast<size_t>(count));
	std::memset(buffer, 0, sizeof(buffer));
	size_t begin = 0;
	while (begin < contents.size()) {
		const size_t end = contents.find('\n', begin);
		const size_t length = (end == std::string::npos ? contents.size() : end) - begin;
		const std::string line = contents.substr(begin, length);
		if (line.compare(0, 6, "token=") == 0) {
			token = line.substr(6);
			return valid_token(token);
		}
		if (end == std::string::npos) break;
		begin = end + 1;
	}
	return false;
}

bool write_sidecar_settings() {
	std::string directory;
	{
		std::lock_guard lock(g_mutex);
		directory = g_data_dir;
	}
	if (directory.empty()) return false;
	const std::string path = directory + "/wg-sidecar.conf";
	std::string token;
	if (!read_settings_token(path, token) && !create_token(token)) return false;
	const std::string contents = "token=" + token + "\nforwarded_port=" +
	    std::to_string(g_forwarded_port.load()) + "\ntunnel_tcp_port=" +
	    std::to_string(g_tunnel_tcp_port.load()) + "\ntunnel_udp_port=" +
	    std::to_string(g_tunnel_udp_port.load()) + "\nmax_connections=" +
	    std::to_string(kMaxConnections) + "\n";
	const std::string temporary = path + ".tmp." + std::to_string(static_cast<long long>(getpid()));
	(void)::unlink(temporary.c_str());
	const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0) return false;
	size_t offset = 0;
	bool ok = true;
	while (offset < contents.size()) {
		const ssize_t count = ::write(fd, contents.data() + offset, contents.size() - offset);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) {
			ok = false;
			break;
		}
		offset += static_cast<size_t>(count);
	}
	ok = ::fsync(fd) == 0 && ok;
	ok = ::close(fd) == 0 && ok;
	if (ok) ok = ::rename(temporary.c_str(), path.c_str()) == 0;
	if (!ok) {
		(void)::unlink(temporary.c_str());
		std::fill(token.begin(), token.end(), '\0');
		return false;
	}
	{
		std::lock_guard lock(g_mutex);
		std::fill(g_token.begin(), g_token.end(), '\0');
		g_token = token;
	}
	std::fill(token.begin(), token.end(), '\0');
	return true;
}

struct Health {
	bool reachable = false;
	bool authorized = false;
	bool identity = false;
	bool tunnel = false;
	bool handshake_fresh = false;
	bool dataplane_fresh = false;
	bool proxy_listening = false;
	bool inbound_matches = false;
	bool retired = false;
	std::string instance;
	uint64_t generation = 0;

	bool ready() const {
		return reachable && authorized && identity && proxy_listening && inbound_matches &&
		       !retired && tunnel && handshake_fresh && dataplane_fresh;
	}
};

int64_t integer_field(const json& object, const char* key, int64_t fallback) {
	const auto found = object.find(key);
	return found != object.end() && found->is_number_integer() ? found->get<int64_t>() : fallback;
}

Health query_health() {
	Health result;
	std::string response;
	long status = 0;
	const bool ok = control_request("GET", "/health", &response, &status);
	if (!ok && status == 0) return result;
	result.reachable = true;
	result.authorized = status != 401 && status != 403;
	if (!ok) return result;
	const json health = json::parse(response, nullptr, false);
	if (!health.is_object()) return result;
	const auto string_field = [&](const char* key) {
		const auto found = health.find(key);
		return found != health.end() && found->is_string() ? found->get<std::string>() : std::string();
	};
	result.instance = string_field("instance");
	{
		std::lock_guard lock(g_mutex);
		result.retired = !g_retired_instance.empty() && result.instance == g_retired_instance;
	}
	const int64_t generation = integer_field(health, "generation", -1);
	result.generation = generation > 0 ? static_cast<uint64_t>(generation) : 0;
	result.identity = result.authorized && string_field("service") == kService &&
	                  integer_field(health, "protocol", 0) == kProtocol &&
	                  string_field("version") == kSidecarVersion &&
	                  !result.instance.empty() && result.generation > 0;
	result.tunnel = string_field("tunnel") == "up";
	result.proxy_listening = string_field("proxy_listen") == kExpectedProxyListen;
	const int64_t inbound = integer_field(health, "inbound_port", -1);
	result.inbound_matches = inbound == g_forwarded_port.load() &&
	    integer_field(health, "tunnel_tcp_port", inbound) == g_tunnel_tcp_port.load() &&
	    integer_field(health, "tunnel_udp_port", inbound) == g_tunnel_udp_port.load();
	const int64_t handshake = integer_field(health, "handshake_age_s", -1);
	const int64_t dataplane = integer_field(health, "dataplane_age_s", -1);
	result.handshake_fresh = handshake >= 0 && handshake <= kHandshakeFreshness;
	result.dataplane_fresh = dataplane >= 0 && dataplane <= kDataplaneFreshness;
	return result;
}

const char* health_problem(const Health& health) {
	if (!health.reachable) return "WireGuard sidecar is unreachable; retrying";
	if (!health.authorized) return "WireGuard sidecar rejected the app's credentials";
	if (!health.identity) return "Unexpected process on the WireGuard sidecar port";
	if (!health.proxy_listening) return "SOCKS proxy is not listening on 127.0.0.1:9022";
	if (!health.inbound_matches) return "WireGuard sidecar uses a different forwarded port; restart the app";
	if (health.retired) return "Restarting the WireGuard sidecar with the new configuration";
	if (!health.tunnel) return "WireGuard tunnel is down";
	if (!health.handshake_fresh) return "Waiting for a fresh WireGuard handshake";
	return "Waiting for traffic through the tunnel";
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
	const auto counter = [&](const char* key) -> uint64_t {
		const auto found = value.find(key);
		return found != value.end() && found->is_number_unsigned() ? found->get<uint64_t>() : 0;
	};
	stats->bytes_in = bytes_in->get<uint64_t>();
	stats->bytes_out = bytes_out->get<uint64_t>();
	stats->connections = integer_field(value, "connections_active", 0);
	stats->inbound_tcp = counter("inbound_tcp");
	stats->inbound_udp = counter("inbound_udp");
	stats->available = true;
	return true;
}

void set_state(State state, const std::string& status) {
	const State previous = g_state.exchange(state);
	if ((previous == State::Connected) != (state == State::Connected)) g_generation.fetch_add(1);
	if (state == State::Connected) g_was_connected.store(true);
	std::lock_guard lock(g_mutex);
	g_status = status;
}

void not_ready(const Health& health, const std::string& status) {
	const bool blocked = health.reachable &&
	    (!health.authorized || !health.identity || !health.proxy_listening || !health.inbound_matches);
	set_state(blocked ? State::Blocked :
	          (g_was_connected.load() ? State::Reconnecting : State::Connecting), status);
}

void accept_health(const Health& health) {
	bool changed = false;
	{
		std::lock_guard lock(g_mutex);
		changed = !g_instance.empty() &&
		          (g_instance != health.instance || g_sidecar_generation != health.generation);
		// Inbound evidence belongs to one sidecar instance and port mapping.
		if (g_instance != health.instance) g_proxy_stats = {};
		g_instance = health.instance;
		g_sidecar_generation = health.generation;
		g_retired_instance.clear();
	}
	if (changed) g_generation.fetch_add(1);
	g_next_launch_attempt = {};
	g_retry_delay = std::chrono::seconds(2);
	set_state(State::Connected, "VPN connected");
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
	if (!write_sidecar_settings()) {
		set_state(State::Blocked, "Could not write the private sidecar settings");
		return false;
	}
	const auto config = vpn_config::inspect(config_path());
	if (!config.valid) {
		set_state(State::InvalidConfig, "Invalid WireGuard configuration: " + config.error);
		// A sidecar left from an earlier run must not keep serving.
		(void)control_request("POST", "/stop");
		return false;
	}

	Health state = query_health();
	if (!g_enabled.load() || g_stop_monitor.load()) return false;
	if (!state.reachable) {
		not_ready(state, "WireGuard sidecar is unreachable; retrying");
		if (!launch_sidecar()) {
			schedule_launch_retry();
#ifdef PLATFORM_PS5_NATIVE
			set_state(State::Blocked, "Sidecar unavailable; could not start wireguard-sidecar.elf via elfldr");
#else
			set_state(State::Blocked, "Sidecar is not running (automatic launch is PS5-only)");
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
			set_state(State::Blocked, "WireGuard sidecar did not start");
			return false;
		}
	}
	if (!state.authorized || !state.identity || !state.proxy_listening || !state.inbound_matches) {
		not_ready(state, health_problem(state));
		return false;
	}
	if (!state.ready()) {
		not_ready(state, health_problem(state));
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
		do {
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
			if (!g_enabled.load() || g_stop_monitor.load()) return false;
			state = query_health();
			if (!state.reachable || !state.authorized || !state.identity ||
			    !state.proxy_listening || !state.inbound_matches || state.ready()) break;
		} while (std::chrono::steady_clock::now() < deadline);
	}
	if (!state.ready()) {
		not_ready(state, health_problem(state));
		return false;
	}
	if (!g_enabled.load() || g_stop_monitor.load()) return false;
	accept_health(state);
	return true;
}

void monitor_sidecar() {
	bool first = true;
	while (!g_stop_monitor.load()) {
		for (int i = 0; !first && i < 10 && !g_stop_monitor.load() && !g_retry_requested.load(); ++i)
			std::this_thread::sleep_for(std::chrono::milliseconds(100));
		if (g_stop_monitor.load() || !g_enabled.load()) continue;
		if (g_retry_requested.exchange(false) || first) {
			first = false;
			(void)ensure_sidecar_running_impl(false);
			continue;
		}
		// Only a user action or a new configuration leaves this state.
		if (g_state.load() == State::InvalidConfig) continue;
		bool retry = false;
		{
			std::lock_guard attempt_lock(g_supervisor_mutex);
			if (g_stop_monitor.load() || !g_enabled.load()) continue;
			const Health state = query_health();
			if (g_stop_monitor.load() || !g_enabled.load()) continue;
			if (state.ready()) {
				accept_health(state);
				ProxyStats stats;
				if (query_proxy_stats(&stats)) {
					std::lock_guard lock(g_mutex);
					g_proxy_stats = stats;
				}
			} else {
				not_ready(state, health_problem(state));
				retry = !state.reachable;
			}
		}
		if (retry) (void)ensure_sidecar_running_impl(true);
	}
}

}  // namespace

bool enabled() { return g_enabled.load(); }
bool healthy() { return g_enabled.load() && g_state.load() == State::Connected; }
State state() { return g_enabled.load() ? g_state.load() : State::Disabled; }
const char* state_name(State value) {
	switch (value) {
		case State::Disabled: return "DISABLED";
		case State::Connecting: return "CONNECTING";
		case State::Connected: return "CONNECTED";
		case State::Reconnecting: return "RECONNECTING";
		case State::Blocked: return "BLOCKED";
		case State::InvalidConfig: return "INVALID_CONFIG";
	}
	return "BLOCKED";
}
std::string proxy_url() { return healthy() ? kProxyUrl : ""; }
bool proxy_credentials(std::string& user, std::string& password) {
	user.clear();
	password.clear();
	if (!healthy()) return false;
	std::lock_guard lock(g_mutex);
	if (!valid_token(g_token)) return false;
	user = kSocksUser;
	password = g_token;
	return true;
}
uint16_t forwarded_port() { return g_forwarded_port.load(); }
uint16_t tunnel_udp_port() { return g_tunnel_udp_port.load(); }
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

Stats stats() {
	Stats result;
	if (!g_enabled.load()) return result;
	std::lock_guard lock(g_mutex);
	result.available = g_proxy_stats.available;
	result.bytes_up = g_proxy_stats.bytes_in;
	result.bytes_down = g_proxy_stats.bytes_out;
	result.connections = g_proxy_stats.connections;
	result.inbound_tcp = g_proxy_stats.inbound_tcp;
	result.inbound_udp = g_proxy_stats.inbound_udp;
	return result;
}

Reachability incoming_tcp() {
	if (!g_enabled.load() || !g_forwarded_port.load()) return Reachability::NotForwarded;
	return healthy() && stats().inbound_tcp > 0 ? Reachability::Verified : Reachability::Unverified;
}

Reachability incoming_udp() {
	if (!g_enabled.load() || !g_tunnel_udp_port.load()) return Reachability::NotForwarded;
	return healthy() && stats().inbound_udp > 0 ? Reachability::Verified : Reachability::Unverified;
}

std::string config_path() {
	std::lock_guard lock(g_mutex);
	return g_data_dir.empty() ? std::string() : g_data_dir + "/wg.conf";
}

void retry() {
	if (!g_enabled.load()) return;
	std::lock_guard attempt_lock(g_supervisor_mutex);
	g_next_launch_attempt = {};
	g_retry_delay = std::chrono::seconds(2);
	g_retry_requested.store(true);
}

void reload_config() {
	if (!g_enabled.load() || g_stop_monitor.load()) return;
	{
		std::lock_guard attempt_lock(g_supervisor_mutex);
		{
			std::lock_guard lock(g_mutex);
			if (!g_instance.empty()) g_retired_instance = g_instance;
			g_instance.clear();
			g_proxy_stats = {};
		}
		g_generation.fetch_add(1);
		set_state(g_was_connected.load() ? State::Reconnecting : State::Connecting,
		          "Applying the new WireGuard configuration");
		// The sidecar reads wg.conf only at launch.
		(void)control_request("POST", "/stop");
	}
	retry();
}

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

void configure(bool should_enable, const std::string& data_dir, const std::string& app_dir,
               bool start_sidecar, uint16_t forwarded, uint16_t tcp_port, int udp_port) {
#ifdef PLATFORM_PS5_NATIVE
	vpn_native_socket_guard_set_enabled(should_enable ? 1 : 0);
#endif
	{
		std::lock_guard lock(g_mutex);
		g_app_dir = app_dir;
		g_data_dir = data_dir;
		g_proxy_stats = {};
		g_instance.clear();
		g_retired_instance.clear();
		g_sidecar_generation = 0;
	}
	g_retry_requested.store(false);
	g_forwarded_port.store(forwarded);
	g_tunnel_tcp_port.store(forwarded ? (tcp_port ? tcp_port : forwarded) : 0);
	g_tunnel_udp_port.store(udp_port < 0 ? forwarded : std::clamp(udp_port, 0, 65535));
	g_was_connected.store(false);
	const bool previous = g_enabled.exchange(should_enable);
	g_desired.store(should_enable);
	if (previous != should_enable) g_generation.fetch_add(1);
	set_state(should_enable ? State::Connecting : State::Disabled,
	          should_enable ? "Starting VPN" : "VPN off");
	g_generation.fetch_add(1);
	if (!should_enable) {
		g_stop_monitor.store(true);
		if (g_monitor.joinable()) g_monitor.join();
		return;
	}
	g_stop_monitor.store(false);
	if (!start_sidecar) return;
	// The monitor makes the first attempt, so startup never waits on the
	// tunnel; everything stays blocked until it reports a verified tunnel.
	std::lock_guard attempt_lock(g_supervisor_mutex);
	if (g_enabled.load() && !g_stop_monitor.load() && !g_monitor.joinable())
		g_monitor = std::thread(monitor_sidecar);
}

bool ensure_sidecar_running() {
	return ensure_sidecar_running_impl(false);
}

bool set_port_mapping(uint16_t forwarded, uint16_t tcp_port, int udp_port) {
	if (!g_enabled.load() || g_stop_monitor.load()) return false;
	std::lock_guard attempt_lock(g_supervisor_mutex);
	const uint16_t tcp = forwarded ? (tcp_port ? tcp_port : forwarded) : 0;
	const uint16_t udp = uint16_t(udp_port < 0 ? forwarded : std::clamp(udp_port, 0, 65535));
	if (forwarded == g_forwarded_port.load() && tcp == g_tunnel_tcp_port.load() && udp == g_tunnel_udp_port.load())
		return true;
	g_forwarded_port.store(forwarded);
	g_tunnel_tcp_port.store(tcp);
	g_tunnel_udp_port.store(udp);
	// Listeners, announces and UDP associations made for the old mapping are
	// invalid now; nothing is routed until a sidecar reports the new mapping.
	g_generation.fetch_add(1);
	set_state(State::Reconnecting, "VPN port mapping changed; restarting the sidecar");
	if (!write_sidecar_settings()) {
		set_state(State::Blocked, "Could not write the private sidecar settings");
		return false;
	}
	// The sidecar reads its mapping at launch: stop it, and the monitor
	// relaunches it (PS5) or waits for it to return with the new settings.
	(void)control_request("POST", "/stop");
	return true;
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
	set_state(State::Disabled, "VPN off");
	g_generation.fetch_add(1);
}

}  // namespace vpn

extern "C" int vpn_native_dns_blocked() {
#ifdef PLATFORM_PS5_NATIVE
	return vpn_native_outbound_blocked();
#else
	return vpn::enabled() ? 1 : 0;
#endif
}
