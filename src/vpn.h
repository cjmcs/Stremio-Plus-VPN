#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace vpn {

// Connected means a verified tunnel (fresh handshake and tunneled DNS), not
// merely a running sidecar. Every other enabled state blocks external traffic.
enum class State { Disabled, Connecting, Connected, Reconnecting, Blocked, InvalidConfig };

struct Stats {
	bool available = false;
	uint64_t bytes_up = 0, bytes_down = 0;
	int64_t connections = 0;
	// Connections or datagrams that arrived unsolicited through the provider's
	// forwarded port during the current sidecar instance.
	uint64_t inbound_tcp = 0, inbound_udp = 0;
};

// Incoming reachability is proven only by traffic that actually arrived
// through the forwarded port, never by a local listener existing.
enum class Reachability { NotForwarded, Unverified, Verified };

bool enabled();
bool healthy();
State state();
const char* state_name(State state);
std::string proxy_url();
bool proxy_credentials(std::string& user, std::string& password);
uint16_t forwarded_port();
uint16_t tunnel_udp_port();
std::string status_text();
Stats stats();
Reachability incoming_tcp();
Reachability incoming_udp();
// <data dir>/wg.conf, the only configuration the sidecar loads.
std::string config_path();
// User action: recheck the configuration and reconnect now (never direct).
void retry();
// After importing or removing the configuration: invalidate every route and
// restart the sidecar so it loads the new file. Fails closed meanwhile.
void reload_config();

// The sidecar reads its private config locally. The app only streams the
// packaged sidecar ELF to the local payload loader and checks its loopback API.
bool ensure_sidecar_running();
void stop_sidecar();
void configure(bool enabled, const std::string& data_dir, const std::string& app_dir = {},
               bool start_sidecar = true, uint16_t forwarded_port = 0,
               uint16_t tunnel_tcp_port = 0, int tunnel_udp_port = -1);
// UI preference changes are restart-required to prevent in-flight direct
// sockets, DNS and UPnP activity from crossing the routing boundary.
void set_enabled(bool enabled);
// Extension point for VPN-provider port forwarding. Static preferences use
// configure(); a provider-specific client that allocates or renews a public
// port (through the tunnel) reports it here. The public forwarded port is
// what peers are told; tunnel_tcp_port/tunnel_udp_port are the internal
// listener ports on the WireGuard address the provider forwards to (they may
// differ). Fails closed until a sidecar reporting the new mapping is healthy.
bool set_port_mapping(uint16_t forwarded_port, uint16_t tunnel_tcp_port = 0, int tunnel_udp_port = -1);
uint64_t routing_generation();
bool resolve_ipv4(const std::string& hostname, std::vector<std::string>& addresses);

}  // namespace vpn
