#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace vpn {

enum class State { Disabled, Connecting, Connected, Reconnecting, Blocked };

bool enabled();
bool healthy();
State state();
const char* state_name(State state);
std::string proxy_url();
bool proxy_credentials(std::string& user, std::string& password);
uint16_t forwarded_port();
uint16_t tunnel_udp_port();
std::string status_text();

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
