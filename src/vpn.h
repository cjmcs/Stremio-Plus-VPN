#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace vpn {

bool enabled();
bool healthy();
std::string proxy_url();
std::string status_text();

// The sidecar reads its private config locally. The app only streams the
// packaged sidecar ELF to the local payload loader and checks its loopback API.
bool ensure_sidecar_running();
void stop_sidecar();
void configure(bool enabled, const std::string& data_dir, const std::string& app_dir = {},
               bool start_sidecar = true);
// UI preference changes are restart-required to prevent in-flight direct
// sockets, DNS and UPnP activity from crossing the routing boundary.
void set_enabled(bool enabled);
uint64_t routing_generation();
bool resolve_ipv4(const std::string& hostname, std::vector<std::string>& addresses);

}  // namespace vpn
