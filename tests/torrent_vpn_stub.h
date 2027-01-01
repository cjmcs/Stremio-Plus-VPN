#pragma once

#include <string>
#include <cstdint>
#include <vector>

// Legacy offline torrent fixtures run with VPN routing disabled.
namespace vpn {
bool enabled() { return false; }
bool healthy() { return false; }
std::string proxy_url() { return {}; }
uint64_t routing_generation() { return 0; }
bool resolve_ipv4(const std::string&, std::vector<std::string>& addresses) {
	addresses.clear();
	return false;
}
}
