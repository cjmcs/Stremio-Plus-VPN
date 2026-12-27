#pragma once

#include <string>
#include <cstdint>

// Legacy offline torrent fixtures run with VPN routing disabled.
namespace vpn {
bool enabled() { return false; }
bool healthy() { return false; }
std::string proxy_url() { return {}; }
uint64_t routing_generation() { return 0; }
}
