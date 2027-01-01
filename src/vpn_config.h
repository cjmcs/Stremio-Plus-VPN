#pragma once

// Local WireGuard configuration: validation, import and removal.
//
// The rules match the sidecar's parser (native/wireguard_sidecar/config.go);
// tests/fixtures/wireguard/manifest.json is checked against both. Results
// never contain key material, and nothing here logs file contents.

#include <string>
#include <vector>

namespace vpn_config {

constexpr size_t kMaxConfigSize = 64u << 10;

struct Summary {
	bool valid = false;
	std::string error;      // user-facing, without secrets
	std::string endpoint;   // numeric peer endpoint, for display
	std::string address;    // first IPv4 interface address
	bool ipv6 = false;      // IPv6 interface address configured (fully routed)
	bool preshared_key = false;
	int dns_servers = 0;
};

// Validates configuration text. Accepts only what the sidecar can run with
// complete IPv4 routing through the peer.
Summary validate(const std::string& text);

// Reads and validates the installed file. It must be a private (0600)
// regular file no larger than kMaxConfigSize.
Summary inspect(const std::string& path);

// *.conf files no larger than kMaxConfigSize directly inside the given
// directories (non-recursive, no symlinks), sorted, at most 32.
std::vector<std::string> find_candidates(const std::vector<std::string>& directories);

// Default import locations: USB drives and <data_dir>/import.
std::vector<std::string> import_directories(const std::string& data_dir);

// Validates source and atomically replaces destination with a 0600 copy.
// The previous file is kept if anything fails.
bool import_file(const std::string& source, const std::string& destination, Summary* summary);

// Removes the installed configuration. Missing is not an error.
bool remove(const std::string& path, std::string* error);

}  // namespace vpn_config
