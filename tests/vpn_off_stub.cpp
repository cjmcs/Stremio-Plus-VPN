#include <cstdlib>
#include <cstdint>
#include <string>

#include <vector>

namespace vpn {
bool enabled() { return std::getenv("STREMIO_TEST_VPN_PROXY") != nullptr; }
bool healthy() { return enabled(); }
std::string proxy_url() {
	const char* value = std::getenv("STREMIO_TEST_VPN_PROXY");
	return value ? value : "";
}
bool proxy_credentials(std::string& user, std::string& password) {
	user = "stremio";
	password = "fixture";
	return healthy();
}
uint16_t forwarded_port() { return 0; }
uint16_t tunnel_udp_port() { return 0; }
uint64_t routing_generation() { return 0; }
bool resolve_ipv4(const std::string&, std::vector<std::string>& addresses) {
	addresses.clear();
	return false;
}
}
