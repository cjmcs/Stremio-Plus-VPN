#include "vpn.h"
#include "http.h"

#include <cassert>

namespace {
int socket_setup_calls = 0;
}

void http_setup_handle(void* handle) {
	assert(handle);
	++socket_setup_calls;
}

int main() {
	vpn::configure(false, ".", ".", false);
	assert(!vpn::enabled());
	assert(!vpn::healthy());
	assert(vpn::proxy_url().empty());
	assert(vpn::status_text() == "VPN off");

	const auto generation = vpn::routing_generation();
	vpn::set_enabled(true);
	assert(!vpn::enabled());
	assert(!vpn::healthy());
	assert(vpn::proxy_url().empty());
	assert(vpn::routing_generation() == generation);
	assert(vpn::status_text().find("Restart app to enable VPN") != std::string::npos);
	vpn::set_enabled(false);
	assert(vpn::status_text() == "VPN off");

	// A fresh process latches the persisted preference before any networking.
	vpn::configure(true, ".", ".", false);
	assert(vpn::enabled());
	assert(!vpn::healthy());
	assert(vpn::proxy_url().empty());
	const auto enabled_generation = vpn::routing_generation();
	vpn::set_enabled(false);
	assert(vpn::enabled());
	assert(vpn::routing_generation() == enabled_generation);
	assert(vpn::status_text().find("Restart app to disable VPN") != std::string::npos);
	assert(vpn::status_text().find("Starting VPN") != std::string::npos);
	vpn::set_enabled(true);
	assert(vpn::enabled());
	assert(vpn::routing_generation() == enabled_generation);
	assert(vpn::status_text() == "Starting VPN");
	const int setup_calls_before = socket_setup_calls;
	(void)vpn::ensure_sidecar_running();
	assert(socket_setup_calls > setup_calls_before);

	vpn::configure(false, ".", ".", false);
	assert(!vpn::enabled());
	assert(!vpn::healthy());
	assert(vpn::proxy_url().empty());
	return 0;
}
