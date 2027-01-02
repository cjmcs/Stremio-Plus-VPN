#pragma once

#include <atomic>
#include <string>

struct HttpRouting;

namespace vpn_speed_test {

struct Result {
	double latency_ms = 0, jitter_ms = 0;
	double download_mbps = 0, upload_mbps = 0;
	std::string error;
};

Result run(const HttpRouting& routing, const std::atomic<bool>& cancelled);

}
