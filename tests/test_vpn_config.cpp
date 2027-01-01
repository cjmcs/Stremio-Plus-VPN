// Import-time WireGuard configuration checks (src/vpn_config.cpp).
#include "vpn_config.h"

#include <sys/stat.h>
#include <unistd.h>

#include <cassert>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include "json.hpp"

namespace {

std::string read(const std::string& path) {
	std::ifstream file(path, std::ios::binary);
	std::stringstream out;
	out << file.rdbuf();
	return out.str();
}

void write(const std::string& path, const std::string& text, mode_t mode) {
	std::ofstream(path, std::ios::binary) << text;
	assert(chmod(path.c_str(), mode) == 0);
}

mode_t mode_of(const std::string& path) {
	struct stat info{};
	assert(stat(path.c_str(), &info) == 0);
	return info.st_mode & 0777;
}

void no_secrets(const vpn_config::Summary& summary, const std::string& text) {
	for (const char* key : {"PrivateKey", "PresharedKey"}) {
		const auto at = text.find(key);
		if (at == std::string::npos) continue;
		const auto equals = text.find('=', at);
		const auto end = text.find_first_of("\r\n", equals);
		std::string value = text.substr(equals + 1, end - equals - 1);
		value.erase(0, value.find_first_not_of(' '));
		if (value.size() < 8) continue;
		for (const auto* field : {&summary.error, &summary.endpoint, &summary.address})
			assert(field->find(value.substr(0, 8)) == std::string::npos);
	}
}

}  // namespace

int main(int argc, char** argv) {
	assert(argc == 3);
	const std::string corpus = argv[1], work = argv[2];
	const auto manifest = nlohmann::json::parse(read(corpus + "/manifest.json"));
	int checked = 0;
	for (const auto& entry : manifest) {
		const std::string name = entry.at("file");
		const std::string text = read(corpus + "/" + name);
		const auto summary = vpn_config::validate(text);
		if (summary.valid != entry.at("valid").get<bool>()) {
			std::fprintf(stderr, "%s: app accepted=%d error=%s\n", name.c_str(), summary.valid, summary.error.c_str());
			return 1;
		}
		assert(summary.valid == summary.error.empty());
		no_secrets(summary, text);
		++checked;
	}
	std::printf("corpus: %d verdicts match\n", checked);

	const std::string valid = read(corpus + "/valid-default.conf");
	const auto summary = vpn_config::validate(valid);
	assert(summary.endpoint == "203.0.113.5:51820" && summary.address == "10.2.0.2");
	assert(summary.preshared_key && !summary.ipv6 && summary.dns_servers == 1);
	std::string windows_config;
	for (const char ch : valid) {
		if (ch == '\n') windows_config += '\r';
		windows_config += ch;
	}
	assert(vpn_config::validate(windows_config).valid);
	assert(vpn_config::validate(read(corpus + "/valid-ipv6-endpoint.conf")).endpoint == "[2001:db8::5]:51820");
	assert(vpn_config::validate(read(corpus + "/invalid-hostname-endpoint.conf")).error.find("numeric") != std::string::npos);
	assert(vpn_config::validate(read(corpus + "/invalid-split-tunnel.conf")).error.find("Split tunnels") != std::string::npos);
	assert(!vpn_config::validate(std::string("[Interface]\0x", 13)).valid);
	assert(!vpn_config::validate(std::string(vpn_config::kMaxConfigSize + 1, '#')).valid);

	// Import: validated, private, atomic; invalid input keeps the old file.
	const std::string import_dir = work + "/import", destination = work + "/wg.conf";
	mkdir(import_dir.c_str(), 0700);
	write(import_dir + "/provider.conf", valid, 0644);
	write(import_dir + "/broken.CONF", read(corpus + "/invalid-split-tunnel.conf"), 0644);
	write(import_dir + "/notes.txt", "x", 0644);
	write(import_dir + "/wg-sidecar.conf", "token=x", 0600);
	symlink((import_dir + "/provider.conf").c_str(), (import_dir + "/link.conf").c_str());
	const auto candidates = vpn_config::find_candidates(vpn_config::import_directories(work));
	assert(candidates.size() == 2);
	assert(candidates[0] == import_dir + "/broken.CONF" && candidates[1] == import_dir + "/provider.conf");

	assert(vpn_config::inspect(destination).error == "No WireGuard configuration is installed.");
	vpn_config::Summary imported;
	assert(vpn_config::import_file(candidates[1], destination, &imported) && imported.valid);
	assert(read(destination) == valid && mode_of(destination) == 0600);
	assert(vpn_config::inspect(destination).valid);
	vpn_config::Summary rejected;
	assert(!vpn_config::import_file(candidates[0], destination, &rejected) && !rejected.valid);
	assert(read(destination) == valid);
	assert(!vpn_config::import_file(import_dir + "/link.conf", destination, &rejected));
	assert(!vpn_config::import_file(import_dir + "/missing.conf", destination, &rejected));
	assert(access((destination + ".import." + std::to_string(getpid())).c_str(), F_OK) != 0);

	// The sidecar refuses group/world-readable files; so does the app.
	assert(chmod(destination.c_str(), 0644) == 0);
	assert(!vpn_config::inspect(destination).valid);
	assert(chmod(destination.c_str(), 0600) == 0);

	std::string error;
	assert(vpn_config::remove(destination, &error) && access(destination.c_str(), F_OK) != 0);
	assert(vpn_config::remove(destination, &error));
	std::puts("VPN configuration tests passed");
	return 0;
}
