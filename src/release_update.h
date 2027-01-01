// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

struct HttpResponse;

namespace release_update {

inline constexpr char kReleasesPage[] = "https://github.com/cjmcs/Stremio-Plus-VPN/releases";
inline constexpr char kLatestApi[] = "https://api.github.com/repos/cjmcs/Stremio-Plus-VPN/releases/latest";

enum class Status { unchecked, checking, available, current, no_stable_release, unavailable, invalid_metadata };

struct Package {
	std::string name, sha256;
	uint64_t size = 0;
	std::string url() const;  // validated against kReleasesPage
	std::string tag;
};

struct Result {
	Status status = Status::unchecked;
	std::string tag;
	std::vector<Package> packages;
};

Result evaluate(const HttpResponse& response, const std::string& installed_version);
Result check(const std::string& installed_version, const std::atomic<bool>* cancel = nullptr);

}  // namespace release_update
