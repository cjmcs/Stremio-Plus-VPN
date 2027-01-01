// TorBox API flow adapted from Sp9nky's unofficial Stremio PS5 port v1.6.3.
// Uses the app's protected HTTP transport and cached-only torrent creation.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "http.h"
#include "torrent/engine.h"
#include "util.h"

#include <algorithm>
#include <chrono>
#include <cmath>

namespace torbox {

inline constexpr char base[] = "https://api.torbox.app/v1/api/";
inline constexpr size_t max_response = 1024 * 1024;

inline bool valid_key(const std::string& key) {
	return key.size() >= 8 && key.size() <= 2048 &&
	       key.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.") == std::string::npos;
}

inline std::string id(const json& value) {
	std::string raw;
	if (value.is_number_unsigned()) raw = std::to_string(value.get<uint64_t>());
	else if (value.is_number_integer()) raw = std::to_string(value.get<int64_t>());
	else if (value.is_string()) raw = value.get<std::string>();
	return !raw.empty() && raw.size() <= 20 && raw.find_first_not_of("0123456789") == std::string::npos
	    ? raw : std::string();
}

inline std::string verify(const std::string& key) {
	if (!valid_key(key)) return "Invalid TorBox API key.";
	const auto result = http_get_no_redirect(std::string(base) + "user/me", 10,
	                                         {"Authorization: Bearer " + key}, max_response);
	if (!result.ok()) return "TorBox: " + result.describe();
	const auto reply = json::parse(result.body, nullptr, false);
	return jbool(reply, "success", false) && jobj(reply, "data").is_object() ? std::string() : "TorBox rejected the API key.";
}

struct Pairing {
	using Clock = std::chrono::steady_clock;
	std::string device, code, verification, error;
	std::chrono::seconds interval{5};
	Clock::time_point expires, next;
};

inline Pairing start_pairing() {
	const auto result = http_get_no_redirect(std::string(base) + "user/auth/device/start?app=Stremio%20Plus",
	                                        10, {}, max_response);
	if (!result.ok()) return {.error = "TorBox: " + result.describe()};
	const auto reply = json::parse(result.body, nullptr, false);
	const auto& data = jobj(reply, "data");
	Pairing pairing{jstr(data, "device_code"), jstr(data, "code"), jstr(data, "verification_url")};
	const auto valid_verification = starts_with(pairing.verification, "https://torbox.app/") ||
	                                starts_with(pairing.verification, "https://tor.box/");
	if (!jbool(reply, "success", false) || pairing.device.empty() || pairing.device.size() > 2048 ||
	    pairing.code.empty() || pairing.code.size() > 32 ||
	    pairing.code.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-") != std::string::npos ||
	    !valid_verification || pairing.verification.size() > 160 || !http_valid_url(pairing.verification))
		return {.error = "TorBox returned invalid pairing details."};
	const auto interval = jnum(data, "interval", 5);
	if (std::isfinite(interval)) pairing.interval = std::chrono::seconds(int(std::clamp(interval, 1.0, 60.0)));
	pairing.next = Pairing::Clock::now() + pairing.interval;
	pairing.expires = Pairing::Clock::now() + std::chrono::minutes(10);
	return pairing;
}

struct PairingToken {
	std::string key, error;
	bool pending = false;
};

inline PairingToken redeem_pairing(const std::string& device) {
	const auto result = http_post_json_no_redirect(std::string(base) + "user/auth/device/token",
	    json{{"device_code", device}}.dump(), 10, max_response);
	const auto reply = json::parse(result.body, nullptr, false);
	const auto key = jstr(jobj(reply, "data"), "access_token");
	if (result.ok() && jbool(reply, "success", false) && valid_key(key)) return {key, {}, false};
	const auto status = lower(jstr(reply, "error") + " " + jstr(reply, "detail"));
	if (result.status == 410 || status.find("expired") != std::string::npos)
		return {.error = "TorBox pairing expired."};
	if (result.status == 404 || result.status == 409 || result.status == 425 ||
	    status.find("pending") != std::string::npos || status.find("not authorized") != std::string::npos)
		return {.pending = true};
	return {.error = result.ok() ? "TorBox did not authorize pairing." : "TorBox: " + result.describe()};
}

struct Result {
	std::string url, filename, error;
	uint64_t size = 0;
};

inline Result resolve(const std::string& key, const std::string& hash, int file, int season, int episode,
                      const std::atomic<bool>* cancel) {
	if (!valid_key(key)) return {.error = "Invalid TorBox API key."};
	if (hash.size() != 40 || hash.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
		return {.error = "Invalid torrent info hash."};
	const std::vector<std::string> headers{"Authorization: Bearer " + key};
	const auto get = [&](const std::string& path) {
		return http_get_no_redirect(base + path, 12, headers, max_response, cancel);
	};
	const auto data = [](const HttpResponse& response) -> json {
		const auto reply = json::parse(response.body, nullptr, false);
		return jbool(reply, "success", false) ? jobj(reply, "data") : json();
	};
	const auto error = [](const HttpResponse& response) -> Result {
		return {.error = response.error == "cancelled" ? "cancelled" : "TorBox: " + response.describe()};
	};
	const auto create = http_post_form(std::string(base) + "torrents/createtorrent", headers,
	    {{"magnet", "magnet:?xt=urn:btih:" + hash}, {"add_only_if_cached", "true"}, {"allow_zip", "false"}},
	    12, cancel, max_response);
	if (create.status == 409 && create.error.empty()) return {};  // not cached
	if (!create.ok()) return error(create);
	const auto created = data(create);
	auto torrent_id = id(jobj(created, "torrent_id"));
	if (torrent_id.empty()) torrent_id = id(jobj(created, "id"));
	if (torrent_id.empty()) return {.error = "TorBox did not return a torrent ID."};

	const auto list = get("torrents/mylist?id=" + torrent_id + "&bypass_cache=true");
	if (!list.ok()) return error(list);
	const auto torrent = data(list);
	const auto& items = jobj(torrent, "files");
	if (!items.is_array() || items.empty() || items.size() > 10000) return {.error = "TorBox did not return a file list."};
	std::vector<bt::FileInfo> files;
	files.reserve(items.size());
	for (const auto& item : items) {
		const auto bytes = jnum(item, "size", 0);
		files.push_back({jstr(item, "name", jstr(item, "short_name")),
		    std::isfinite(bytes) && bytes > 0 && bytes < 0x1p63 ? int64_t(bytes) : 0, 0});
	}
	if (file < 0) file = bt::Engine::guess_file(files, season, episode);
	if (file < 0 || size_t(file) >= files.size()) return {.error = "TorBox could not identify the video file."};
	const auto file_id = id(jobj(items[size_t(file)], "id"));
	if (file_id.empty()) return {.error = "TorBox did not return a video file ID."};
	const auto link = get("torrents/requestdl?token=" + url_encode(key) + "&torrent_id=" + torrent_id +
	                      "&file_id=" + file_id + "&zip_link=false&redirect=false&append_name=false");
	if (!link.ok()) return error(link);
	const auto answer = data(link);
	const auto url = answer.is_string() ? answer.get<std::string>() : std::string();
	if (!starts_with(url, "https://") || !http_valid_url(url) || http_local_redirect_target(url))
		return {.error = "TorBox did not return a secure media link."};
	auto path = files[size_t(file)].path;
	if (const auto slash = path.find_last_of("/\\"); slash != std::string::npos) path.erase(0, slash + 1);
	return {url, path, {}, uint64_t(files[size_t(file)].size)};
}

}  // namespace torbox
