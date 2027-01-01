// SPDX-License-Identifier: GPL-3.0-or-later
#include "release_update.h"

#include "http.h"
#include "json.hpp"

#include <array>
#include <charconv>
#include <string_view>

namespace release_update {
namespace {
using Json = nlohmann::json;
using Version = std::array<unsigned, 3>;

bool stable_version(std::string_view text, Version& version) {
	for (size_t i = 0; i < version.size(); ++i) {
		const auto dot = text.find('.');
		if ((dot == text.npos) != (i == version.size() - 1)) return false;
		const auto part = text.substr(0, dot);
		if (part.empty() || part.size() > 10) return false;
		const auto end = part.data() + part.size();
		const auto conversion = std::from_chars(part.data(), end, version[i]);
		if (conversion.ec != std::errc{} || conversion.ptr != end) return false;
		if (dot != text.npos) text.remove_prefix(dot + 1);
	}
	return true;
}

std::string_view text_field(const Json& json, const char* key) {
	const auto found = json.find(key);
	if (found == json.end() || !found->is_string()) return {};
	return found->get_ref<const std::string&>();
}

bool false_flag(const Json& json, const char* key) {
	const auto found = json.find(key);
	return found != json.end() && found->is_boolean() && *found == false;
}

bool valid_size(const Json& asset) {
	const auto size = asset.find("size");
	return size != asset.end() && size->is_number_unsigned() &&
	       *size > 0 && *size <= 512u * 1024 * 1024;
}

bool valid_digest(std::string_view digest) {
	return digest.size() == 71 && digest.substr(0, 7) == "sha256:" &&
	       digest.substr(7).find_first_not_of("0123456789abcdef") == digest.npos;
}
}

Result evaluate(const HttpResponse& response, const std::string& installed_version) {
	if (!response.error.empty()) return {Status::unavailable};
	if (response.status == 404) return {Status::no_stable_release};
	if (response.status != 200) return {Status::unavailable};

	const auto data = Json::parse(response.body, nullptr, false);
	if (!data.is_object() || !false_flag(data, "draft") || !false_flag(data, "prerelease") ||
	    text_field(data, "published_at").empty()) return {Status::invalid_metadata};
	const auto tag = text_field(data, "tag_name");
	Version latest{}, installed{};
	if (tag.empty() || tag.front() != 'v' || !stable_version(tag.substr(1), latest) ||
	    !stable_version(installed_version, installed) ||
	    text_field(data, "html_url") != std::string(kReleasesPage) + "/tag/" + std::string(tag))
		return {Status::invalid_metadata};
	if (latest <= installed) return {Status::current};

	const auto assets = data.find("assets");
	if (assets == data.end() || !assets->is_array()) return {Status::invalid_metadata};
	Result result{Status::available, std::string(tag)};
	static constexpr std::array<std::string_view, 2> names{"PPSA74126.ffpfsc", "PPSA74126.zip"};
	std::array<bool, names.size()> seen{};
	const auto base = std::string(kReleasesPage) + "/download/" + result.tag + "/";
	for (const auto& asset : *assets) {
		const auto name = text_field(asset, "name");
		for (size_t i = 0; i < names.size(); ++i) {
			if (name != names[i]) continue;
			const auto type = text_field(asset, "content_type");
			const auto digest = text_field(asset, "digest");
			if (seen[i] || text_field(asset, "state") != "uploaded" ||
			    (type != "application/octet-stream" && !(i == 1 && type == "application/zip")) ||
			    !valid_size(asset) || !valid_digest(digest) ||
			    text_field(asset, "browser_download_url") != base + std::string(name))
				return {Status::invalid_metadata};
			seen[i] = true;
			result.packages.push_back({std::string(name), std::string(digest.substr(7)),
			                           asset.find("size")->get<uint64_t>(), result.tag});
		}
	}
	if (result.packages.empty()) return {Status::invalid_metadata};
	return result;
}

std::string Package::url() const {
	return std::string(kReleasesPage) + "/download/" + tag + "/" + name;
}

Result check(const std::string& installed_version, const std::atomic<bool>* cancel) {
	return evaluate(http_get_no_redirect(kLatestApi, 12,
	    {"Accept: application/vnd.github+json", "X-GitHub-Api-Version: 2022-11-28"}, 256u * 1024, cancel),
	    installed_version);
}

}  // namespace release_update
