#include "http.h"
#include "json.hpp"
#include "release_update.h"

#include <cassert>

using Json = nlohmann::json;
using release_update::Status;

namespace {
const std::string digest(64, 'f');
HttpResponse reply;

Json release(const std::string& tag = "v0.6.10") {
	const auto base = std::string(release_update::kReleasesPage);
	return {
		{"tag_name", tag}, {"html_url", base + "/tag/" + tag},
		{"draft", false}, {"prerelease", false}, {"published_at", "2027-01-01T17:11:50Z"},
		{"assets", Json::array({
			{{"name", "PPSA74126.zip"}, {"content_type", "application/zip"}, {"size", 41535770},
			 {"digest", "sha256:" + digest}, {"state", "uploaded"},
			 {"browser_download_url", base + "/download/" + tag + "/PPSA74126.zip"}},
			{{"name", "PPSA74126-debug.zip"}}
		})}
	};
}

Status status(const Json& data, const std::string& installed = "0.6.09") {
	return release_update::evaluate({200, data.dump()}, installed).status;
}
}

HttpResponse http_get_no_redirect(const std::string& url, long timeout_s,
                                 const std::vector<std::string>& headers, size_t max_body_bytes,
                                 const std::atomic<bool>*) {
	assert(url == "https://api.github.com/repos/cjmcs/Stremio-Plus-VPN/releases/latest");
	assert(timeout_s > 0 && timeout_s <= 20 && max_body_bytes <= 512u * 1024);
	assert(headers == (std::vector<std::string>{"Accept: application/vnd.github+json",
	                                          "X-GitHub-Api-Version: 2022-11-28"}));
	return reply;
}

int main() {
	reply = {200, release().dump()};
	const auto result = release_update::check("0.6.09");
	assert(result.status == Status::available && result.tag == "v0.6.10");
	assert(result.packages.size() == 1 && result.packages[0].name == "PPSA74126.zip");
	assert(result.packages[0].sha256 == digest);
	assert(result.packages[0].size == 41535770);
	assert(result.packages[0].url() == "https://github.com/cjmcs/Stremio-Plus-VPN/releases/download/" + result.tag + "/PPSA74126.zip");

	assert(status(release("v0.6.00"), "0.6.0") == Status::current);
	assert(status(release("v0.6.9"), "0.6.10") == Status::current);
	for (const char* tag : {"v0.7.00-rc.1", "v0.7.0+build", "0.7.0", "v0.7.0.0",
	                        "v0.+7.0", "v0.4294967296.0", "v0.7.0/other"})
		assert(status(release(tag)) == Status::invalid_metadata);

	for (const char* field : {"draft", "prerelease"}) {
		auto data = release();
		data[field] = true;
		assert(status(data) == Status::invalid_metadata);
		data[field] = "false";
		assert(status(data) == Status::invalid_metadata);
	}
	auto data = release();
	data["html_url"] = "https://github.com/other/repo/releases/tag/v0.6.10";
	assert(status(data) == Status::invalid_metadata);

	for (const auto& [field, bad] : std::vector<std::pair<std::string, Json>>{
	         {"size", -1}, {"size", 0}, {"size", 42.5}, {"size", 600000000},
	         {"state", "starter"}, {"content_type", "text/html"},
	         {"digest", nullptr}, {"digest", "sha256:" + std::string(64, 'z')},
	         {"browser_download_url", "https://github.com/other/repo/releases/download/v0.6.10/PPSA74126.zip"},
	         {"browser_download_url", std::string(release_update::kReleasesPage) + "/download/v0.5.0/PPSA74126.zip"}
	     }) {
		data = release();
		data["assets"][0][field] = bad;
		assert(status(data) == Status::invalid_metadata);
	}
	data = release();
	data["assets"].erase(0);
	assert(status(data) == Status::invalid_metadata);
	data = release();
	data["assets"].push_back(data["assets"][0]);
	assert(status(data) == Status::invalid_metadata);

	data = release();
	auto& image = data["assets"][0];
	image["name"] = "PPSA74126.ffpfsc";
	image["content_type"] = "application/octet-stream";
	image["browser_download_url"] = std::string(release_update::kReleasesPage) + "/download/v0.6.10/PPSA74126.ffpfsc";
	assert(status(data) == Status::available);

	assert(release_update::evaluate({404, "{}"}, "0.6.0").status == Status::no_stable_release);
	assert(release_update::evaluate({404, "", "TLS failure"}, "0.6.0").status == Status::unavailable);
	assert(release_update::evaluate({429, "{}"}, "0.6.0").status == Status::unavailable);
	assert(release_update::evaluate({302, release().dump()}, "0.6.0").status == Status::unavailable);
	assert(release_update::evaluate({200, "<html>"}, "0.6.0").status == Status::invalid_metadata);
}
