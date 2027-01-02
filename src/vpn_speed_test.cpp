#include "vpn_speed_test.h"

#include "http.h"
#include "util.h"

#include <curl/curl.h>
#include <algorithm>
#include <cmath>
#include <memory>
#include <random>

namespace vpn_speed_test {
namespace {
constexpr char download_endpoint[] = "https://speed.cloudflare.com/__down?bytes=";
constexpr char upload_endpoint[] = "https://speed.cloudflare.com/__up";
constexpr size_t mib = 1024 * 1024;
constexpr size_t download_bytes = 8 * mib;
constexpr size_t upload_bytes = 4 * mib;
// Cloudflare may add a short trailer to responses; allow it without unbounded reads.
constexpr size_t response_overhead = 64 * 1024;
constexpr int latency_samples = 5;

struct Sample {
	size_t received = 0, limit = 0;
	curl_off_t ready = 0, first_byte = 0, elapsed = 0, uploaded = 0;
};

size_t count_payload(char*, size_t size, size_t count, void* opaque) {
	auto& sample = *static_cast<Sample*>(opaque);
	const size_t bytes = size * count;
	if (bytes > sample.limit - sample.received) return 0;
	sample.received += bytes;
	return bytes;
}

std::string transfer(CURL* curl, const HttpRouting& routing, const std::string& url, long seconds,
                     const std::atomic<bool>& cancelled, Sample& sample, const std::string* body = nullptr) {
	if (cancelled.load()) return "Test cancelled.";
	if (!routing.valid()) return "VPN connection changed.";
	std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
	    curl_slist_append(nullptr, "Cache-Control: no-cache"), curl_slist_free_all);
	if (!headers) return "Could not configure the request headers.";
	if (body) {
		if (!curl_slist_append(headers.get(), "Content-Type: application/octet-stream") ||
		    !curl_slist_append(headers.get(), "Expect:") ||
		    curl_easy_setopt(curl, CURLOPT_POST, 1L) != CURLE_OK ||
		    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body->size())) != CURLE_OK ||
		    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body->data()) != CURLE_OK)
			return "Could not configure the upload.";
	} else if (curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L) != CURLE_OK) {
		return "Could not configure the download.";
	}
	if (curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(sample.limit)) != CURLE_OK)
		return "Could not set the response size limit.";

	HttpCurlCallbacks callbacks;
	callbacks.write = count_payload;
	callbacks.write_data = &sample;
	callbacks.progress = [&](int64_t, int64_t, int64_t, int64_t) { return cancelled.load() ? 1 : 0; };
	callbacks.follow_redirects = false;
	const int code = http_curl_perform(curl, routing, url, headers.get(), callbacks, seconds, seconds, body != nullptr);
	if (cancelled.load()) return "Test cancelled.";
	if (!routing.valid()) return "VPN connection changed.";
	if (code == CURLE_FILESIZE_EXCEEDED || code == CURLE_WRITE_ERROR) return "Response was larger than expected.";
	if (code != CURLE_OK) return http_error_text(curl, code);
	long status = 0;
	if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK || status == 0)
		return "No HTTP response.";
	if (status < 200 || status >= 300) return "HTTP " + std::to_string(status);
	if (curl_easy_getinfo(curl, CURLINFO_PRETRANSFER_TIME_T, &sample.ready) != CURLE_OK ||
	    curl_easy_getinfo(curl, CURLINFO_STARTTRANSFER_TIME_T, &sample.first_byte) != CURLE_OK ||
	    curl_easy_getinfo(curl, CURLINFO_TOTAL_TIME_T, &sample.elapsed) != CURLE_OK ||
	    curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &sample.uploaded) != CURLE_OK)
		return "Could not measure the transfer.";
	return {};
}
}

Result run(const HttpRouting& routing, const std::atomic<bool>& cancelled) {
	const auto fail = [](std::string error) { return Result{0, 0, 0, 0, std::move(error)}; };
	if (!routing.vpn || !routing.valid()) return fail("VPN connection unavailable.");
	const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
	auto* curl = handle.get();
	const auto& ca = http_ca_bundle();
	if (!curl || curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_USERAGENT, kUserAgent) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
	    (!ca.empty() && file_exists(ca) && curl_easy_setopt(curl, CURLOPT_CAINFO, ca.c_str()) != CURLE_OK))
		return fail("Could not configure the VPN speed test.");
	http_setup_handle(curl);

	const std::string latency_url = std::string(download_endpoint) + "0";
	Result result;
	double previous = 0;
	for (int i = 0; i <= latency_samples; ++i) {
		Sample ping{0, response_overhead};
		auto error = transfer(curl, routing, latency_url, i == 0 ? 10 : 4, cancelled, ping);
		if (!error.empty()) return fail("Latency: " + error);
		if (ping.first_byte <= ping.ready) return fail("Invalid latency response.");
		if (i == 0) continue;  // Warm the connection without counting its setup time.
		const double ms = double(ping.first_byte - ping.ready) / 1000.0;
		result.latency_ms += ms;
		if (i > 1) result.jitter_ms += std::abs(ms - previous);
		previous = ms;
	}
	result.latency_ms /= latency_samples;
	result.jitter_ms /= latency_samples - 1;

	Sample download{0, download_bytes + response_overhead};
	auto error = transfer(curl, routing, download_endpoint + std::to_string(download_bytes), 12, cancelled, download);
	if (!error.empty()) return fail("Download: " + error);
	if (download.received < download_bytes || download.elapsed <= download.first_byte)
		return fail("Incomplete speed test download.");
	result.download_mbps = 8.0 * download.received / double(download.elapsed - download.first_byte);

	Sample upload{0, response_overhead};
	std::string payload(upload_bytes, '\0');
	std::mt19937 data(0x4c696272);
	for (char& byte : payload) byte = static_cast<char>(data() & 0xff);
	error = transfer(curl, routing, upload_endpoint, 12, cancelled, upload, &payload);
	if (!error.empty()) return fail("Upload: " + error);
	if (upload.uploaded != static_cast<curl_off_t>(upload_bytes) || upload.elapsed <= upload.ready)
		return fail("Incomplete speed test upload.");
	result.upload_mbps = 8.0 * upload.uploaded / double(upload.elapsed - upload.ready);
	return result;
}

}
