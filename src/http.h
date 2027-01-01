#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

struct curl_slist;

struct HttpResponse {
	long status = 0;       // HTTP status, 0 when the request never got an answer
	std::string body;
	std::string error;     // transport error (DNS, TLS, timeout, ...)
	std::string content_type;
	std::string cache_control, etag, retry_after, content_range, content_encoding;
	bool ok() const { return error.empty() && status >= 200 && status < 300; }
	std::string describe() const;  // "HTTP 404" / "Could not resolve host: ..."
};

void http_init(const std::string& ca_bundle_path);

// Blocking requests, for worker threads. `cancel` may be flipped to abort.
HttpResponse http_get(const std::string& url, long timeout_s = 20, const std::atomic<bool>* cancel = nullptr,
                      const std::vector<std::string>& headers = {}, size_t max_body_bytes = 64u * 1024 * 1024);
HttpResponse http_get_no_redirect(const std::string& url, long timeout_s,
                                 const std::vector<std::string>& headers, size_t max_body_bytes,
                                 const std::atomic<bool>* cancel = nullptr);
HttpResponse http_post_json(const std::string& url, const std::string& body, long timeout_s = 20,
                            const std::atomic<bool>* cancel = nullptr, size_t max_body_bytes = 64u * 1024 * 1024);
HttpResponse http_post_json_no_redirect(const std::string& url, const std::string& body,
                                       long timeout_s, size_t max_body_bytes);
HttpResponse http_post_form(const std::string& url, const std::vector<std::string>& headers,
                            const std::vector<std::pair<std::string, std::string>>& fields,
                            long timeout_s, const std::atomic<bool>* cancel, size_t max_body_bytes);

// Streams a large HTTPS body to `sink` (returning false stops it) through the
// current routing. Redirects are followed, never to a local address. `body`
// stays empty; the status is the final hop's.
HttpResponse http_download(const std::string& url, const std::function<bool(const char*, size_t)>& sink,
                           uint64_t max_bytes, const std::atomic<bool>* cancel = nullptr);

bool http_valid_url(const std::string& url);
bool http_loopback_url(const std::string& url);
bool http_local_redirect_target(const std::string& url);
bool http_same_origin(const std::string& first, const std::string& second);
std::vector<std::string> http_transport_headers(const std::vector<std::string>& headers);
// URL paths and queries can contain addon, Debrid and account credentials.
std::string http_log_target(const std::string& url);
// A user-facing reason for a failed transfer on `handle`; SOCKS failures name
// the VPN (tunnel DNS, unreachable server or exhausted proxy capacity).
std::string http_error_text(void* handle, int code);

// OpenSubtitles' file hash is NOT the torrent infoHash. The pure helper also
// works with blocks read from the native torrent engine. Returns empty unless
// both 64-KiB blocks and a file size of at least 128 KiB are available.
std::string opensubtitles_hash(const std::string& first, const std::string& last, uint64_t file_size);
// Worker-thread helper; two bounded HTTP ranges, never a whole-file download.
// file_size may be known even if the tail request/hash fails.
bool http_opensubtitles_hash(const std::string& url, const std::vector<std::string>& headers,
                            std::string& hash, uint64_t& file_size, std::string& error,
                            const std::atomic<bool>* cancel = nullptr, long timeout_s = 8);

const std::string& http_ca_bundle();
// What every curl handle needs on this platform (a CURL*). In the native PS5
// app: sockets made non-blocking with the console's own option.
void http_setup_handle(void* curl);

struct HttpRouting {
	uint64_t generation = 0;
	bool vpn = false;
	HttpRouting();
	bool valid(bool loopback = false) const;
	bool setup(void* curl, const std::string& url) const;
};

struct HttpCurlCallbacks {
	size_t (*header)(char*, size_t, size_t, void*) = nullptr;
	void* header_data = nullptr;
	size_t (*write)(char*, size_t, size_t, void*) = nullptr;
	void* write_data = nullptr;
	std::function<int(int64_t, int64_t, int64_t, int64_t)> progress;
	std::function<void(bool)> on_hop;
	bool reject_loopback_redirect = false;
	bool follow_redirects = true;
};

// Performs an HTTP request with per-hop routing. Returns a CURLcode as int.
int http_curl_perform(void* curl, const HttpRouting& routing, const std::string& url,
                      curl_slist* headers, const HttpCurlCallbacks& callbacks,
                      long redirect_timeout_s = 30, long total_timeout_s = 0, bool post = false);
extern const char* kUserAgent;
