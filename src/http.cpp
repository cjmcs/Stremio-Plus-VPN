#include "http.h"

#include <curl/curl.h>
#include <algorithm>
#include <chrono>
#include <limits>
#include <memory>

#include "util.h"
#include "net_transport.h"
#include "vpn.h"

const char* kUserAgent = "Mozilla/5.0 (PlayStation; PlayStation 5/1.00) Stremio-PS5/1.0";

static std::string g_ca_bundle;

std::string HttpResponse::describe() const {
	if (!error.empty()) return error;
	if (status == 0) return "no response";
	return "HTTP " + std::to_string(status);
}

void http_init(const std::string& ca_bundle_path) {
	curl_global_init(CURL_GLOBAL_ALL);
	g_ca_bundle = ca_bundle_path;
	dlog("curl %s, CA bundle %s (%s)", curl_version(), ca_bundle_path.c_str(),
	     file_exists(ca_bundle_path) ? "found" : "MISSING");
}

const std::string& http_ca_bundle() { return g_ca_bundle; }

#ifdef PLATFORM_PS5_NATIVE
extern "C" int console_curl_nonblocking(int socket);  // native/console_curl.c

static int on_socket(void*, curl_socket_t s, curlsocktype) {
	console_curl_nonblocking(s);  // without it a finished request can hang
	return CURL_SOCKOPT_OK;
}
#endif

void http_setup_handle(void* curl) {
#ifdef PLATFORM_PS5_NATIVE
	curl_easy_setopt(static_cast<CURL*>(curl), CURLOPT_SOCKOPTFUNCTION, on_socket);
#else
	(void)curl;
#endif
}

HttpRouting::HttpRouting() : generation(vpn::routing_generation()), vpn(vpn::enabled()) {}

// In VPN mode no HTTP request may leave the tunnel, including to loopback:
// a local service could relay it onto the physical network.
bool HttpRouting::valid(bool loopback) const {
	return vpn == vpn::enabled() && !(vpn && loopback) &&
	       generation == vpn::routing_generation() && (!vpn || vpn::healthy());
}

bool HttpRouting::setup(void* handle, const std::string& url) const {
	auto* c = static_cast<CURL*>(handle);
	const bool loopback = http_loopback_url(url);
	if (!c || !valid(loopback)) return false;
#if LIBCURL_VERSION_NUM >= 0x075500
	if (curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https") != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS_STR, "http,https") != CURLE_OK) return false;
#else
	if (curl_easy_setopt(c, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS) != CURLE_OK) return false;
#endif
	if (curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK) return false;
	if (vpn) return net::configure_curl(c) && valid(false);
	return valid(loopback);
}

namespace {
struct UrlIdentity {
	std::string origin, host, user, password;
};

bool url_identity(const std::string& url, UrlIdentity& identity) {
	CURLU* parsed = curl_url();
	if (!parsed) return false;
	bool ok = curl_url_set(parsed, CURLUPART_URL, url.c_str(), 0) == CURLUE_OK;
	auto part = [&](CURLUPart key, unsigned flags, std::string& out, bool required) {
		char* value = nullptr;
		const CURLUcode result = curl_url_get(parsed, key, &value, flags);
		if (result == CURLUE_OK) { out = value; curl_free(value); return true; }
		return !required && (result == CURLUE_NO_USER || result == CURLUE_NO_PASSWORD);
	};
	std::string scheme, host, port;
	ok = ok && part(CURLUPART_SCHEME, 0, scheme, true) &&
	     part(CURLUPART_HOST, 0, host, true) &&
	     part(CURLUPART_PORT, CURLU_DEFAULT_PORT, port, true) &&
	     part(CURLUPART_USER, 0, identity.user, false) &&
	     part(CURLUPART_PASSWORD, 0, identity.password, false);
	curl_url_cleanup(parsed);
	if (ok) {
		identity.host = lower(host);
		identity.origin = lower(scheme) + "://" + identity.host + ":" + port;
	}
	return ok;
}

struct RedirectContext {
	const HttpRouting& routing;
	const HttpCurlCallbacks& callbacks;
	std::chrono::steady_clock::time_point deadline;
	bool loopback = false, final_headers = false, redirect = false, location = false;
	long status = 0;
	size_t header_bytes = 0;
	std::vector<std::string> pending_headers{};
};

size_t redirect_header(char* data, size_t size, size_t count, void* opaque) {
	auto& ctx = *static_cast<RedirectContext*>(opaque);
	if ((size && count > SIZE_MAX / size) || !ctx.routing.valid(ctx.loopback)) return 0;
	const size_t bytes = size * count;
	if (bytes > 128u * 1024 - std::min<size_t>(ctx.header_bytes, 128u * 1024)) return 0;
	ctx.header_bytes += bytes;
	try {
		std::string line(data, bytes);
		if (starts_with(line, "HTTP/")) {
			const auto pos = line.find(' ');
			ctx.status = pos == std::string::npos ? 0 : std::atol(line.c_str() + pos + 1);
			ctx.redirect = ctx.callbacks.follow_redirects &&
			               (ctx.status == 301 || ctx.status == 302 || ctx.status == 303 ||
			                ctx.status == 307 || ctx.status == 308);
			ctx.location = false;
			ctx.pending_headers.clear();
			ctx.final_headers = false;
		}
		if (ctx.redirect) {
			ctx.pending_headers.push_back(line);
			const auto colon = line.find(':');
			if (colon != std::string::npos && lower(trim(line.substr(0, colon))) == "location" &&
			    !trim(line.substr(colon + 1)).empty()) ctx.location = true;
			if (line == "\r\n" || line == "\n") {
				if (!ctx.location) {
					ctx.redirect = false;
					ctx.final_headers = true;
					if (ctx.callbacks.header) {
						for (auto& pending : ctx.pending_headers)
							if (ctx.callbacks.header(&pending[0], 1, pending.size(), ctx.callbacks.header_data) != pending.size())
								return 0;
					}
				}
				ctx.pending_headers.clear();
			}
			return bytes;
		}
		if (ctx.status >= 200 && (line == "\r\n" || line == "\n")) ctx.final_headers = true;
		return ctx.callbacks.header ? ctx.callbacks.header(data, size, count, ctx.callbacks.header_data) : bytes;
	} catch (...) { return 0; }
}

size_t redirect_write(char* data, size_t size, size_t count, void* opaque) {
	auto& ctx = *static_cast<RedirectContext*>(opaque);
	if ((size && count > SIZE_MAX / size) || !ctx.routing.valid(ctx.loopback)) return 0;
	if (ctx.redirect) return size * count;
	return ctx.callbacks.write ? ctx.callbacks.write(data, size, count, ctx.callbacks.write_data) : size * count;
}

int redirect_progress(void* opaque, curl_off_t dt, curl_off_t dn, curl_off_t ut, curl_off_t un) {
	auto& ctx = *static_cast<RedirectContext*>(opaque);
	if (!ctx.routing.valid(ctx.loopback) ||
	    (!ctx.final_headers && std::chrono::steady_clock::now() >= ctx.deadline)) return 1;
	return ctx.callbacks.progress ? ctx.callbacks.progress(dt, dn, ut, un) : 0;
}
}

bool http_same_origin(const std::string& first, const std::string& second) {
	UrlIdentity a, b;
	return http_valid_url(first) && http_valid_url(second) &&
	       url_identity(first, a) && url_identity(second, b) && a.origin == b.origin;
}

bool http_local_redirect_target(const std::string& url) {
	UrlIdentity parsed;
	if (!http_valid_url(url) || !url_identity(url, parsed)) return true;
	auto host = parsed.host;
	while (!host.empty() && host.back() == '.') host.pop_back();
	return host == "localhost" || (host.size() > 10 && host.compare(host.size() - 10, 10, ".localhost") == 0) ||
	       host.compare(0, 4, "127.") == 0 || host == "0.0.0.0" || host == "[::1]" ||
	       host == "[::]" || host.compare(0, 10, "[::ffff:7f") == 0 ||
	       host.compare(0, 12, "[::ffff:127.") == 0 || host == "[::ffff:0.0.0.0]";
}

std::vector<std::string> http_transport_headers(const std::vector<std::string>& headers) {
	std::vector<std::string> result;
	for (const auto& header : headers) {
		const auto name = lower(trim(header.substr(0, header.find(':'))));
		if (name == "range" || name == "if-range" || name == "accept-encoding") result.push_back(header);
	}
	return result;
}

std::string http_error_text(void* handle, int code) {
#if CURL_AT_LEAST_VERSION(7, 73, 0)
	long proxy = CURLPX_OK;
	if (code == CURLE_PROXY && handle &&
	    curl_easy_getinfo(static_cast<CURL*>(handle), CURLINFO_PROXY_ERROR, &proxy) == CURLE_OK) {
		switch (proxy) {
			case CURLPX_REPLY_HOST_UNREACHABLE:
			case CURLPX_RESOLVE_HOST:
				return "The VPN could not find the media server (tunnel DNS failed).";
			case CURLPX_REPLY_CONNECTION_REFUSED:
			case CURLPX_REPLY_NETWORK_UNREACHABLE:
			case CURLPX_REPLY_TTL_EXPIRED:
				return "The server could not be reached through the VPN.";
			default:
				return "The VPN connection is busy or unavailable. Try again shortly.";
		}
	}
#endif
	return curl_easy_strerror(static_cast<CURLcode>(code));
}

int http_curl_perform(void* handle, const HttpRouting& routing, const std::string& url,
                      curl_slist* headers, const HttpCurlCallbacks& callbacks,
                      long redirect_timeout_s, long total_timeout_s, bool post) {
	auto* c = static_cast<CURL*>(handle);
	UrlIdentity initial;
	if (!c || !http_valid_url(url) || !url_identity(url, initial)) return CURLE_URL_MALFORMAT;
	if (curl_easy_setopt(c, CURLOPT_COOKIEFILE, "") != CURLE_OK) return CURLE_FAILED_INIT;
	curl_slist* filtered = nullptr;
	for (auto* h = headers; h; h = h->next) {
		std::string line = h->data;
		const auto colon = line.find(':');
		const std::string name = lower(trim(line.substr(0, colon)));
		if (name != "range" && name != "if-range" && name != "accept-encoding") continue;
		auto* next = curl_slist_append(filtered, h->data);
		if (!next) { curl_slist_free_all(filtered); return CURLE_OUT_OF_MEMORY; }
		filtered = next;
	}
	if (post) {
		auto* next = curl_slist_append(filtered, "Content-Type: application/json");
		if (!next) { curl_slist_free_all(filtered); return CURLE_OUT_OF_MEMORY; }
		filtered = next;
	}
	RedirectContext ctx{routing, callbacks, std::chrono::steady_clock::now() +
	                   std::chrono::seconds(std::max(redirect_timeout_s, 1L))};
	std::string current = url;
	bool stripped = false;
	CURLcode result = CURLE_OK;
	for (int hop = 0; hop <= 8; ++hop) {
		ctx.loopback = http_loopback_url(current);
		ctx.final_headers = ctx.redirect = false;
		if (callbacks.on_hop) callbacks.on_hop(ctx.loopback);
		if (!routing.setup(c, current) ||
		    curl_easy_setopt(c, CURLOPT_URL, current.c_str()) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_HTTPHEADER, stripped ? filtered : headers) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, redirect_header) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_HEADERDATA, &ctx) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, redirect_write) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_WRITEDATA, &ctx) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, redirect_progress) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_XFERINFODATA, &ctx) != CURLE_OK ||
		    curl_easy_setopt(c, CURLOPT_IPRESOLVE, ctx.loopback ? CURL_IPRESOLVE_WHATEVER : CURL_IPRESOLVE_V4) != CURLE_OK) {
			result = CURLE_ABORTED_BY_CALLBACK; break;
		}
		if (total_timeout_s > 0) {
			auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
			    ctx.deadline - std::chrono::steady_clock::now()).count();
			if (left <= 0) { result = CURLE_OPERATION_TIMEDOUT; break; }
			if (curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, static_cast<long>(left)) != CURLE_OK) {
				result = CURLE_FAILED_INIT; break;
			}
		}
		result = curl_easy_perform(c);
		if (result != CURLE_OK || !routing.valid(ctx.loopback)) {
			if (result == CURLE_OK) result = CURLE_ABORTED_BY_CALLBACK;
			break;
		}
		long status = 0;
		char* redirect = nullptr;
		curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
		if (!ctx.redirect || curl_easy_getinfo(c, CURLINFO_REDIRECT_URL, &redirect) != CURLE_OK || !redirect) break;
		if (hop == 8) { result = CURLE_TOO_MANY_REDIRECTS; break; }
		std::string next = redirect;
		UrlIdentity target;
		if (!http_valid_url(next) || !url_identity(next, target) ||
		    ((!target.user.empty() || !target.password.empty()) &&
		     (target.origin != initial.origin || target.user != initial.user || target.password != initial.password))) {
			result = CURLE_URL_MALFORMAT; break;
		}
		// A remote server must not redirect into the VPN sidecar's local API.
		if ((routing.vpn || callbacks.reject_loopback_redirect) &&
		    !http_loopback_url(current) && http_local_redirect_target(next)) {
			result = CURLE_URL_MALFORMAT; break;
		}
		if (target.origin != initial.origin) stripped = true;
		if (post && (status == 301 || status == 302 || status == 303)) {
			if (curl_easy_setopt(c, CURLOPT_HTTPGET, 1L) != CURLE_OK) { result = CURLE_FAILED_INIT; break; }
			post = false;
		}
		current = std::move(next);
	}
	curl_slist_free_all(filtered);
	return result;
}

bool http_valid_url(const std::string& url) {
	const auto scheme_end = url.find("://");
	if (scheme_end == std::string::npos || url.size() > 64u * 1024) return false;
	const auto scheme = lower(url.substr(0, scheme_end));
	if (scheme != "http" && scheme != "https") return false;
	for (size_t i = 0; i < url.size(); ++i) {
		unsigned char c = url[i];
		if (c <= 32 || c == 127 || c == '\\') return false;
		if (c == '%') {
			auto hex = [](char d) { return (d >= '0' && d <= '9') || (d >= 'a' && d <= 'f') || (d >= 'A' && d <= 'F'); };
			if (i + 2 >= url.size() || !hex(url[i + 1]) || !hex(url[i + 2])) return false;
			i += 2;
		}
	}
	const auto authority_start = scheme_end + 3;
	const auto authority_end = url.find_first_of("/?#", authority_start);
	std::string authority = url.substr(authority_start, authority_end == std::string::npos ? authority_end : authority_end - authority_start);
	const auto userinfo = authority.rfind('@');
	if (userinfo != std::string::npos) authority.erase(0, userinfo + 1);
	if (authority.empty()) return false;
	std::string port;
	if (authority.front() == '[') {
		const auto bracket = authority.find(']');
		if (bracket == std::string::npos || bracket == 1) return false;
		if (bracket + 1 < authority.size()) {
			if (authority[bracket + 1] != ':') return false;
			port = authority.substr(bracket + 2);
			if (port.empty()) return false;
		}
	} else {
		const auto colon = authority.find(':');
		if (colon != std::string::npos) {
			if (colon == 0 || authority.find(':', colon + 1) != std::string::npos) return false;
			port = authority.substr(colon + 1);
			if (port.empty()) return false;
			authority.resize(colon);
		}
		if (authority.find_first_of("[]") != std::string::npos) return false;
	}
	if (!port.empty()) {
		unsigned number = 0;
		for (char c : port) {
			if (c < '0' || c > '9' || number > 6553) return false;
			number = number * 10 + (c - '0');
		}
		if (number == 0 || number > 65535) return false;
	}
	return true;
}

bool http_loopback_url(const std::string& url) {
	if (!http_valid_url(url)) return false;
	const auto start = url.find("://") + 3;
	const auto end = url.find_first_of("/?#", start);
	std::string authority = url.substr(start, end == std::string::npos ? end : end - start);
	const auto at = authority.rfind('@');
	if (at != std::string::npos) authority.erase(0, at + 1);
	const auto colon = authority.find(':');
	const std::string host = authority.front() == '['
		? authority.substr(0, authority.find(']') + 1)
		: authority.substr(0, colon);
	return host == "127.0.0.1" || host == "[::1]";
}

std::string http_log_target(const std::string& url) {
	if (!http_valid_url(url)) return "[invalid URL]";
	auto start = url.find("://") + 3;
	auto end = url.find_first_of("/?#", start);
	std::string authority = url.substr(start, end == std::string::npos ? end : end - start);
	auto at = authority.rfind('@');
	if (at != std::string::npos) authority.erase(0, at + 1);
	return url.substr(0, start) + authority + "/[redacted]";
}

struct TransferBuffer {
	HttpResponse* response;
	size_t limit;
	const HttpRouting* routing;
	bool loopback;
	size_t header_bytes = 0;
	bool body_limit_hit = false, header_limit_hit = false, allocation_failed = false;
};

static size_t write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
	auto* buffer = static_cast<TransferBuffer*>(userdata);
	if (!buffer->routing->valid(buffer->loopback)) return 0;
	auto& out = buffer->response->body;
	if ((size && nmemb > std::numeric_limits<size_t>::max() / size) ||
	    size * nmemb > buffer->limit - std::min(buffer->limit, out.size())) {
		buffer->body_limit_hit = true;
		return 0;
	}
	const size_t bytes = size * nmemb;
	try { out.append(ptr, bytes); }
	catch (...) { buffer->allocation_failed = true; return 0; }
	return bytes;
}

static size_t header_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
	auto* buffer = static_cast<TransferBuffer*>(userdata);
	if (!buffer->routing->valid(buffer->loopback)) return 0;
	constexpr size_t max_headers = 128u * 1024;
	if ((size && nmemb > std::numeric_limits<size_t>::max() / size) ||
	    size * nmemb > max_headers - std::min(max_headers, buffer->header_bytes)) {
		buffer->header_limit_hit = true;
		return 0;
	}
	const size_t bytes = size * nmemb;
	buffer->header_bytes += bytes;
	try {
		std::string line(ptr, bytes);
		auto& response = *buffer->response;
		if (starts_with(line, "HTTP/")) {
			// A redirect/interim response is not the final JSON or artwork body.
			response.body.clear();
			response.cache_control.clear();
			response.etag.clear();
			response.retry_after.clear();
			response.content_range.clear();
			response.content_encoding.clear();
		} else {
			auto colon = line.find(':');
			if (colon != std::string::npos) {
				const auto name = lower(trim(line.substr(0, colon)));
				const auto value = trim(line.substr(colon + 1));
				if (name == "etag") response.etag = value;
				else if (name == "retry-after") response.retry_after = value;
				else if (name == "content-range") response.content_range = value;
				else if (name == "content-encoding") response.content_encoding = lower(value);
				else if (name == "cache-control") {
					if (!response.cache_control.empty()) response.cache_control += ", ";
					response.cache_control += value;
				}
			}
		}
	} catch (...) { buffer->allocation_failed = true; return 0; }
	return bytes;
}

static bool valid_request_header(const std::string& header) {
	const auto colon = header.find(':');
	if (colon == std::string::npos || colon == 0 || colon > 256 || header.size() > 64u * 1024) return false;
	for (size_t i = 0; i < header.size(); ++i) {
		unsigned char c = header[i];
		if ((c < 32 && (c != '\t' || i < colon)) || c == 127) return false;
		if (i < colon && !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || std::string("!#$%&'*+-.^_`|~").find(c) != std::string::npos)) return false;
	}
	return true;
}

struct HttpProgress {
	const std::atomic<bool>* cancel;
	const HttpRouting* routing;
	bool loopback;
};
static int progress_cb(void* clientp, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
	auto* progress = static_cast<HttpProgress*>(clientp);
	return (progress->cancel && progress->cancel->load()) || !progress->routing->valid(progress->loopback);
}

static HttpResponse perform(const std::string& url, const std::string* post_body, long timeout_s,
                            const std::atomic<bool>* cancel, const std::vector<std::string>& headers,
                            size_t max_body_bytes, bool follow_redirects = true,
                            const std::vector<std::pair<std::string, std::string>>* fields = nullptr) {
	HttpResponse r;
	if (!http_valid_url(url)) {
		r.error = "invalid or unsupported HTTP(S) URL";
		return r;
	}
	if (cancel && cancel->load()) { r.error = "cancelled"; return r; }
	for (const auto& header : headers)
		if (!valid_request_header(header)) { r.error = "invalid HTTP request header"; return r; }
	CURL* c = curl_easy_init();
	if (!c) {
		r.error = "curl_easy_init failed";
		return r;
	}
	const HttpRouting routing;
	char errbuf[CURL_ERROR_SIZE] = {0};
	const bool loopback = http_loopback_url(url);
	TransferBuffer buffer{&r, max_body_bytes, &routing, loopback};
	struct curl_slist* hdrs = nullptr;
	auto add_header = [&](const char* value) {
		auto* next = curl_slist_append(hdrs, value);
		if (!next) return false;
		hdrs = next;
		return true;
	};
	bool headers_ok = true;
	for (const auto& h : headers) headers_ok = headers_ok && add_header(h.c_str());
	if (post_body) headers_ok = headers_ok && add_header("Content-Type: application/json");
	if (!headers_ok) {
		r.error = "could not allocate HTTP headers";
		if (hdrs) curl_slist_free_all(hdrs);
		curl_easy_cleanup(c);
		return r;
	}

	curl_easy_setopt(c, CURLOPT_URL, url.c_str());
	curl_easy_setopt(c, CURLOPT_USERAGENT, kUserAgent);
	curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
	if (!routing.setup(c, url)) {
		r.error = "VPN routing unavailable";
		if (hdrs) curl_slist_free_all(hdrs);
		curl_easy_cleanup(c);
		return r;
	}
	curl_easy_setopt(c, CURLOPT_MAXREDIRS, 8L);
	curl_easy_setopt(c, CURLOPT_ACCEPT_ENCODING, "");  // whatever curl was built with (gzip, br)
	curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
	curl_easy_setopt(c, CURLOPT_TIMEOUT, std::max(timeout_s, 1L));
	curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
	// The PS5 has no IPv6 route; don't let an AAAA record fail the connect.
	if (!loopback) curl_easy_setopt(c, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
	curl_easy_setopt(c, CURLOPT_ERRORBUFFER, errbuf);
	curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
	curl_easy_setopt(c, CURLOPT_WRITEDATA, &buffer);
	curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, header_cb);
	curl_easy_setopt(c, CURLOPT_HEADERDATA, &buffer);
	curl_easy_setopt(c, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(std::min<uint64_t>(
	    max_body_bytes, static_cast<uint64_t>(std::numeric_limits<curl_off_t>::max()))));
	curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
	curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
	if (!g_ca_bundle.empty() && file_exists(g_ca_bundle)) curl_easy_setopt(c, CURLOPT_CAINFO, g_ca_bundle.c_str());
	http_setup_handle(c);
	HttpProgress progress{cancel, &routing, loopback};
	if (curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, progress_cb) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_XFERINFODATA, &progress) != CURLE_OK) {
		r.error = "could not configure HTTP cancellation";
		if (hdrs) curl_slist_free_all(hdrs);
		curl_easy_cleanup(c);
		return r;
	}
	if (hdrs) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
	curl_mime* mime = nullptr;
	if (fields) {
		mime = curl_mime_init(c);
		bool ready = mime != nullptr;
		for (const auto& [name, value] : *fields) {
			if (!ready) break;
			auto* part = curl_mime_addpart(mime);
			ready = part && curl_mime_name(part, name.c_str()) == CURLE_OK &&
			        curl_mime_data(part, value.data(), value.size()) == CURLE_OK;
		}
		if (!ready || curl_easy_setopt(c, CURLOPT_MIMEPOST, mime) != CURLE_OK) {
			r.error = "could not configure HTTP form";
			curl_mime_free(mime);
			curl_slist_free_all(hdrs);
			curl_easy_cleanup(c);
			return r;
		}
	}
	if (post_body) {
		curl_easy_setopt(c, CURLOPT_POST, 1L);
		curl_easy_setopt(c, CURLOPT_POSTFIELDS, post_body->c_str());
		curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, long(post_body->size()));
	}

	HttpCurlCallbacks callbacks;
	callbacks.header = header_cb;
	callbacks.header_data = &buffer;
	callbacks.write = write_cb;
	callbacks.write_data = &buffer;
	callbacks.progress = [&](int64_t dt, int64_t dn, int64_t ut, int64_t un) {
		return progress_cb(&progress, dt, dn, ut, un);
	};
	callbacks.on_hop = [&](bool local) { buffer.loopback = progress.loopback = local; };
	callbacks.follow_redirects = follow_redirects;
	CURLcode rc = static_cast<CURLcode>(http_curl_perform(c, routing, url, hdrs, callbacks,
	                                                     std::max(timeout_s, 1L), std::max(timeout_s, 1L),
	                                                     post_body != nullptr || fields != nullptr));
	if (!routing.valid(buffer.loopback)) { r.body.clear(); r.error = "VPN routing unavailable"; }
	if (rc != CURLE_OK) {
		// Curl's verbose error can echo a URL containing private configuration.
		r.error = http_error_text(c, rc);
		if (buffer.body_limit_hit || rc == CURLE_FILESIZE_EXCEEDED) r.error = "HTTP response exceeds size limit";
		else if (buffer.header_limit_hit) r.error = "HTTP response headers exceed size limit";
		else if (buffer.allocation_failed) r.error = "not enough memory for HTTP response";
		if (cancel && cancel->load()) r.error = "cancelled";
		char* ip = nullptr;
		curl_easy_getinfo(c, CURLINFO_PRIMARY_IP, &ip);
		dlog("http: %s %s -> %s (ip %s)", post_body || fields ? "POST" : "GET", http_log_target(url).c_str(), r.error.c_str(),
		     ip && *ip ? ip : "none");
	}
	curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &r.status);
	char* ct = nullptr;
	if (curl_easy_getinfo(c, CURLINFO_CONTENT_TYPE, &ct) == CURLE_OK && ct) r.content_type = ct;
	if (hdrs) curl_slist_free_all(hdrs);
	curl_easy_cleanup(c);
	curl_mime_free(mime);
	return r;
}

HttpResponse http_get(const std::string& url, long timeout_s, const std::atomic<bool>* cancel,
                      const std::vector<std::string>& headers, size_t max_body_bytes) {
	return perform(url, nullptr, timeout_s, cancel, headers, max_body_bytes);
}

HttpResponse http_get_no_redirect(const std::string& url, long timeout_s,
                                 const std::vector<std::string>& headers, size_t max_body_bytes,
                                 const std::atomic<bool>* cancel) {
	return perform(url, nullptr, timeout_s, cancel, headers, max_body_bytes, false);
}

HttpResponse http_post_json(const std::string& url, const std::string& body, long timeout_s,
                            const std::atomic<bool>* cancel, size_t max_body_bytes) {
	return perform(url, &body, timeout_s, cancel, {}, max_body_bytes);
}

HttpResponse http_post_json_no_redirect(const std::string& url, const std::string& body,
                                       long timeout_s, size_t max_body_bytes) {
	return perform(url, &body, timeout_s, nullptr, {}, max_body_bytes, false);
}

HttpResponse http_post_form(const std::string& url, const std::vector<std::string>& headers,
                            const std::vector<std::pair<std::string, std::string>>& fields,
                            long timeout_s, const std::atomic<bool>* cancel, size_t max_body_bytes) {
	return perform(url, nullptr, timeout_s, cancel, headers, max_body_bytes, false, &fields);
}

namespace {
struct DownloadSink {
	const std::function<bool(const char*, size_t)>* sink;
	uint64_t received = 0, limit = 0;
	CURL* handle = nullptr;
	bool over = false, refused = false;
};

size_t download_write(char* data, size_t size, size_t count, void* opaque) {
	auto& state = *static_cast<DownloadSink*>(opaque);
	if (size && count > SIZE_MAX / size) return 0;
	const size_t bytes = size * count;
	long status = 0;
	// Only the final answer's body is passed on; an error page is not the file.
	if (curl_easy_getinfo(state.handle, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK || status != 200) {
		state.refused = true;
		return 0;
	}
	if (state.received + bytes > state.limit) { state.over = true; return 0; }
	state.received += bytes;
	try { return (*state.sink)(data, bytes) ? bytes : 0; } catch (...) { return 0; }
}
}  // namespace

HttpResponse http_download(const std::string& url, const std::function<bool(const char*, size_t)>& sink,
                           uint64_t max_bytes, const std::atomic<bool>* cancel) {
	HttpResponse r;
	HttpRouting routing;
	if (url.compare(0, 8, "https://") != 0 || !routing.valid()) {
		r.error = url.compare(0, 8, "https://") ? "HTTPS required" : "VPN routing unavailable";
		return r;
	}
	const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
	auto* c = handle.get();
	if (!c || curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 15L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_USERAGENT, kUserAgent) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_LOW_SPEED_LIMIT, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, 60L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
	    (!g_ca_bundle.empty() && file_exists(g_ca_bundle) &&
	     curl_easy_setopt(c, CURLOPT_CAINFO, g_ca_bundle.c_str()) != CURLE_OK)) {
		r.error = "could not configure the download";
		return r;
	}
	http_setup_handle(c);
	DownloadSink state{&sink, 0, max_bytes, c};
	HttpCurlCallbacks callbacks;
	callbacks.write = download_write;
	callbacks.write_data = &state;
	callbacks.progress = [&](int64_t, int64_t, int64_t, int64_t) { return cancel && cancel->load() ? 1 : 0; };
	callbacks.reject_loopback_redirect = true;
	const auto rc = static_cast<CURLcode>(http_curl_perform(c, routing, url, nullptr, callbacks, 30, 0));
	curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &r.status);
	if (rc != CURLE_OK) {
		r.error = cancel && cancel->load() ? "cancelled"
		        : state.over ? "HTTP response exceeds size limit"
		        : state.refused ? "HTTP " + std::to_string(r.status)
		        : http_error_text(c, rc);
		dlog("http: download %s -> %s", http_log_target(url).c_str(), r.error.c_str());
	}
	if (!routing.valid()) r.error = "VPN routing unavailable";
	return r;
}

std::string opensubtitles_hash(const std::string& first, const std::string& last, uint64_t file_size) {
	constexpr size_t block_bytes = 65536;
	if (first.size() != block_bytes || last.size() != block_bytes || file_size < 2 * block_bytes) return "";
	uint64_t hash = file_size;
	for (const auto* block : {&first, &last}) {
		for (size_t i = 0; i < block_bytes; i += 8) {
			uint64_t word = 0;
			for (size_t byte = 0; byte < 8; ++byte)
				word |= static_cast<uint64_t>(static_cast<unsigned char>((*block)[i + byte])) << (8 * byte);
			hash += word; // specified modulo-2^64 addition
		}
	}
	static const char* hex = "0123456789abcdef";
	std::string result(16, '0');
	for (int i = 15; i >= 0; --i) { result[static_cast<size_t>(i)] = hex[hash & 15]; hash >>= 4; }
	return result;
}

static bool range_numbers(const std::string& value, uint64_t& first, uint64_t& last, uint64_t& total) {
	if (!starts_with(lower(value), "bytes ")) return false;
	const auto dash = value.find('-', 6), slash = value.find('/', 6);
	if (dash == std::string::npos || slash == std::string::npos || dash >= slash) return false;
	auto number = [](const std::string& text, uint64_t& result) {
		if (text.empty()) return false;
		result = 0;
		for (char c : text) {
			if (c < '0' || c > '9' || result > (std::numeric_limits<uint64_t>::max() - (c - '0')) / 10) return false;
			result = result * 10 + (c - '0');
		}
		return true;
	};
	return number(value.substr(6, dash - 6), first) && number(value.substr(dash + 1, slash - dash - 1), last) &&
	       number(value.substr(slash + 1), total) && first <= last && last < total;
}

bool http_opensubtitles_hash(const std::string& url, const std::vector<std::string>& headers,
                            std::string& hash, uint64_t& file_size, std::string& error,
                            const std::atomic<bool>* cancel, long timeout_s) {
	hash.clear();
	file_size = 0;
	error.clear();
	std::vector<std::string> range_headers;
	for (const auto& header : headers) {
		const auto name = lower(trim(header.substr(0, header.find(':'))));
		if (name != "range" && name != "accept-encoding" && name != "if-range") range_headers.push_back(header);
	}
	range_headers.push_back("Accept-Encoding: identity");
	range_headers.push_back("Range: bytes=0-65535");
	const auto head = http_get(url, timeout_s, cancel, range_headers, 65536);
	uint64_t first = 0, last = 0, total = 0;
	if (!head.ok() || head.status != 206 || head.body.size() != 65536 ||
	    (!head.content_encoding.empty() && head.content_encoding != "identity") ||
	    !range_numbers(head.content_range, first, last, total) || first != 0 || last != 65535 || total < 131072) {
		error = head.ok() ? "source does not provide exact byte ranges for subtitle matching" : head.describe();
		return false;
	}
	file_size = total;
	range_headers.back() = "Range: bytes=" + std::to_string(total - 65536) + "-" + std::to_string(total - 1);
	// A changing representation must not mix the head of one file and tail
	// of another. Weak ETags cannot be used for If-Range.
	if (!head.etag.empty() && head.etag.front() == '"') range_headers.push_back("If-Range: " + head.etag);
	const auto tail = http_get(url, timeout_s, cancel, range_headers, 65536);
	uint64_t tail_total = 0;
	if (!tail.ok() || tail.status != 206 || tail.body.size() != 65536 ||
	    (!tail.content_encoding.empty() && tail.content_encoding != "identity") ||
	    !range_numbers(tail.content_range, first, last, tail_total) || tail_total != total ||
	    first != total - 65536 || last != total - 1 ||
	    (!head.etag.empty() && !tail.etag.empty() && head.etag != tail.etag)) {
		error = tail.ok() ? "source byte ranges changed during subtitle matching" : tail.describe();
		return false;
	}
	hash = opensubtitles_hash(head.body, tail.body, total);
	return !hash.empty();
}
