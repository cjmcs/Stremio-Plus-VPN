// Adapted from Sp9nky v1.6.3's GPL-3.0 Usenet support.
#include "nntp.h"

#include <curl/curl.h>
#include <poll.h>

#include <cerrno>
#include <charconv>
#include <chrono>
#include <string_view>
#include <utility>

namespace usenet {
namespace {
constexpr double kTimeout = 25;
constexpr size_t kMaxArticle = 8u << 20;
constexpr size_t kMaxReply = 8192;

double now() {
	return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

bool decimal(std::string_view value, int limit, int& out) {
	auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), out);
	return error == std::errc{} && end == value.data() + value.size() && out > 0 && out <= limit;
}

int hex(char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

bool auth_value(std::string_view text, std::string& decoded) {
	if (text.size() > 3 * 480) return false;
	for (size_t i = 0; i < text.size(); ++i) {
		unsigned char c = text[i];
		if (c == '%') {
			if (text.size() - i < 3) return false;
			const int a = hex(text[i + 1]), b = hex(text[i + 2]);
			if (a < 0 || b < 0) return false;
			c = a * 16 + b;
			i += 2;
		}
		if (c < 0x20 || c == 0x7f || decoded.size() == 480) return false;
		decoded += char(c);
	}
	return true;
}

bool host_char(char c) {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '-';
}

bool valid_host(std::string_view host) {
	if (host.empty() || host.size() > 253) return false;
	while (!host.empty()) {
		const size_t dot = host.find('.');
		const auto label = host.substr(0, dot);
		if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
		for (const char c : label) if (!host_char(c)) return false;
		if (dot == std::string_view::npos) return true;
		host.remove_prefix(dot + 1);
	}
	return false;
}

bool valid_auth(const std::string& value) {
	if (value.size() > 480) return false;
	for (const unsigned char c : value) if (c < 0x20 || c == 0x7f) return false;
	return true;
}

bool valid_id(const std::string& id) {
	if (id.empty() || id.size() > 500) return false;
	for (const unsigned char c : id)
		if (c <= ' ' || c >= 0x7f || c == '<' || c == '>') return false;
	return true;
}

bool missing(int code) {
	return code == 430 || code == 423 || code == 420;
}

bool wait_socket(CURL* curl, short events) {
	curl_socket_t socket = CURL_SOCKET_BAD;
	if (curl_easy_getinfo(curl, CURLINFO_ACTIVESOCKET, &socket) != CURLE_OK || socket == CURL_SOCKET_BAD) return false;
	pollfd p{socket, events, 0};
	return poll(&p, 1, 100) >= 0 || errno == EINTR;
}
}  // namespace

bool parse_server(const std::string& url, Server* out) {
	if (!out || url.size() > 3200) return false;
	Server s;
	std::string_view authority = url;
	if (authority.substr(0, 8) == "nntps://") {
		s.tls = true;
		s.port = 563;
		authority.remove_prefix(8);
	} else if (authority.substr(0, 7) == "nntp://") {
		authority.remove_prefix(7);
	} else return false;
	const size_t slash = authority.find('/');
	if (slash != std::string_view::npos) {
		if (slash + 1 < authority.size() && !decimal(authority.substr(slash + 1), 65535, s.connections)) return false;
		authority = authority.substr(0, slash);
	}
	const size_t at = authority.find('@');
	if (at != std::string_view::npos) {
		const auto auth = authority.substr(0, at);
		const size_t colon = auth.find(':');
		if (!auth_value(auth.substr(0, colon), s.user) || s.user.empty() ||
		    (colon != std::string_view::npos && !auth_value(auth.substr(colon + 1), s.pass))) return false;
		authority.remove_prefix(at + 1);
	}
	const size_t colon = authority.find(':');
	if (colon != std::string_view::npos && !decimal(authority.substr(colon + 1), 65535, s.port)) return false;
	s.host = authority.substr(0, colon);
	if (!valid_host(s.host)) return false;
	*out = std::move(s);
	return true;
}

Connection::Connection(const Server& server, const HttpRouting& routing, std::function<bool()> stop)
	: server_(server), routing_(routing), stop_(std::move(stop)) {}

Connection::~Connection() { close(); }

void Connection::close() {
	if (curl_) curl_easy_cleanup(static_cast<CURL*>(curl_));
	curl_ = nullptr;
	in_.clear();
}

bool Connection::stopping() const {
	return (stop_ && stop_()) || !routing_.vpn || !routing_.valid();
}

Nntp Connection::fail(const char* why, Nntp outcome) {
	close();
	error_ = why;
	return outcome;
}

Nntp Connection::interrupted() {
	if (stop_ && stop_()) return fail("Cancelled.", Nntp::Stopped);
	return fail("Usenet requires a connected VPN. Reopen playback after reconnecting.", Nntp::Stopped);
}

Nntp Connection::open() {
	close();
	error_.clear();
	if (stopping()) return interrupted();
	if (!valid_host(server_.host) || server_.port < 1 || server_.port > 65535 ||
	    !valid_auth(server_.user) || !valid_auth(server_.pass))
		return fail("Invalid Usenet provider configuration.");
	const std::string url = std::string(server_.tls ? "https://" : "http://") + server_.host + ":" +
	                        std::to_string(server_.port);
	if (!http_valid_url(url) || http_local_redirect_target(url)) return fail("Invalid Usenet provider address.");
	auto* c = curl_easy_init();
	if (!c) return fail("Could not initialize the Usenet connection.");
	curl_ = c;
	const auto progress = +[](void* self, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
		return static_cast<Connection*>(self)->stopping() ? 1 : 0;
	};
	// CONNECT_ONLY establishes SOCKS, and optionally TLS with SNI and normal
	// certificate checks, without sending an HTTP request or following redirects.
	if (curl_easy_setopt(c, CURLOPT_URL, url.c_str()) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_CONNECT_ONLY, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_SSL_ENABLE_ALPN, 0L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 15L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_TIMEOUT, 15L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_TCP_NODELAY, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, progress) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_XFERINFODATA, this) != CURLE_OK ||
	    (!http_ca_bundle().empty() && curl_easy_setopt(c, CURLOPT_CAINFO, http_ca_bundle().c_str()) != CURLE_OK))
		return fail("Could not configure the Usenet connection.");
	http_setup_handle(c);
	if (!routing_.setup(c, url) || stopping()) return interrupted();
	const auto result = curl_easy_perform(c);
	if (stopping()) return interrupted();
	if (result != CURLE_OK) {
		if (result == CURLE_PEER_FAILED_VERIFICATION) return fail("The Usenet provider's TLS certificate was not trusted.");
		if (result == CURLE_SSL_CONNECT_ERROR) return fail("TLS negotiation with the Usenet provider failed.");
		return fail("The Usenet provider could not be reached through the VPN.");
	}

	int code = 0;
	std::string text;
	Nntp r = reply(code, text);
	if (r != Nntp::Ok) return r;
	if (code == 400) return fail("The Usenet provider is unavailable or at its connection limit.", Nntp::Busy);
	if (code != 200 && code != 201) return fail("The Usenet provider refused the connection.", Nntp::Refused);
	if (!server_.user.empty()) {
		if ((r = command("AUTHINFO USER " + server_.user, code, text)) != Nntp::Ok) return r;
		if (code == 381 && (r = command("AUTHINFO PASS " + server_.pass, code, text)) != Nntp::Ok) return r;
		if (code != 281) return fail("The Usenet provider refused authentication.", Nntp::Refused);
	}
	return Nntp::Ok;
}

Nntp Connection::send(const std::string& line) {
	if (stopping()) return interrupted();
	if (!curl_) return Nntp::Failed;
	auto* c = static_cast<CURL*>(curl_);
	const std::string out = line + "\r\n";
	const double deadline = now() + kTimeout;
	size_t sent = 0;
	while (sent < out.size()) {
		if (stopping()) return interrupted();
		if (now() >= deadline) return fail("The Usenet provider stopped answering.");
		size_t count = 0;
		const CURLcode rc = curl_easy_send(c, out.data() + sent, out.size() - sent, &count);
		if (rc == CURLE_OK && count) {
			sent += count;
		} else if ((rc != CURLE_OK && rc != CURLE_AGAIN) || !wait_socket(c, POLLOUT)) {
			return fail("The Usenet connection was lost.");
		}
	}
	return Nntp::Ok;
}

Nntp Connection::receive(double deadline) {
	if (!curl_) return Nntp::Failed;
	auto* c = static_cast<CURL*>(curl_);
	char data[16384];
	for (;;) {
		if (stopping()) return interrupted();
		if (now() >= deadline) return fail("The Usenet provider stopped answering.");
		size_t count = 0;
		const auto rc = curl_easy_recv(c, data, sizeof(data), &count);
		if (rc == CURLE_OK && count) {
			in_.append(data, count);
			return Nntp::Ok;
		}
		if (rc != CURLE_AGAIN || !wait_socket(c, POLLIN)) return fail("The Usenet connection was lost.");
	}
}

Nntp Connection::reply(int& code, std::string& text) {
	const double deadline = now() + kTimeout;
	size_t end;
	while ((end = in_.find('\n')) == std::string::npos) {
		if (in_.size() > kMaxReply) return fail("Invalid Usenet provider response.");
		const auto r = receive(deadline);
		if (r != Nntp::Ok) return r;
	}
	if (stopping()) return interrupted();
	if (end > kMaxReply || end < 4 || in_[end - 1] != '\r' ||
	    (end != 4 && in_[3] != ' ') || in_[0] < '1' || in_[0] > '5' ||
	    in_[1] < '0' || in_[1] > '9' || in_[2] < '0' || in_[2] > '9')
		return fail("Invalid Usenet provider response.");
	code = (in_[0] - '0') * 100 + (in_[1] - '0') * 10 + in_[2] - '0';
	text.assign(in_, 0, end - 1);
	in_.erase(0, end + 1);
	return Nntp::Ok;
}

Nntp Connection::command(const std::string& line, int& code, std::string& text) {
	const auto r = send(line);
	return r == Nntp::Ok ? reply(code, text) : r;
}

Nntp Connection::exists(const std::string& id) {
	if (!valid_id(id)) return fail("Invalid Usenet message ID.");
	int code = 0;
	std::string text;
	const auto r = command("STAT <" + id + ">", code, text);
	if (r != Nntp::Ok) return r;
	if (code == 223) return Nntp::Ok;
	if (missing(code)) return Nntp::NotFound;
	return fail("The Usenet provider rejected the article request.");
}

Nntp Connection::body(const std::string& id, std::string* out) {
	if (!out || !valid_id(id)) return fail("Invalid Usenet message ID.");
	out->clear();
	int code = 0;
	std::string text;
	auto r = command("BODY <" + id + ">", code, text);
	if (r != Nntp::Ok) return r;
	if (missing(code)) return Nntp::NotFound;
	if (code != 222) return fail("The Usenet provider rejected the article request.");
	const size_t named = text.find('<');
	if (named != std::string::npos && text.compare(named, id.size() + 2, "<" + id + ">") != 0)
		return fail("The Usenet provider returned a different article.");

	const double deadline = now() + kTimeout;
	size_t from = 0;
	for (;;) {
		if (stopping()) return interrupted();
		const auto term = in_.find("\r\n.\r\n", from);
		const size_t end = in_.compare(0, 3, ".\r\n") == 0 ? 0 :
		                   term == std::string::npos ? term : term + 2;
		if (end != std::string::npos && end <= kMaxArticle) {
			out->assign(in_, 0, end);
			in_.erase(0, end + 3);
			return Nntp::Ok;
		}
		if (in_.size() > kMaxArticle + 2) return fail("The Usenet article exceeds the size limit.");
		from = in_.size() > 4 ? in_.size() - 4 : 0;
		if ((r = receive(deadline)) != Nntp::Ok) return r;
	}
}
}  // namespace usenet
