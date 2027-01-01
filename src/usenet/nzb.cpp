// Adapted from the Sp9nky v1.6.3 Usenet XML reader (GPL-3.0).
#include "nzb.h"

#include <curl/curl.h>

#include <algorithm>
#include <charconv>
#include <memory>
#include <utility>

namespace usenet {
namespace {
constexpr size_t kMaxFiles = 4096;
constexpr uint32_t kMaxSegments = 100000;
constexpr size_t kMaxText = 8192;
constexpr size_t kMaxAttributes = 16;

bool space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

std::string_view trim(std::string_view value) {
	while (!value.empty() && space(value.front())) value.remove_prefix(1);
	while (!value.empty() && space(value.back())) value.remove_suffix(1);
	return value;
}

bool normal_char(uint32_t c) {
	return c == 9 || c == 10 || c == 13 || (c >= 0x20 && c <= 0xd7ff) ||
	       (c >= 0xe000 && c <= 0xfffd) || (c >= 0x10000 && c <= 0x10ffff);
}

void utf8(std::string& out, uint32_t c) {
	if (c < 0x80) {
		out += char(c);
		return;
	}
	const int n = c < 0x800 ? 1 : c < 0x10000 ? 2 : 3;
	out += char(((0xf0 << (3 - n)) & 0xff) | (c >> (6 * n)));
	for (int i = n - 1; i >= 0; --i) out += char(0x80 | ((c >> (6 * i)) & 63));
}

bool entities(std::string_view value, std::string& out, bool cdata = false) {
	if (value.size() > kMaxText) return false;
	out.clear();
	for (size_t i = 0; i < value.size();) {
		const size_t start = i;
		const unsigned char c = value[i++];
		if (cdata || c != '&') {
			uint32_t code = c;
			if (c >= 0x80) {
				const int extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc2 ? 1 : 0;
				if (!extra || c > 0xf4 || value.size() - i < size_t(extra)) return false;
				code &= 0x7f >> (extra + 1);
				for (int j = 0; j < extra; ++j) {
					const unsigned char next = value[i++];
					if ((next & 0xc0) != 0x80) return false;
					code = (code << 6) | (next & 63);
				}
				if (code < (extra == 1 ? 0x80u : extra == 2 ? 0x800u : 0x10000u)) return false;
			}
			if (!normal_char(code) || (!cdata && code == '<')) return false;
			out.append(value.data() + start, i - start);
			continue;
		}
		const auto rest = value.substr(i, 12);
		const auto end = rest.find(';');
		if (end == std::string_view::npos) return false;
		auto entity = rest.substr(0, end);
		i += end + 1;
		if (entity == "amp") out += '&';
		else if (entity == "lt") out += '<';
		else if (entity == "gt") out += '>';
		else if (entity == "quot") out += '"';
		else if (entity == "apos") out += '\'';
		else if (!entity.empty() && entity.front() == '#') {
			entity.remove_prefix(1);
			int base = 10;
			if (!entity.empty() && entity.front() == 'x') { base = 16; entity.remove_prefix(1); }
			if (entity.empty()) return false;
			uint32_t code = 0;
			const auto result = std::from_chars(entity.data(), entity.data() + entity.size(), code, base);
			if (result.ec != std::errc{} || result.ptr != entity.data() + entity.size() || !normal_char(code)) return false;
			utf8(out, code);
		} else return false;
	}
	return true;
}

using Attributes = std::vector<std::pair<std::string_view, std::string>>;

struct Tag {
	std::string_view name;
	Attributes attrs;
	bool closing = false, empty = false;
	const std::string* get(std::string_view key) const {
		for (const auto& [name, value] : attrs) if (name == key) return &value;
		return nullptr;
	}
};

class Xml {
public:
	explicit Xml(std::string_view xml) : left_(xml) {}
	bool take(std::string_view token) {
		if (left_.substr(0, token.size()) != token) return false;
		left_.remove_prefix(token.size());
		return true;
	}
	bool misc() {
		for (;;) {
			whitespace();
			if (!take("<!--")) return true;
			const auto end = left_.find("--");
			if (end == std::string_view::npos || left_.substr(end, 3) != "-->") return false;
			left_.remove_prefix(end + 3);
		}
	}
	bool declaration() {
		take("\xef\xbb\xbf");
		if (take("<?xml")) {
			Tag t;
			if (!attrs(t, "?>")) return false;
			const auto* version = t.get("version");
			const auto* encoding = t.get("encoding");
			if (!version || *version != "1.0" ||
			    (encoding && *encoding != "UTF-8" && *encoding != "utf-8")) return false;
		}
		if (!misc()) return false;
		if (take("<!DOCTYPE")) {
			if (!whitespace() || name() != "nzb") return false;
			whitespace();
			if (take("PUBLIC")) {
				if (!whitespace() || !literal() || !whitespace() || !literal()) return false;
			} else if (take("SYSTEM")) {
				if (!whitespace() || !literal()) return false;
			}
			whitespace();
			if (!take(">")) return false;
		}
		return misc();
	}
	bool tag(Tag& t) {
		if (!misc() || !take("<")) return false;
		t = {};
		t.closing = take("/");
		t.name = name();
		if (t.name.empty()) return false;
		if (t.closing) { whitespace(); return take(">"); }
		return attrs(t, ">");
	}
	bool text(std::string& out) {
		if (take("<![CDATA[")) {
			const auto end = left_.find("]]>");
			if (end == std::string_view::npos || !entities(left_.substr(0, end), out, true)) return false;
			left_.remove_prefix(end + 3);
			return true;
		}
		const auto end = left_.find('<');
		if (end == std::string_view::npos || left_.substr(0, end).find("]]>") != std::string_view::npos ||
		    !entities(left_.substr(0, end), out)) return false;
		left_.remove_prefix(end);
		return true;
	}
	bool done() { return misc() && left_.empty(); }

private:
	std::string_view left_;
	bool whitespace() {
		const auto before = left_.size();
		while (!left_.empty() && space(left_.front())) left_.remove_prefix(1);
		return before != left_.size();
	}
	std::string_view name() {
		size_t n = 0;
		while (n < left_.size()) {
			const char c = left_[n];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			      c == '_' || c == ':' || (n && ((c >= '0' && c <= '9') || c == '-' || c == '.')))) break;
			if (++n > 64) return {};
		}
		const auto value = left_.substr(0, n);
		left_.remove_prefix(n);
		return value;
	}
	bool literal(std::string_view* out = nullptr) {
		if (left_.empty() || (left_.front() != '\'' && left_.front() != '"')) return false;
		const auto end = left_.find(left_.front(), 1);
		if (end == std::string_view::npos || end > kMaxText) return false;
		if (out) *out = left_.substr(1, end - 1);
		left_.remove_prefix(end + 1);
		return true;
	}
	bool attrs(Tag& t, std::string_view end) {
		for (;;) {
			const bool separated = whitespace();
			if (take(end)) return true;
			if (end == ">" && take("/>")) return t.empty = true;
			if (!separated || t.attrs.size() == kMaxAttributes) return false;
			const auto key = name();
			if (key.empty() || t.get(key)) return false;
			whitespace();
			if (!take("=")) return false;
			whitespace();
			std::string_view raw;
			std::string decoded;
			if (!literal(&raw) || !entities(raw, decoded)) return false;
			t.attrs.emplace_back(key, std::move(decoded));
		}
	}
};

bool number(const std::string* value, uint32_t max, uint32_t& out) {
	if (!value || value->empty()) return false;
	const auto result = std::from_chars(value->data(), value->data() + value->size(), out);
	return result.ec == std::errc{} && result.ptr == value->data() + value->size() && out && out <= max;
}

bool end_tag(const Tag& t, std::string_view name) { return t.closing && t.name == name; }

bool ignored_section(Xml& xml, const Tag& parent, std::string_view child) {
	if (parent.empty) return true;
	Tag t;
	while (xml.tag(t)) {
		if (end_tag(t, parent.name)) return true;
		if (t.closing || t.name != child) return false;
		if (t.empty) continue;
		std::string text;
		if (!xml.text(text) || !xml.tag(t) || !end_tag(t, child)) return false;
	}
	return false;
}

bool segments(Xml& xml, NzbFile& file, size_t& count, uint64_t& bytes) {
	Tag t;
	while (xml.tag(t)) {
		if (end_tag(t, "segments")) {
			auto& list = file.segments;
			std::sort(list.begin(), list.end(), [](const auto& a, const auto& b) { return a.number < b.number; });
			for (size_t i = 0; i < list.size(); ++i) if (list[i].number != i + 1) return false;
			return !list.empty();
		}
		if (t.closing || t.empty || t.name != "segment" || count == kMaxSegments) return false;
		NzbSegment segment{};
		std::string id;
		if (!number(t.get("number"), kMaxSegments, segment.number) ||
		    !number(t.get("bytes"), kMaxArticleBytes, segment.encoded_bytes) ||
		    segment.encoded_bytes > kMaxReleaseBytes - bytes || !xml.text(id) ||
		    !xml.tag(t) || !end_tag(t, "segment")) return false;
		auto message = trim(id);
		if (message.size() >= 2 && message.front() == '<' && message.back() == '>') {
			message.remove_prefix(1);
			message.remove_suffix(1);
		}
		if (message.empty() || message.size() > 500) return false;
		for (const unsigned char c : message) if (c <= ' ' || c >= 127 || c == '<' || c == '>') return false;
		segment.id = message;
		bytes += segment.encoded_bytes;
		++count;
		file.segments.push_back(std::move(segment));
	}
	return false;
}

bool file_node(Xml& xml, const Tag& parent, NzbFile& file, size_t& count, uint64_t& bytes) {
	const auto* subject = parent.get("subject");
	if (!subject || subject->empty() || parent.empty) return false;
	file.subject = *subject;
	Tag t;
	bool saw_groups = false;
	while (xml.tag(t)) {
		if (end_tag(t, "file")) return !file.segments.empty();
		if (t.closing) return false;
		if (t.name == "groups" && !saw_groups && file.segments.empty()) {
			saw_groups = true;
			if (!ignored_section(xml, t, "group")) return false;
		} else if (t.name == "segments" && !t.empty && file.segments.empty()) {
			if (!segments(xml, file, count, bytes)) return false;
		} else return false;
	}
	return false;
}

size_t append_body(char* data, size_t size, size_t count, void* opaque) {
	auto& body = *static_cast<std::string*>(opaque);
	if (size && count > (kMaxNzbBytes - body.size()) / size) return 0;
	const size_t n = size * count;
	try { body.append(data, n); } catch (...) { return 0; }
	return n;
}
}  // namespace

bool parse_nzb(std::string_view input, Nzb& out) {
	out = {};
	if (input.empty() || input.size() > kMaxNzbBytes) return false;
	Nzb parsed;
	Xml xml(input);
	Tag t;
	if (!xml.declaration() || !xml.tag(t) || t.name != "nzb" || t.closing || t.empty) return false;
	if (const auto* ns = t.get("xmlns"); ns && *ns != "http://www.newzbin.com/DTD/2003/nzb") return false;
	bool saw_head = false;
	size_t count = 0;
	uint64_t bytes = 0;
	while (xml.tag(t)) {
		if (end_tag(t, "nzb")) {
			if (parsed.files.empty() || !xml.done()) return false;
			out = std::move(parsed);
			return true;
		}
		if (t.closing) return false;
		if (t.name == "head" && !saw_head && parsed.files.empty()) {
			saw_head = true;
			if (!ignored_section(xml, t, "meta")) return false;
		} else if (t.name == "file" && parsed.files.size() < kMaxFiles) {
			NzbFile file;
			if (!file_node(xml, t, file, count, bytes)) return false;
			parsed.files.push_back(std::move(file));
		} else return false;
	}
	return false;
}

bool fetch_nzb(const std::string& url, const HttpRouting& routing, const std::atomic<bool>* cancel,
               Nzb& out, std::string& error) {
	out = {};
	error.clear();
	const auto cancelled = [&] { return cancel && cancel->load(); };
	const auto route_valid = [&] { return routing.vpn && routing.valid(); };
	if (cancelled()) { error = "Cancelled."; return false; }
	if (!route_valid()) { error = "Usenet requires a connected VPN."; return false; }
	if (url.compare(0, 8, "https://") != 0 || http_local_redirect_target(url)) {
		error = "The Usenet indexer URL must be remote HTTPS."; return false;
	}
	std::string body;
	const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
	auto* c = handle.get();
	if (!c || curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_USERAGENT, kUserAgent) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_ACCEPT_ENCODING, "") != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(kMaxNzbBytes)) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
	    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
	    (!http_ca_bundle().empty() && curl_easy_setopt(c, CURLOPT_CAINFO, http_ca_bundle().c_str()) != CURLE_OK)) {
		error = "Could not initialize the NZB request."; return false;
	}
	http_setup_handle(c);
	HttpCurlCallbacks callbacks;
	callbacks.write = append_body;
	callbacks.write_data = &body;
	callbacks.progress = [&](int64_t, int64_t, int64_t, int64_t) { return cancelled() || !route_valid(); };
	callbacks.follow_redirects = false;
	const auto result = http_curl_perform(c, routing, url, nullptr, callbacks, 30, 30);
	long status = 0;
	if (cancelled()) error = "Cancelled.";
	else if (!route_valid()) error = "VPN routing changed. Reopen the Usenet source.";
	else if (result != CURLE_OK || curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
		error = "The NZB request failed, or the response exceeded the size limit.";
	else if (status >= 300 && status < 400) error = "NZB redirects are not supported.";
	else if (status != 200) error = "The Usenet indexer did not return an NZB.";
	else if (!parse_nzb(body, out)) error = "Invalid or unsupported NZB.";
	if (cancelled()) error = "Cancelled.";
	else if (!route_valid()) error = "VPN routing changed. Reopen the Usenet source.";
	if (!error.empty()) out = {};
	return error.empty();
}

}  // namespace usenet
