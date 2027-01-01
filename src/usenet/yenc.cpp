// Adapted from the Sp9nky v1.6.3 Usenet yEnc decoder (GPL-3.0).
#include "yenc.h"
#include "nzb.h"

#include <array>
#include <charconv>
#include <utility>

namespace usenet {
namespace {
constexpr size_t kMaxLine = 2048;

constexpr auto crc_table() {
	std::array<uint32_t, 256> table{};
	for (uint32_t i = 0; i < table.size(); ++i) {
		uint32_t c = i;
		for (int k = 0; k < 8; ++k) c = c & 1 ? (c >> 1) ^ 0xedb88320u : c >> 1;
		table[i] = c;
	}
	return table;
}

bool line(std::string_view& wire, std::string_view& result) {
	const auto end = wire.find('\n');
	if (end == std::string_view::npos || end == 0 || end > kMaxLine || wire[end - 1] != '\r') return false;
	result = wire.substr(0, end - 1);
	wire.remove_prefix(end + 1);
	return true;
}

class Fields {
public:
	bool parse(std::string_view text, bool name_tail = false) {
		while (!text.empty()) {
			const auto key_end = text.find('=');
			if (key_end == std::string_view::npos || key_end == 0 || key_end > 16 || size_ == fields_.size()) return false;
			const auto key = text.substr(0, key_end);
			for (const char c : key) if ((c < 'a' || c > 'z') && (c < '0' || c > '9')) return false;
			for (size_t i = 0; i < size_; ++i) if (fields_[i].first == key) return false;
			text.remove_prefix(key_end + 1);
			const size_t end = key == "name" && name_tail ? text.size() : text.find(' ');
			const auto value = text.substr(0, end);
			if (value.empty()) return false;
			fields_[size_++] = {key, value};
			text.remove_prefix(value.size());
			while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
		}
		return true;
	}
	std::string_view get(std::string_view key) const {
		for (size_t i = 0; i < size_; ++i) if (fields_[i].first == key) return fields_[i].second;
		return {};
	}
private:
	std::array<std::pair<std::string_view, std::string_view>, 12> fields_;
	size_t size_ = 0;
};

template <typename Integer>
bool numeral(std::string_view value, Integer& out, int radix = 10) {
	if (value.empty()) return false;
	const auto r = std::from_chars(value.data(), value.data() + value.size(), out, radix);
	return r.ec == std::errc{} && r.ptr == value.data() + value.size();
}

bool bool_part(const Fields& fields, std::string_view key, uint32_t& value) {
	const auto field = fields.get(key);
	return field.empty() || (numeral(field, value) && value && value <= 100000);
}
}  // namespace

bool decode_yenc(std::string_view wire, YencPart& out) {
	out = {};
	if (wire.empty() || wire.size() > kMaxArticleBytes) return false;
	const size_t original_size = wire.size();
	std::string_view raw;
	while (line(wire, raw) && raw.substr(0, 8) != "=ybegin ") {
		if (original_size - wire.size() > 16384) return false;
		raw = {};
	}
	if (raw.substr(0, 8) != "=ybegin ") return false;
	YencPart part;
	Fields start;
	uint32_t width = 0;
	if (!start.parse(raw.substr(8), true) || !numeral(start.get("size"), part.file_size) ||
	    part.file_size == 0 || part.file_size > kMaxReleaseBytes || !numeral(start.get("line"), width) ||
	    width == 0 || width > kMaxLine || !bool_part(start, "part", part.number) ||
	    !bool_part(start, "total", part.total) || (part.total && (!part.number || part.number > part.total))) return false;
	const auto name = start.get("name");
	if (name.empty() || name.size() > 1024) return false;
	for (const unsigned char c : name) if (c < ' ' || c == 127) return false;
	part.name = name;

	uint64_t expected = part.file_size;
	if (part.number) {
		Fields span;
		uint64_t first = 0, last = 0;
		if (!line(wire, raw) || raw.substr(0, 7) != "=ypart " || !span.parse(raw.substr(7)) ||
		    !numeral(span.get("begin"), first) || !numeral(span.get("end"), last) ||
		    first == 0 || first > last || last > part.file_size) return false;
		part.offset = first - 1;
		expected = last - first + 1;
	}
	if (expected > kMaxArticleBytes || expected > wire.size()) return false;
	part.data.reserve(static_cast<size_t>(expected));

	static constexpr auto table = crc_table();
	uint32_t crc = 0xffffffffu;
	while (line(wire, raw)) {
		if (raw.substr(0, 6) == "=yend ") {
			Fields footer;
			uint64_t size = 0;
			uint32_t number = 0, expected_crc = 0;
			if (!footer.parse(raw.substr(6)) || !numeral(footer.get("size"), size) ||
			    size != expected || part.data.size() != expected || !bool_part(footer, "part", number) ||
			    (number && number != part.number)) return false;
			const auto crc_text = footer.get(part.number ? "pcrc32" : "crc32");
			if (crc_text.size() != 8 || !numeral(crc_text, expected_crc, 16) ||
			    expected_crc != (crc ^ 0xffffffffu)) return false;
			for (const char c : wire) if (c != '\r' && c != '\n' && c != '\t' && c != ' ') return false;
			out = std::move(part);
			return true;
		}
		if (!raw.empty() && raw.front() == '.') {
			if (raw.size() < 2 || raw[1] != '.') return false;
			raw.remove_prefix(1);
		}
		if (raw.size() > width + 1) return false;
		for (size_t i = 0; i < raw.size(); ++i) {
			uint8_t c = raw[i];
			if (c == '=') {
				if (++i == raw.size()) return false;
				c = static_cast<uint8_t>(uint8_t(raw[i]) - 64);
			}
			if (raw[i] == '\0' || raw[i] == '\r' || part.data.size() == expected) return false;
			c = static_cast<uint8_t>(c - 42);
			part.data.push_back(c);
			crc = table[(crc ^ c) & 0xff] ^ (crc >> 8);
		}
	}
	return false;
}

}  // namespace usenet
