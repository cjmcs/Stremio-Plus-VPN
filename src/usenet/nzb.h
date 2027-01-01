#pragma once

#include "../http.h"

#include <string_view>

namespace usenet {

inline constexpr size_t kMaxNzbBytes = 8u << 20;
inline constexpr size_t kMaxArticleBytes = 8u << 20;
inline constexpr uint64_t kMaxReleaseBytes = 1ull << 40;

struct NzbSegment {
	uint32_t number;
	uint32_t encoded_bytes;  // Not a decoded offset or decoded size.
	std::string id;
};

struct NzbFile {
	std::string subject;
	std::vector<NzbSegment> segments;  // Sorted, numbered from 1 with no gaps.
};

struct Nzb {
	std::vector<NzbFile> files;
};

// Parses standard, unprefixed NZB XML. It does not load the optional DTD,
// expand custom entities, or support incomplete/gapped segment lists.
bool parse_nzb(std::string_view xml, Nzb& out);

// Fetches a bounded HTTPS NZB over the caller's pinned VPN route. No redirects.
bool fetch_nzb(const std::string& url, const HttpRouting& routing, const std::atomic<bool>* cancel,
               Nzb& out, std::string& error);

}  // namespace usenet
