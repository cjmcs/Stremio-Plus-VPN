#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace usenet {

struct YencPart {
	std::string name;            // Untrusted descriptive metadata; never a path.
	uint64_t file_size = 0;
	uint64_t offset = 0;         // Zero-based, in the decoded file.
	uint32_t number = 0;         // Zero for a single-part article.
	uint32_t total = 0;          // Zero when not advertised.
	std::vector<uint8_t> data;
};

// Decodes an NNTP wire body and requires a matching CRC32 (or pCRC32 for
// multipart). No data is returned for incomplete or inconsistent articles.
bool decode_yenc(std::string_view wire, YencPart& out);

}  // namespace usenet
