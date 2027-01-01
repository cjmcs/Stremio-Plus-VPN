#include "vpn_config.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace vpn_config {
namespace {

struct Prefix {
	bool v4 = false;
	std::array<unsigned char, 16> bytes{};
	int bits = 0;

	bool operator<(const Prefix& other) const {
		if (v4 != other.v4) return v4 < other.v4;
		if (bits != other.bits) return bits < other.bits;
		return bytes < other.bytes;
	}
	int width() const { return v4 ? 32 : 128; }
	void mask() {
		for (int bit = bits; bit < width(); ++bit) bytes[size_t(bit / 8)] &= uint8_t(~(0x80u >> (bit % 8)));
	}
};

struct Address {
	bool v4 = false;
	std::array<unsigned char, 16> bytes{};
};

std::string trim(const std::string& value) {
	size_t begin = 0, end = value.size();
	while (begin < end && std::isspace(static_cast<unsigned char>(value[begin]))) ++begin;
	while (end > begin && std::isspace(static_cast<unsigned char>(value[end - 1]))) --end;
	return value.substr(begin, end - begin);
}

std::string lower(std::string value) {
	for (char& c : value) c = char(std::tolower(static_cast<unsigned char>(c)));
	return value;
}

std::vector<std::string> split_list(const std::string& value) {
	std::vector<std::string> fields;
	size_t begin = 0;
	while (true) {
		const size_t comma = value.find(',', begin);
		fields.push_back(trim(value.substr(begin, comma == std::string::npos ? std::string::npos : comma - begin)));
		if (comma == std::string::npos) break;
		begin = comma + 1;
	}
	return fields;
}

// Go's netip.ParseAddr: dotted quad without leading zeros, or IPv6.
bool parse_address(const std::string& text, Address& out, bool allow_zone = false) {
	if (text.empty() || text.size() > 64) return false;
	if (text.find(':') == std::string::npos) {
		in_addr v4{};
		if (inet_pton(AF_INET, text.c_str(), &v4) != 1) return false;
		out.v4 = true;
		out.bytes.fill(0);
		std::memcpy(out.bytes.data(), &v4, 4);
		return true;
	}
	std::string host = text;
	const size_t zone = host.find('%');
	if (zone != std::string::npos) {
		if (!allow_zone || zone + 1 == host.size()) return false;
		host.resize(zone);
	}
	in6_addr v6{};
	if (inet_pton(AF_INET6, host.c_str(), &v6) != 1) return false;
	out.v4 = false;
	std::memcpy(out.bytes.data(), &v6, 16);
	return true;
}

bool parse_decimal(const std::string& text, long minimum, long maximum, long& out, bool allow_sign) {
	if (text.empty() || text.size() > 12) return false;
	size_t i = 0;
	if (allow_sign && (text[0] == '+' || text[0] == '-')) i = 1;
	if (i == text.size()) return false;
	for (size_t j = i; j < text.size(); ++j)
		if (!std::isdigit(static_cast<unsigned char>(text[j]))) return false;
	errno = 0;
	const long value = std::strtol(text.c_str(), nullptr, 10);
	if (errno || value < minimum || value > maximum) return false;
	out = value;
	return true;
}

// Go's netip.ParsePrefix: address "/" bits, no zone, no leading zeros.
bool parse_prefix(const std::string& text, Prefix& out) {
	const size_t slash = text.rfind('/');
	if (slash == std::string::npos || text.find('%') != std::string::npos) return false;
	Address address;
	if (!parse_address(text.substr(0, slash), address)) return false;
	const std::string bits = text.substr(slash + 1);
	long value = 0;
	if (bits.size() > 1 && bits[0] == '0') return false;
	if (!parse_decimal(bits, 0, address.v4 ? 32 : 128, value, false)) return false;
	out.v4 = address.v4;
	out.bytes = address.bytes;
	out.bits = int(value);
	return true;
}

bool parse_prefixes(const std::string& value, std::vector<Prefix>& out) {
	out.clear();
	for (const auto& field : split_list(value)) {
		Prefix prefix;
		if (!parse_prefix(field, prefix)) return false;
		out.push_back(prefix);
		if (out.size() > 64) return false;
	}
	return !out.empty();
}

bool valid_key(const std::string& value) {
	if (value.size() != 44 || value[43] != '=') return false;
	return std::all_of(value.begin(), value.begin() + 43, [](unsigned char c) {
		return std::isalnum(c) || c == '+' || c == '/';
	});
}

bool is_loopback(const Address& a) {
	if (a.v4) return a.bytes[0] == 127;
	static const std::array<unsigned char, 16> one{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
	return a.bytes == one;
}

bool is_global_unicast(Address a) {
	static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
	if (!a.v4 && std::memcmp(a.bytes.data(), mapped, 12) == 0) {
		std::memmove(a.bytes.data(), a.bytes.data() + 12, 4);
		std::fill(a.bytes.begin() + 4, a.bytes.end(), 0);
		a.v4 = true;
	}
	if (is_loopback(a)) return false;
	if (a.v4) {
		const uint32_t v = (uint32_t(a.bytes[0]) << 24) | (uint32_t(a.bytes[1]) << 16) |
		                   (uint32_t(a.bytes[2]) << 8) | a.bytes[3];
		return v != 0 && v != 0xffffffffu && (v >> 28) != 0xe && (v >> 16) != 0xa9fe;
	}
	static const std::array<unsigned char, 16> zero{};
	return a.bytes != zero && a.bytes[0] != 0xff && !(a.bytes[0] == 0xfe && (a.bytes[1] & 0xc0) == 0x80);
}

// Go's netip.ParseAddrPort: "a.b.c.d:port" or "[v6]:port".
bool parse_endpoint(const std::string& value, Address& address, long& port) {
	std::string host, port_text;
	if (!value.empty() && value[0] == '[') {
		const size_t close = value.find(']');
		if (close == std::string::npos || close + 1 >= value.size() || value[close + 1] != ':') return false;
		host = value.substr(1, close - 1);
		port_text = value.substr(close + 2);
		if (host.find(':') == std::string::npos) return false;
	} else {
		const size_t colon = value.rfind(':');
		if (colon == std::string::npos) return false;
		host = value.substr(0, colon);
		port_text = value.substr(colon + 1);
		if (host.find(':') != std::string::npos) return false;
	}
	if (port_text.empty()) return false;
	return parse_address(host, address, !host.empty() && value[0] == '[') &&
	       parse_decimal(port_text, 0, 65535, port, false);
}

// True when the prefixes together cover the whole IPv4 (or IPv6) space:
// distinct covered siblings cover their parent, as in the sidecar.
void full_routes(const std::vector<Prefix>& prefixes, bool& v4, bool& v6) {
	v4 = v6 = false;
	std::set<Prefix> covered;
	std::set<Prefix> one_child;
	for (Prefix prefix : prefixes) {
		prefix.mask();
		while (!covered.count(prefix)) {
			covered.insert(prefix);
			if (prefix.bits == 0) {
				(prefix.v4 ? v4 : v6) = true;
				break;
			}
			prefix.bits -= 1;
			prefix.mask();
			if (!one_child.count(prefix)) {
				one_child.insert(prefix);
				break;
			}
		}
	}
}

std::string line_error(int line, const std::string& message) {
	return "Line " + std::to_string(line) + ": " + message;
}

std::string format_address(const Address& address) {
	char text[INET6_ADDRSTRLEN] = {};
	inet_ntop(address.v4 ? AF_INET : AF_INET6, address.bytes.data(), text, sizeof(text));
	return text;
}

bool read_small_file(int fd, std::string& out) {
	struct stat info{};
	if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0 ||
	    info.st_size > off_t(kMaxConfigSize)) return false;
	out.assign(size_t(info.st_size), '\0');
	size_t have = 0;
	while (have < out.size()) {
		const ssize_t count = ::read(fd, &out[have], out.size() - have);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) break;
		have += size_t(count);
	}
	char extra;
	if (have != out.size() || ::read(fd, &extra, 1) != 0) {
		std::fill(out.begin(), out.end(), '\0');
		out.clear();
		return false;
	}
	return true;
}

void wipe(std::string& value) {
	std::fill(value.begin(), value.end(), '\0');
	value.clear();
}

bool ends_with_conf(const std::string& name) {
	return name.size() > 5 && lower(name.substr(name.size() - 5)) == ".conf";
}

}  // namespace

Summary validate(const std::string& text) {
	Summary result;
	if (text.empty() || text.size() > kMaxConfigSize) {
		result.error = "The file is empty or larger than 64 KiB.";
		return result;
	}
	if (text.find('\0') != std::string::npos) {
		result.error = "The file is not a text WireGuard configuration.";
		return result;
	}
	std::string section;
	bool interface_seen = false, peer_seen = false;
	bool private_set = false, public_set = false;
	std::vector<Prefix> addresses, allowed;
	std::vector<Address> dns;
	Address endpoint;
	bool endpoint_set = false;
	long endpoint_port = 0;
	int line_number = 0;
	size_t begin = 0;
	while (begin <= text.size()) {
		const size_t newline = text.find('\n', begin);
		const std::string line = trim(text.substr(begin, newline == std::string::npos ? std::string::npos : newline - begin));
		begin = newline == std::string::npos ? text.size() + 1 : newline + 1;
		++line_number;
		if (line.empty() || line[0] == '#' || line[0] == ';') continue;
		if (line.front() == '[' && line.back() == ']') {
			section = lower(trim(line.substr(1, line.size() - 2)));
			if (section == "interface") {
				if (interface_seen) { result.error = line_error(line_number, "only one [Interface] section is supported."); return result; }
				interface_seen = true;
			} else if (section == "peer") {
				if (peer_seen) { result.error = line_error(line_number, "exactly one [Peer] section is supported."); return result; }
				peer_seen = true;
			} else {
				result.error = line_error(line_number, "unsupported section.");
				return result;
			}
			continue;
		}
		const size_t equals = line.find('=');
		if (equals == std::string::npos || section.empty()) {
			result.error = line_error(line_number, "malformed setting.");
			return result;
		}
		const std::string key = lower(trim(line.substr(0, equals)));
		const std::string value = trim(line.substr(equals + 1));
		if (value.empty()) {
			result.error = line_error(line_number, "empty setting.");
			return result;
		}
		std::string problem;
		long number = 0;
		if (section == "interface") {
			if (key == "privatekey") {
				private_set = valid_key(value);
				if (!private_set) problem = "PrivateKey is not a valid WireGuard key.";
			} else if (key == "address") {
				if (!parse_prefixes(value, addresses)) problem = "Address must list IP/prefix entries.";
			} else if (key == "dns") {
				dns.clear();
				for (const auto& field : split_list(value)) {
					Address address;
					if (!parse_address(field, address, true)) { problem = "DNS must list numeric IP addresses."; break; }
					dns.push_back(address);
					if (dns.size() > 4) { problem = "At most four DNS servers are supported."; break; }
				}
			} else if (key == "mtu") {
				if (!parse_decimal(value, 576, 9000, number, true)) problem = "MTU must be between 576 and 9000.";
			} else if (key != "listenport" && key != "table" && key != "saveconfig") {
				problem = "unsupported [Interface] setting (scripts and host routing options are not allowed).";
			}
		} else {
			if (key == "publickey") {
				public_set = valid_key(value);
				if (!public_set) problem = "PublicKey is not a valid WireGuard key.";
			} else if (key == "presharedkey") {
				result.preshared_key = valid_key(value);
				if (!result.preshared_key) problem = "PresharedKey is not a valid WireGuard key.";
			} else if (key == "endpoint") {
				if (!parse_endpoint(value, endpoint, endpoint_port)) {
					const bool hostname = value.find('[') != 0 &&
					    std::count(value.begin(), value.end(), ':') == 1;
					problem = hostname ? "Endpoint must be a numeric IP address; resolve the hostname first."
					                   : "Endpoint is not a valid address and port.";
				} else if (endpoint_port == 0 || !(is_global_unicast(endpoint) || is_loopback(endpoint))) {
					problem = "Endpoint is not a usable unicast address and port.";
				} else {
					endpoint_set = true;
				}
			} else if (key == "allowedips") {
				if (!parse_prefixes(value, allowed)) problem = "AllowedIPs must list IP/prefix entries.";
			} else if (key == "persistentkeepalive") {
				if (!parse_decimal(value, 0, 65535, number, true)) problem = "PersistentKeepalive must be between 0 and 65535.";
			} else {
				problem = "unsupported [Peer] setting.";
			}
		}
		if (!problem.empty()) {
			result.error = line_error(line_number, problem);
			return result;
		}
	}
	if (!private_set || addresses.empty() || !public_set || !endpoint_set || allowed.empty()) {
		result.error = "The configuration is missing PrivateKey, Address, PublicKey, Endpoint or AllowedIPs.";
		return result;
	}
	if (dns.empty()) {
		result.error = "The configuration must include at least one numeric DNS server.";
		return result;
	}
	bool v4_route = false, v6_route = false;
	full_routes(allowed, v4_route, v6_route);
	bool v4_address = false, v6_address = false;
	for (const auto& prefix : addresses) (prefix.v4 ? v4_address : v6_address) = true;
	const bool v4_dns = std::any_of(dns.begin(), dns.end(), [](const Address& a) { return a.v4; });
	const bool v6_dns = std::any_of(dns.begin(), dns.end(), [](const Address& a) { return !a.v4; });
	if (!v4_route) {
		result.error = "AllowedIPs must route all IPv4 traffic through the VPN (for example 0.0.0.0/0). Split tunnels are not supported.";
		return result;
	}
	if (!v4_address || !v4_dns) {
		result.error = "An IPv4 Address and an IPv4 DNS server are required.";
		return result;
	}
	if ((v6_address || v6_dns) && !v6_route) {
		result.error = "IPv6 Address or DNS entries need AllowedIPs to route all IPv6 traffic (::/0).";
		return result;
	}
	result.valid = true;
	result.ipv6 = v6_address;
	result.dns_servers = int(dns.size());
	result.endpoint = endpoint.v4 ? format_address(endpoint) + ":" + std::to_string(endpoint_port)
	                              : "[" + format_address(endpoint) + "]:" + std::to_string(endpoint_port);
	for (const auto& prefix : addresses) {
		if (!prefix.v4) continue;
		Address a;
		a.v4 = true;
		a.bytes = prefix.bytes;
		result.address = format_address(a);
		break;
	}
	return result;
}

Summary inspect(const std::string& path) {
	Summary result;
	const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		result.error = errno == ENOENT ? "No WireGuard configuration is installed."
		                               : "The WireGuard configuration cannot be opened.";
		return result;
	}
	struct stat info{};
	if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || (info.st_mode & 077) != 0) {
		::close(fd);
		result.error = "The installed configuration must be a private file. Import it again.";
		return result;
	}
	std::string text;
	const bool read = read_small_file(fd, text);
	::close(fd);
	if (!read) {
		result.error = "The installed configuration is empty, unreadable or larger than 64 KiB.";
		return result;
	}
	result = validate(text);
	wipe(text);
	return result;
}

std::vector<std::string> import_directories(const std::string& data_dir) {
	std::vector<std::string> directories;
#ifdef PLATFORM_PS5
	for (int i = 0; i < 8; ++i) directories.push_back("/mnt/usb" + std::to_string(i));
#endif
	if (!data_dir.empty()) directories.push_back(data_dir + "/import");
	return directories;
}

std::vector<std::string> find_candidates(const std::vector<std::string>& directories) {
	std::vector<std::string> found;
	for (const auto& directory : directories) {
		DIR* handle = ::opendir(directory.c_str());
		if (!handle) continue;
		while (dirent* entry = ::readdir(handle)) {
			const std::string name = entry->d_name;
			if (name.empty() || name[0] == '.' || !ends_with_conf(name) || name == "wg-sidecar.conf") continue;
			const std::string path = directory + "/" + name;
			struct stat info{};
			if (::lstat(path.c_str(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0 ||
			    info.st_size > off_t(kMaxConfigSize)) continue;
			found.push_back(path);
		}
		::closedir(handle);
	}
	std::sort(found.begin(), found.end());
	if (found.size() > 32) found.resize(32);
	return found;
}

bool import_file(const std::string& source, const std::string& destination, Summary* summary) {
	Summary local;
	Summary& result = summary ? *summary : local;
	result = Summary{};
	const int input = ::open(source.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
	if (input < 0) {
		result.error = "The selected file cannot be opened.";
		return false;
	}
	std::string text;
	const bool read = read_small_file(input, text);
	::close(input);
	if (!read) {
		result.error = "The selected file is empty, unreadable or larger than 64 KiB.";
		return false;
	}
	result = validate(text);
	if (!result.valid) {
		wipe(text);
		return false;
	}
	const size_t slash = destination.rfind('/');
	const std::string directory = slash == std::string::npos ? "." : destination.substr(0, slash ? slash : 1);
	const std::string temporary = destination + ".import." + std::to_string(static_cast<long long>(::getpid()));
	(void)::unlink(temporary.c_str());
	const int output = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	bool ok = output >= 0;
	if (ok) ok = ::fchmod(output, 0600) == 0;
	for (size_t offset = 0; ok && offset < text.size();) {
		const ssize_t count = ::write(output, text.data() + offset, text.size() - offset);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) ok = false;
		else offset += size_t(count);
	}
	wipe(text);
	if (output >= 0) {
		ok = ::fsync(output) == 0 && ok;
		ok = ::close(output) == 0 && ok;
	}
	if (ok) ok = ::rename(temporary.c_str(), destination.c_str()) == 0;
	if (!ok) {
		(void)::unlink(temporary.c_str());
		result.valid = false;
		result.error = "The configuration could not be saved. The previous configuration was kept.";
		return false;
	}
	const int parent = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (parent >= 0) {
		(void)::fsync(parent);
		::close(parent);
	}
	return true;
}

bool remove(const std::string& path, std::string* error) {
	if (::unlink(path.c_str()) == 0 || errno == ENOENT) return true;
	if (error) *error = "The WireGuard configuration could not be removed.";
	return false;
}

}  // namespace vpn_config
