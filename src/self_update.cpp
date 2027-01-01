// SPDX-License-Identifier: GPL-3.0-or-later
#include "self_update.h"

#include <zlib.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace self_update {
namespace {

bool is_file(const std::string& path) {
	struct stat st{};
	return ::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool is_dir(const std::string& path) {
	struct stat st{};
	return ::lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

std::vector<std::pair<std::string, bool>> names_in(const std::string& path) {
	std::vector<std::pair<std::string, bool>> names;
	DIR* dir = ::opendir(path.c_str());
	if (!dir) return names;
	while (const dirent* entry = ::readdir(dir)) {
		const std::string name = entry->d_name;
		if (name == "." || name == "..") continue;
		names.emplace_back(name, is_dir(path + "/" + name));
	}
	::closedir(dir);
	return names;
}

// Removes path and everything under it, only inside root; links are removed,
// never followed.
bool remove_tree(const std::string& path, const std::string& root) {
	if (root.empty() || path.size() <= root.size() + 1 || path.compare(0, root.size() + 1, root + "/") != 0 ||
	    path.find("/..") != std::string::npos)
		return false;
	if (!is_dir(path)) return ::unlink(path.c_str()) == 0 || errno == ENOENT;
	bool ok = true;
	for (const auto& [name, folder] : names_in(path)) ok = remove_tree(path + "/" + name, root) && ok;
	return ::rmdir(path.c_str()) == 0 && ok;
}

// The modes the build gives the folder archive: readable data, executable
// program and system module.
void set_modes(const std::string& path, bool top = true) {
	for (const auto& [name, folder] : names_in(path)) {
		const std::string child = path + "/" + name;
		if (folder) {
			::chmod(child.c_str(), 0755);
			set_modes(child, false);
		} else {
			const bool program = (top && name == "eboot.bin") || (name.size() > 4 && name.rfind(".prx") == name.size() - 4);
			::chmod(child.c_str(), program ? 0755 : 0644);
		}
	}
	if (top) ::chmod(path.c_str(), 0755);
}

std::string parent_of(const std::string& path) {
	const auto slash = path.find_last_of('/');
	return slash == std::string::npos || slash == 0 ? std::string("/") : path.substr(0, slash);
}

bool same_file(const std::string& a, const std::string& b) {
	struct stat x{}, y{};
	// A nullfs view (/app0) reports another device number for the same inode.
	return ::stat(a.c_str(), &x) == 0 && ::stat(b.c_str(), &y) == 0 && x.st_ino == y.st_ino &&
	       x.st_size == y.st_size && x.st_mtime == y.st_mtime;
}

uint16_t le16(const uint8_t* p) { return uint16_t(p[0] | p[1] << 8); }
uint32_t le32(const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }

struct Fd {
	int fd = -1;
	explicit Fd(int value) : fd(value) {}
	~Fd() { if (fd >= 0) ::close(fd); }
	Fd(const Fd&) = delete;
	Fd& operator=(const Fd&) = delete;
};

bool read_at(int fd, uint64_t offset, void* out, size_t size) {
	auto* bytes = static_cast<uint8_t*>(out);
	while (size) {
		const ssize_t n = ::pread(fd, bytes, size, off_t(offset));
		if (n <= 0) return false;
		bytes += n; offset += uint64_t(n); size -= size_t(n);
	}
	return true;
}

bool write_all(int fd, const uint8_t* data, size_t size) {
	while (size) {
		const ssize_t n = ::write(fd, data, size);
		if (n <= 0) return false;
		data += n; size -= size_t(n);
	}
	return true;
}

bool safe_name(const std::string& name, const std::string& prefix) {
	if (name.compare(0, prefix.size(), prefix) != 0 || name.size() > 512) return false;
	if (name.find('\\') != name.npos || name.find('\0') != name.npos || name.find("//") != name.npos) return false;
	size_t start = 0;
	while (start <= name.size()) {
		const auto slash = name.find('/', start);
		const auto part = name.substr(start, slash == name.npos ? name.npos : slash - start);
		if (part == "." || part == "..") return false;
		if (slash == name.npos) break;
		start = slash + 1;
	}
	return true;
}

}  // namespace

std::string Target::installed() const {
	return layout == Layout::image ? home + "/PPSA74126.ffpfsc" : home + "/PPSA74126";
}

std::string Target::asset() const { return layout == Layout::image ? "PPSA74126.ffpfsc" : "PPSA74126.zip"; }

Target locate(const std::string& app_dir, const std::string& title, const std::vector<std::string>& given) {
	std::vector<std::string> homes = given;
	if (homes.empty()) {
		homes = {"/data/homebrew", "/mnt/ext0/homebrew", "/mnt/ext1/homebrew"};
		for (int i = 0; i < 8; ++i) homes.push_back("/mnt/usb" + std::to_string(i) + "/homebrew");
	}
	Target found;
	int folders = 0, matches = 0, images = 0;
	std::string image_home;
	for (const auto& home : homes) {
		const bool folder = is_file(home + "/" + title + "/eboot.bin");
		const bool image = is_file(home + "/" + title + ".ffpfsc");
		if (folder && image) {
			found.error = "Two copies are installed in " + home + ". Delete the folder or the .ffpfsc, then try again.";
			return found;
		}
		if (folder) {
			++folders;
			if (same_file(app_dir + "/eboot.bin", home + "/" + title + "/eboot.bin")) {
				++matches;
				found.home = home;
			}
		}
		if (image) { ++images; image_home = home; }
	}
	if (matches == 1) {
		found.layout = Layout::folder;
	} else if (matches == 0 && folders == 0 && images == 1) {
		found.layout = Layout::image;
		found.home = image_home;
	} else {
		found.home.clear();
		found.error = matches > 1 || folders + images > 1
		    ? "More than one copy of Stremio Plus is installed. Keep one, then try again."
		    : "Stremio Plus is not installed in a homebrew folder this update can replace.";
		return found;
	}
	found.work = parent_of(found.home) + "/." + title + "-update";
	return found;
}

std::string unpack_zip(const std::string& zip, const std::string& out_root, const std::string& title,
                       uint64_t max_unpacked) {
	Fd file(::open(zip.c_str(), O_RDONLY));
	struct stat st{};
	if (file.fd < 0 || ::fstat(file.fd, &st) != 0 || st.st_size < 22) return "The downloaded file is not a ZIP.";
	const uint64_t size = uint64_t(st.st_size);
	// End of central directory: the last 22 bytes plus an optional comment.
	const uint64_t tail_size = std::min<uint64_t>(size, 22 + 65535);
	std::vector<uint8_t> tail(tail_size);
	if (!read_at(file.fd, size - tail_size, tail.data(), tail.size())) return "The downloaded ZIP could not be read.";
	size_t eocd = tail.size();
	for (size_t i = tail.size() - 22 + 1; i-- > 0;)
		if (le32(&tail[i]) == 0x06054b50) { eocd = i; break; }
	if (eocd == tail.size()) return "The downloaded file is not a ZIP.";
	const uint8_t* end = &tail[eocd];
	const uint16_t entries = le16(end + 10);
	const uint32_t dir_size = le32(end + 12), dir_offset = le32(end + 16);
	if (le16(end + 4) || le16(end + 6) || entries != le16(end + 8) || entries == 0 || entries > 20000 ||
	    dir_offset == 0xffffffff || uint64_t(dir_offset) + dir_size > size)
		return "The downloaded ZIP is not supported.";
	std::vector<uint8_t> directory(dir_size);
	if (!read_at(file.fd, dir_offset, directory.data(), directory.size())) return "The downloaded ZIP could not be read.";

	const std::string prefix = title + "/";
	const std::string root = out_root + "/" + title;
	if (!is_dir(out_root) && ::mkdir(out_root.c_str(), 0755) != 0) return "The update folder could not be created.";
	if (::mkdir(root.c_str(), 0755) != 0) return "The update folder could not be created.";
	uint64_t total = 0;
	std::vector<uint8_t> in(1 << 16), out(1 << 16);
	size_t at = 0;
	for (unsigned index = 0; index < entries; ++index) {
		if (at + 46 > directory.size() || le32(&directory[at]) != 0x02014b50) return "The downloaded ZIP is damaged.";
		const uint8_t* h = &directory[at];
		const uint16_t flags = le16(h + 8), method = le16(h + 10);
		const uint32_t crc = le32(h + 16), packed = le32(h + 20), unpacked = le32(h + 24);
		const uint16_t name_len = le16(h + 28), extra_len = le16(h + 30), comment_len = le16(h + 32);
		const uint32_t external = le32(h + 38), local = le32(h + 42);
		if (at + 46 + name_len + extra_len + comment_len > directory.size()) return "The downloaded ZIP is damaged.";
		const std::string name(reinterpret_cast<const char*>(h + 46), name_len);
		at += 46 + size_t(name_len) + extra_len + comment_len;
		const unsigned type = (external >> 16) & S_IFMT;
		if (name == prefix) continue;
		if (!safe_name(name, prefix) || type == S_IFLNK) return "The downloaded ZIP has a file in an unexpected place.";
		if ((flags & 1) || (method != 0 && method != 8) || packed == 0xffffffff || unpacked == 0xffffffff)
			return "The downloaded ZIP is not supported.";
		total += unpacked;
		if (total > max_unpacked) return "The downloaded ZIP is too large.";
		const std::string target = out_root + "/" + name;
		for (auto slash = name.find('/', prefix.size()); slash != name.npos; slash = name.find('/', slash + 1)) {
			const std::string folder = out_root + "/" + name.substr(0, slash);
			if (!is_dir(folder) && ::mkdir(folder.c_str(), 0755) != 0) return "The update could not be unpacked.";
		}
		if (name.back() == '/') continue;

		uint8_t header[30];
		if (!read_at(file.fd, local, header, sizeof header) || le32(header) != 0x04034b50)
			return "The downloaded ZIP is damaged.";
		uint64_t offset = uint64_t(local) + 30 + le16(header + 26) + le16(header + 28);
		if (offset + packed > size) return "The downloaded ZIP is damaged.";
		Fd dest(::open(target.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644));
		if (dest.fd < 0) return "A file of the update could not be written.";
		uLong check = crc32(0L, Z_NULL, 0);
		uint64_t left = packed, written = 0;
		if (method == 0) {
			if (packed != unpacked) return "The downloaded ZIP is damaged.";
			while (left) {
				const size_t n = size_t(std::min<uint64_t>(left, in.size()));
				if (!read_at(file.fd, offset, in.data(), n) || !write_all(dest.fd, in.data(), n))
					return "A file of the update could not be written.";
				check = crc32(check, in.data(), uInt(n));
				offset += n; left -= n; written += n;
			}
		} else {
			z_stream z{};
			if (inflateInit2(&z, -MAX_WBITS) != Z_OK) return "The update could not be unpacked.";
			const std::unique_ptr<z_stream, int (*)(z_stream*)> guard(&z, inflateEnd);
			int rc = Z_OK;
			while (rc != Z_STREAM_END) {
				if (z.avail_in == 0 && left) {
					const size_t n = size_t(std::min<uint64_t>(left, in.size()));
					if (!read_at(file.fd, offset, in.data(), n)) return "The downloaded ZIP could not be read.";
					offset += n; left -= n;
					z.next_in = in.data();
					z.avail_in = uInt(n);
				}
				z.next_out = out.data();
				z.avail_out = uInt(out.size());
				// With all input consumed, inflate may still hold output:
				// only an inflate that can make no progress means damage.
				rc = inflate(&z, Z_NO_FLUSH);
				if (rc != Z_OK && rc != Z_STREAM_END) return "The downloaded ZIP is damaged.";
				const size_t produced = out.size() - z.avail_out;
				written += produced;
				if (written > unpacked) return "The downloaded ZIP is damaged.";
				if (!write_all(dest.fd, out.data(), produced)) return "A file of the update could not be written.";
				check = crc32(check, out.data(), uInt(produced));
			}
		}
		if (written != unpacked || check != crc) return "The downloaded ZIP is damaged.";
		// On the disk before it is moved into place.
		if (::fsync(dest.fd) != 0) return "A file of the update could not be written.";
	}
	return {};
}

std::string check_folder(const std::string& folder, const std::string& title) {
	for (const char* required : {"eboot.bin", "sce_module/libc.prx", "sce_sys/param.json", "sandbox-elevator.elf",
	                             "download-writer.elf", "wireguard-sidecar.elf"})
		if (!is_file(folder + "/" + required)) return std::string("The update is missing ") + required + ".";
	std::string text;
	Fd file(::open((folder + "/sce_sys/param.json").c_str(), O_RDONLY));
	char buffer[4096];
	ssize_t n;
	while (file.fd >= 0 && (n = ::read(file.fd, buffer, sizeof buffer)) > 0 && text.size() < (1u << 20))
		text.append(buffer, size_t(n));
	auto at = text.find("\"titleId\"");
	if (at != text.npos) at = text.find('"', text.find(':', at));
	if (at == text.npos || text.compare(at + 1, title.size() + 1, title + "\"") != 0)
		return "The update is for a different app.";
	return {};
}

bool prepare_work(const std::string& work) {
	if (!is_dir(work) && ::mkdir(work.c_str(), 0755) != 0) return false;
	remove_tree(work + "/new", work);
	remove_tree(work + "/download.zip", work);
	remove_tree(work + "/download.ffpfsc", work);
	return is_dir(work);
}

std::string swap_folder(const Target& target, const std::string& title) {
	const std::string& work = target.work;
	const std::string fresh = work + "/new/" + title, folder = target.home + "/" + title, kept = work + "/previous";
	if (target.layout != Layout::folder) return "Not a folder installation.";
	if (const auto problem = check_folder(fresh, title); !problem.empty()) return problem;
	if (!remove_tree(work + "/previous.ffpfsc", work) || !remove_tree(kept, work) || ::mkdir(kept.c_str(), 0755) != 0)
		return "The previous backup could not be removed.";
	std::vector<std::pair<std::string, std::string>> moved;
	const auto move_all = [&](const std::string& from, const std::string& to) {
		for (const auto& [name, folder_entry] : names_in(from)) {
			if (::rename((from + "/" + name).c_str(), (to + "/" + name).c_str()) != 0) return false;
			moved.emplace_back(from + "/" + name, to + "/" + name);
		}
		return names_in(from).empty();
	};
	// All of the old version moves out before any of the new one moves in.
	if (!move_all(folder, kept) || !is_file(kept + "/eboot.bin") || !move_all(fresh, folder) ||
	    !is_file(folder + "/eboot.bin")) {
		const std::string why = std::strerror(errno);
		for (auto m = moved.rbegin(); m != moved.rend(); ++m) ::rename(m->second.c_str(), m->first.c_str());
		return "The new version could not be put in place (" + why + "). Nothing was changed.";
	}
	set_modes(folder);
	remove_tree(work + "/new", work);
	return {};
}

std::string swap_image(const Target& target, const std::string& title) {
	const std::string& work = target.work;
	const std::string fresh = work + "/download.ffpfsc", image = target.home + "/" + title + ".ffpfsc";
	const std::string kept = work + "/previous.ffpfsc";
	if (target.layout != Layout::image) return "Not an image installation.";
	if (!is_file(fresh)) return "The downloaded image is missing.";
	if (!remove_tree(kept, work) || !remove_tree(work + "/previous", work))
		return "The previous backup could not be removed.";
	if (::rename(image.c_str(), kept.c_str()) != 0)
		return std::string("The installed image could not be moved aside (") + std::strerror(errno) + ").";
	if (::rename(fresh.c_str(), image.c_str()) != 0) {
		const std::string why = std::strerror(errno);
		::rename(kept.c_str(), image.c_str());
		return "The new image could not be put in place (" + why + "). Nothing was changed.";
	}
	::chmod(image.c_str(), 0644);
	return {};
}

}  // namespace self_update
