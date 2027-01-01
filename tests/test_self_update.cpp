// Host checks for the in-app installer: locating the running copy, safe ZIP
// extraction, folder and image replacement, and the SHA-256 used to verify
// downloads. Fixtures are made by tests/run_self_update_tests.py.
#include "self_update.h"
#include "sha256.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>

namespace {
int failures = 0;
#define CHECK(condition, message)                                   \
	do {                                                            \
		if (!(condition)) {                                         \
			std::fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, message); \
			++failures;                                             \
		}                                                           \
	} while (0)

std::string read(const std::string& path) {
	std::ifstream in(path, std::ios::binary);
	std::stringstream text;
	text << in.rdbuf();
	return text.str();
}

void write(const std::string& path, const std::string& text) { std::ofstream(path, std::ios::binary) << text; }

bool exists(const std::string& path) {
	struct stat st{};
	return ::lstat(path.c_str(), &st) == 0;
}

int mode(const std::string& path) {
	struct stat st{};
	return ::stat(path.c_str(), &st) == 0 ? int(st.st_mode & 0777) : -1;
}

std::string sha(const std::string& text) {
	Sha256 hash;
	hash.add(text.data(), text.size());
	return hash.hex();
}
}  // namespace

int main(int argc, char** argv) {
	if (argc != 2) return 2;
	const std::string root = argv[1], title = "PPSA74126";
	using self_update::Layout;

	CHECK(sha("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "empty SHA-256");
	CHECK(sha("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "abc SHA-256");
	CHECK(sha(std::string(1000000, 'a')) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
	      "million-a SHA-256");
	{
		Sha256 split;
		const std::string text = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
		for (char c : text) split.add(&c, 1);
		CHECK(split.hex() == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "two-block SHA-256");
	}

	// The running copy is identified by its program file, through another path.
	const std::string home = root + "/data/homebrew", other = root + "/ext1/homebrew";
	const std::string folder = home + "/" + title;
	auto target = self_update::locate(folder, title, {home, other});
	CHECK(target.layout == Layout::folder && target.home == home, "folder install found");
	CHECK(target.work == root + "/data/.PPSA74126-update", "work folder beside the homebrew folder");
	CHECK(target.asset() == "PPSA74126.zip", "folder installs use the ZIP");
	CHECK(self_update::locate(root + "/elsewhere", title, {home, other}).layout == Layout::none,
	      "an unrelated running copy is refused");

	// A second copy makes the target ambiguous.
	write(other + "/" + title + ".ffpfsc", "second");
	CHECK(self_update::locate(root + "/elsewhere", title, {home, other}).layout == Layout::none,
	      "folder plus image elsewhere is ambiguous when neither is running");
	CHECK(self_update::locate(folder, title, {home, other}).layout == Layout::folder,
	      "the running folder is still found");
	std::remove((other + "/" + title + ".ffpfsc").c_str());
	write(home + "/" + title + ".ffpfsc", "image");
	CHECK(self_update::locate(folder, title, {home, other}).layout == Layout::none, "folder and image in one home");
	std::remove((home + "/" + title + ".ffpfsc").c_str());

	// Unsafe or damaged archives leave nothing usable and never write outside.
	for (const char* bad : {"slip.zip", "absolute.zip", "other_title.zip", "crc.zip", "link.zip", "encrypted.zip"}) {
		const std::string out = root + "/bad-" + bad;
		const auto error = self_update::unpack_zip(root + "/" + bad, out, title);
		CHECK(!error.empty(), bad);
	}
	CHECK(!exists(root + "/escaped.txt") && !exists("/tmp/stremio-self-update-escape"), "nothing escaped");
	CHECK(!self_update::unpack_zip(root + "/release.zip", root + "/tiny", title, 16).empty(), "size limit");

	// Stored and deflated entries, then an in-place folder swap.
	CHECK(self_update::prepare_work(target.work), "work folder");
	const auto unpacked = self_update::unpack_zip(root + "/release.zip", target.work + "/new", title);
	CHECK(unpacked.empty(), unpacked.c_str());
	CHECK(read(target.work + "/new/" + title + "/hui/big.txt") == std::string(200000, 'z'), "deflated entry");
	CHECK(read(target.work + "/new/" + title + "/hui/pending.txt").size() == 65583,
	      "inflate output pending after the last input byte");
	CHECK(self_update::check_folder(target.work + "/new/" + title, title).empty(), "complete update folder");
	CHECK(!self_update::check_folder(folder, "PPSA00000").empty(), "another title is refused");
	const auto swapped = self_update::swap_folder(target, title);
	CHECK(swapped.empty(), swapped.c_str());
	CHECK(read(folder + "/eboot.bin") == "new program", "new program in place");
	CHECK(!exists(folder + "/old-only.txt"), "old files moved out");
	CHECK(read(target.work + "/previous/eboot.bin") == "old program", "old version kept");
	CHECK(mode(folder + "/eboot.bin") == 0755 && mode(folder + "/sce_module/libc.prx") == 0755 &&
	      mode(folder + "/sce_sys/param.json") == 0644, "release modes");
	CHECK(!exists(target.work + "/new"), "staging removed");

	// A failed move restores every old file.
	CHECK(self_update::prepare_work(target.work), "work folder again");
	CHECK(self_update::unpack_zip(root + "/release.zip", target.work + "/new", title).empty(), "second unpack");
	std::remove((target.work + "/new/" + title + "/wireguard-sidecar.elf").c_str());
	CHECK(!self_update::swap_folder(target, title).empty(), "incomplete update refused");
	CHECK(read(folder + "/eboot.bin") == "new program", "installed copy unchanged after refusal");

	// Image installs: the downloaded image replaces the installed one.
	const std::string image_home = root + "/image/homebrew";
	auto image = self_update::locate(root + "/app0", title, {image_home});
	CHECK(image.layout == Layout::image && image.asset() == "PPSA74126.ffpfsc", "image install found");
	CHECK(self_update::prepare_work(image.work), "image work folder");
	CHECK(!self_update::swap_image(image, title).empty(), "missing download refused");
	write(image.work + "/download.ffpfsc", "new image");
	const auto image_error = self_update::swap_image(image, title);
	CHECK(image_error.empty(), image_error.c_str());
	CHECK(read(image_home + "/" + title + ".ffpfsc") == "new image", "image replaced");
	CHECK(read(image.work + "/previous.ffpfsc") == "old image", "old image kept");

	if (failures) return 1;
	std::puts("self-update checks passed");
	return 0;
}
