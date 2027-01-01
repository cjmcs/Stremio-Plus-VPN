// SPDX-License-Identifier: GPL-3.0-or-later
// Installs a downloaded release over the running copy. Inspired by the
// in-place updater of Sp9nky's unofficial Stremio PS5 port; written for this
// app's folder (PPSA74126.zip) and image (PPSA74126.ffpfsc) installations.
//
// Nothing is changed until the new copy is complete and checked. The old copy
// is kept beside the install (<work>/previous…) and restored if any move fails.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace self_update {

enum class Layout { none, folder, image };

struct Target {
	Layout layout = Layout::none;
	std::string home;   // the folder holding <title>/ or <title>.ffpfsc
	std::string work;   // same filesystem as home, never scanned by loaders
	std::string error;  // why no safe target was found (layout none)
	std::string installed() const;  // the folder or image that is replaced
	std::string asset() const;      // release asset to download
};

// Where the running copy (its app directory, e.g. /app0) is installed.
// `homes` defaults to the loader folders on internal and extended storage.
Target locate(const std::string& app_dir, const std::string& title,
              const std::vector<std::string>& homes = {});

// Extracts a release ZIP whose entries are all under "<title>/" into
// <out_root>/<title>. Empty on success, else a user-facing reason.
std::string unpack_zip(const std::string& zip, const std::string& out_root, const std::string& title,
                       uint64_t max_unpacked = 1ull << 30);
// Is this folder a complete copy of the app?
std::string check_folder(const std::string& folder, const std::string& title);

// Prepares <work> (creates it, removes leftovers). False if unwritable.
bool prepare_work(const std::string& work);
// Folder install: <work>/new/<title>'s contents replace <home>/<title>'s.
// The folder itself stays, so a loader holding it starts the new version.
std::string swap_folder(const Target& target, const std::string& title);
// Image install: <work>/download.ffpfsc replaces <home>/<title>.ffpfsc.
std::string swap_image(const Target& target, const std::string& title);

}  // namespace self_update
