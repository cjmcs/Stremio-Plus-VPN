// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "util.h"
#include <algorithm>
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>

class AccountProfiles {
public:
    struct Profile { std::string id, name; };
    static constexpr const char* legacy_id = "default";
    static constexpr size_t limit = 8;

    const std::vector<Profile>& entries() const { return entries_; }
    const std::string& active() const { return active_; }
    bool valid() const { return valid_; }
    bool contains(const std::string& id) const {
        return std::any_of(entries_.begin(), entries_.end(), [&](const auto& p) { return p.id == id; });
    }

    static bool valid_name(const std::string& name) {
        return !name.empty() && name.size() <= 48 && is_valid_utf8(name) &&
            std::none_of(name.begin(), name.end(), [](unsigned char c) { return c < 32 || c == 127; });
    }

    static std::string directory(const std::string& root, const std::string& id) {
        return root + "/profiles/" + id;
    }
    static std::string account_path(const std::string& root, const std::string& id) {
        return id == legacy_id ? root + "/settings.json" : directory(root, id) + "/account.json";
    }
    static std::string progress_path(const std::string& root, const std::string& id) {
        return (id == legacy_id ? root : directory(root, id)) + "/progress.json";
    }

    void load(const std::string& root) {
        *this = AccountProfiles();
        const auto path = manifest(root);
        struct stat info{};
        if (::lstat(path.c_str(), &info) != 0 && errno == ENOENT) return;
        valid_ = false;
        json j;
        if (!S_ISREG(info.st_mode) || !load_json(path, j)) return;
        const auto& profiles = jobj(j, "profiles");
        const auto& active = jobj(j, "active");
        if (!profiles.is_array() || profiles.empty() || profiles.size() > limit || !active.is_string()) return;
        std::vector<Profile> entries;
        for (const auto& item : profiles) {
            const auto& id = jobj(item, "id");
            const auto& name = jobj(item, "name");
            if (!id.is_string() || !name.is_string()) return;
            Profile p{id.get<std::string>(), name.get<std::string>()};
            if (!valid_id(p.id) || !valid_name(p.name) ||
                std::any_of(entries.begin(), entries.end(), [&](const auto& q) { return p.id == q.id; })) return;
            entries.push_back(std::move(p));
        }
        const auto selected = active.get<std::string>();
        if (std::none_of(entries.begin(), entries.end(), [&](const auto& p) { return p.id == selected; })) return;
        entries_ = std::move(entries);
        active_ = selected;
        valid_ = true;
    }

    bool create(const std::string& root, const std::string& name) {
        if (!valid_ || entries_.size() >= limit || !valid_name(name) || !make_dirs(root + "/profiles")) return false;
        // Never open an abandoned profile directory as a new account.
        for (unsigned slot = 1; slot <= 1024; ++slot) {
            const std::string id = "p" + std::to_string(slot);
            if (contains(id)) continue;
            const auto dir = directory(root, id);
            if (::mkdir(dir.c_str(), 0700) != 0) {
                if (errno == EEXIST) continue;
                return false;
            }
            auto entries = entries_;
            entries.push_back({id, name});
            if (commit(root, std::move(entries), active_)) return true;
            ::rmdir(dir.c_str());
            return false;
        }
        return false;
    }

    bool select(const std::string& root, const std::string& id) {
        return valid_ && contains(id) && (id == active_ || commit(root, entries_, id));
    }

    bool erase(const std::string& root, const std::string& id) {
        if (!valid_ || entries_.size() < 2 || !contains(id)) return false;
        auto entries = entries_;
        entries.erase(std::remove_if(entries.begin(), entries.end(), [&](const auto& p) { return p.id == id; }), entries.end());
        const std::string selected = active_ == id ? entries.front().id : active_;
        return commit(root, std::move(entries), selected);
    }

private:
    static std::string manifest(const std::string& root) { return root + "/profiles.json"; }

    static bool valid_id(const std::string& id) {
        return id == legacy_id || (id.size() >= 2 && id.size() <= 5 && id[0] == 'p' &&
            id[1] != '0' && id.find_first_not_of("0123456789", 1) == std::string::npos);
    }

    bool commit(const std::string& root, std::vector<Profile> entries, std::string selected) {
        json list = json::array();
        for (const auto& p : entries) list.push_back({{"id", p.id}, {"name", p.name}});
        if (!save_json(manifest(root), json{{"active", selected}, {"profiles", std::move(list)}})) return false;
        entries_ = std::move(entries);
        active_ = std::move(selected);
        return true;
    }

    std::vector<Profile> entries_{{legacy_id, "Default"}};
    std::string active_ = legacy_id;
    bool valid_ = true;
};
