#include "app.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <ctime>
#include <iterator>

#include <unistd.h>

#include "artcache.h"
#include "calendar_date.h"
#include "display_output.h"
#include "http.h"
#include "ui_language.h"
#include "vpn.h"
#include "tasks.h"
#include "torrent/engine.h"

Item item_from_meta_json(const json& j) {
	Item it;
	it.id = jstr(j, "id", jstr(j, "imdb_id"));
	it.type = jstr(j, "type");
	it.name = jstr(j, "name");
	it.poster = jstr(j, "poster");
	it.background = jstr(j, "background");
	it.logo = jstr(j, "logo");
	it.description = jstr(j, "description");
	it.release_info = jstr(j, "releaseInfo", jstr(j, "year"));
	it.runtime = jstr(j, "runtime");
	it.imdb_rating = jstr(j, "imdbRating");
	const json& g = jobj(j, "genres");
	if (g.is_array())
		for (auto& v : g)
			if (v.is_string()) it.genres.push_back(v.get<std::string>());
	const auto people = [&](const char* key, std::vector<std::string>& result) {
		const auto& values = jobj(j, key);
		if (!values.is_array()) return;
		for (const auto& value : values) {
			if (!value.is_string()) continue;
			auto name = value.get<std::string>();
			if (name.empty() || name.size() > 256) continue;
			if (std::find(result.begin(), result.end(), name) == result.end()) result.push_back(std::move(name));
			if (result.size() == 16) break;
		}
	};
	people("cast", it.cast);
	people("director", it.directors);
	if (it.directors.empty()) people("directors", it.directors);
	return it;
}

// ---------------------------------------------------------------------------
// Setup

bool App::init(const std::string& base_dir, const std::string& data_dir, bool offline) {
	offline_ = offline;
	base_dir_ = base_dir;
	data_dir_ = data_dir;
	// Rolling stream caches grow only as received data is written. Their
	// capacity is a limit, never an installation-time disk reservation.
	bt::Engine::get().configure(data_dir_, 6ll << 30);
	NetStream::set_cache_dir(data_dir_);

	system_ui_language_ = platform_ui_language();
	load_settings();
#ifdef PLATFORM_PS5_NATIVE
	const std::string wireguard_dir = "/data/Stremio";
#else
	const std::string& wireguard_dir = data_dir_;
#endif
	vpn::configure(!offline_ && settings_.vpn_enabled, wireguard_dir, base_dir_, true,
	               static_cast<uint16_t>(settings_.vpn_forwarded_port),
	               static_cast<uint16_t>(settings_.vpn_tunnel_tcp_port), settings_.vpn_tunnel_udp_port);
	load_progress();
	// Keep the old download directory in the inventory when selecting another
	// volume. The registry in appdata records every previously used directory.
#ifdef PLATFORM_PS5_NATIVE
	const std::string downloads_parent = "/data/Stremio";
#else
	const std::string& downloads_parent = data_dir_;
#endif
	std::string download_error;
	downloads_.set_network_gate([] { return !vpn::enabled() || vpn::healthy(); });
	if (!downloads_.init(downloads_parent, data_dir_, settings_.download_directory, &download_error))
		dlog("Download storage initialization: readable=%d writable=0 error=%s",
			int(downloads_.storage_readable()), download_error.c_str());
	else
		dlog("Download storage ready: %s", downloads_.download_directory().c_str());
	settings_.download_directory = downloads_.download_directory();
	save_settings();
	downloads_.set_enabled(!offline_ && signed_in());

	refresh_clock();
	user = settings_.user_email.empty() ? "" : std::string(1, char(toupper((unsigned char)settings_.user_email[0])));
	if (!config_note_.empty()) show_toast(config_note_, 8);

	view = "home";
	zone = "content";
	settings_refresh();
	// With the VPN enabled, nothing remote starts until the tunnel is verified.
	network_start_pending_ = !offline_;
	vpn_tick();
	dirty_all();
	return true;
}

void App::start_network() {
	if (!account_profiles_.valid()) return;
	if (signed_in()) {
		load_addons();
		load_library();
	} else if (legacy_profile_only()) {
		login_start();
	} else load_addons();
}

void App::vpn_tick() {
	const auto state = vpn::state();
	if (vpn_speed_generation_ && *vpn_speed_generation_ != vpn::routing_generation()) {
		vpn_speed_generation_.reset();
		vpn_speed_result_.clear();
		if (view == "settings") settings_refresh();
	}
	if (network_start_pending_ && (!vpn::enabled() || vpn::healthy())) {
		network_start_pending_ = false;
		start_network();
	}
	account_retry_tick();
	if (int(state) == vpn_last_state_) return;
	const bool first = vpn_last_state_ < 0;
	vpn_last_state_ = int(state);
	if (!vpn::enabled()) return;
	const bool italian = ui_language == "it";
	switch (state) {
	case vpn::State::Connected:
		if (!first) show_toast(italian ? "VPN connessa" : "VPN connected", 3);
		break;
	case vpn::State::Connecting:
		show_toast(italian ? "Connessione alla VPN… Stremio resta bloccato fino alla connessione."
		                   : "Connecting to the VPN… Stremio stays blocked until it connects.", 6);
		break;
	case vpn::State::Reconnecting:
		show_toast(italian ? "VPN interrotta. Rete bloccata durante la riconnessione; i contenuti scaricati restano disponibili."
		                   : "VPN interrupted. Networking is blocked while it reconnects; downloaded content stays available.", 8);
		break;
	case vpn::State::Blocked:
	case vpn::State::InvalidConfig:
		show_toast((italian ? "VPN bloccata: " : "VPN blocked: ") + vpn::status_text() +
		           (italian ? " Apri Impostazioni > WireGuard." : " Open Settings > WireGuard."), 12);
		break;
	case vpn::State::Disabled:
		break;
	}
}

void App::shutdown() {
	close_download_directory_picker(true);
	if (update_check_cancel_) update_check_cancel_->store(true);
	cancel_update_install();
	watch_cancel_next_episode();
	for (auto* cancel : {&home_cancel_, &search_cancel_, &disc_cancel_, &d_stream_cancel_,
	                     &d_meta_cancel_, &w_sub_cancel_, &launch_cancel_, &preview_metadata_cancel_, &download_art_cancel_,
	                     &vpn_speed_cancel_})
		if (*cancel) (*cancel)->store(true);
	++addons_gen_;
	++account_generation_;
	if (watching_) watch_stop(false);
	player_.close();
	downloads_.shutdown();
	// The process owner stops the shared engine after all resolver tasks join.
	// A worker already past its cancellation check must not restart it later.
	flush_settings(true);
	save_progress();
}

void App::dirty(const char*) { all_dirty_ = true; }

void App::show_toast(const std::string& msg, double seconds) {
	toast = msg;
	++toast_revision;
	toast_until_ = now_seconds() + seconds;
	dirty("toast");
}

// ---------------------------------------------------------------------------
// Persistence

void App::load_settings() {
#ifdef PLATFORM_PS5_NATIVE
	settings_.server_url.clear();
	settings_.builtin_torrents = true;
#endif
	settings_.ui_language = resolve_ui_language(settings_.ui_language_mode, system_ui_language_);
	account_profiles_.load(data_dir_);
	json j;
	if (load_json(data_dir_ + "/settings.json", j)) {
#ifndef PLATFORM_PS5_NATIVE
		settings_.server_url = jstr(j, "server_url");
		settings_.builtin_torrents = jbool(j, "builtin_torrents", settings_.builtin_torrents);
#endif
		const double torrent_profile = jnum(j, "torrent_speed_profile", 2);
		settings_.torrent_speed_profile = std::isfinite(torrent_profile) && torrent_profile >= 0 &&
		    torrent_profile <= 2 && std::floor(torrent_profile) == torrent_profile ? int(torrent_profile) : 2;
		settings_.subtitle_langs = jstr(j, "subtitle_languages", settings_.subtitle_langs);
		settings_.auto_subtitles = jbool(j, "auto_subtitles", settings_.auto_subtitles);
		settings_.download_directory = jstr(j, "download_directory");
		const double download_sort = jnum(j, "download_sort", 2);
		settings_.download_sort = std::isfinite(download_sort) && download_sort >= 0 && download_sort <= 2 &&
			std::floor(download_sort) == download_sort ? int(download_sort) : 2;
		settings_.sub_size = jstr(j, "subtitle_size", settings_.sub_size);
		auto known = [&j](const char* key, const std::string& fallback, std::initializer_list<const char*> allowed) {
			const auto value = jstr(j, key, fallback);
			for (const auto* choice : allowed) if (value == choice) return value;
			return fallback;
		};
		settings_.sub_color = known("subtitle_color", "white", {"white", "yellow", "green", "cyan"});
		settings_.sub_effect = known("subtitle_effect", "shadow", {"none", "outline", "shadow", "raised", "depressed"});
		settings_.sub_font = known("subtitle_font", "sans", {"sans", "serif", "mono"});
		settings_.sub_background_opacity = std::clamp(int(jnum(j, "subtitle_background_opacity", 70)), 0, 100);
		settings_.audio_langs = jstr(j, "audio_languages", settings_.audio_langs);
		settings_.autoplay_next = jbool(j, "autoplay_next", settings_.autoplay_next);
		const double next_delay = jnum(j, "next_episode_delay_seconds", 15);
		settings_.next_episode_delay_seconds = std::isfinite(next_delay) ?
			int(std::clamp(next_delay, 5.0, 120.0)) : 15;
        settings_.reduced_motion = jbool(j, "reduced_motion", false);
        settings_.ui_sounds = jbool(j, "ui_sounds", true);
        settings_.high_contrast = jbool(j, "high_contrast", false);
        settings_.show_stats = jbool(j, "show_stats", false);
        settings_.sound_volume = std::clamp(int(jnum(j, "sound_volume", 35)), 0, 100);
        const auto& media_volume = jobj(j, "media_volume");
        settings_.media_volume = playback_volume::saved_percent(media_volume.is_number()
            ? media_volume.get<double>() : playback_volume::default_percent);
        settings_.seek_seconds = std::clamp(int(jnum(j, "seek_seconds", 10)), 5, 60);
        settings_.shoulder_seek_seconds = std::clamp(int(jnum(j, "shoulder_seek_seconds", 60)), 5, 300);
        settings_.subtitle_offset_ms = std::clamp(int(jnum(j, "subtitle_offset_ms", 0)), -10000, 10000);
        // The old numeric field also stored the forced-1080p default. A new
        // explicit key migrates existing installations to following the PS5.
        settings_.display_resolution = display_output_preference(jstr(j, "display_output_mode", "ps5"));
		const auto video_choice = [&](const char* key, int maximum) {
			const double value = jnum(j, key, 0);
			return std::isfinite(value) && value >= 0 && value <= maximum && std::floor(value) == value
			    ? static_cast<int>(value) : 0;
		};
		settings_.display_refresh = video_choice("display_refresh", 2);
		settings_.audio_passthrough = jbool(j, "audio_passthrough", false);
		settings_.builtin_player = jstr(j, "player_engine", "vlc") == "builtin";
        // A language saved by an older build is retained as an explicit choice.
        const auto legacy_language = jstr(j, "ui_language");
        settings_.ui_language_mode = known("ui_language_mode",
            legacy_language == "it" || legacy_language == "en" ? legacy_language : "auto", {"auto", "en", "it"});
        settings_.ui_language = resolve_ui_language(settings_.ui_language_mode, system_ui_language_);
        settings_.date_format = known("date_format", "short", {"short", "long", "numeric", "iso"});
        const double date_parts = jnum(j, "date_components", kAllDateComponents);
        settings_.date_components = std::isfinite(date_parts) ? int(std::clamp(date_parts, 0.0, double(kAllDateComponents))) : kAllDateComponents;
        settings_.controller_ambient_light = jbool(j, "controller_ambient_light", true);
        settings_.hdr_output = jbool(j, "hdr_output", true);
        settings_.diagnostics_server = jbool(j, "diagnostics_server", false);
        settings_.vpn_enabled = jbool(j, "vpn_enabled", false);
        const auto vpn_port = [&](const char* name, int fallback) {
            const json& port = jobj(j, name);
            if (port.is_number_unsigned()) return int(std::min<uint64_t>(port.get<uint64_t>(), 65535));
            if (port.is_number_integer()) return int(std::clamp<int64_t>(port.get<int64_t>(), fallback, 65535));
            return fallback;
        };
        settings_.vpn_forwarded_port = vpn_port("vpn_forwarded_port", 0);
        settings_.vpn_tunnel_tcp_port = vpn_port("vpn_tunnel_tcp_port", 0);
        settings_.vpn_tunnel_udp_port = vpn_port("vpn_tunnel_udp_port", -1);
	}

	// config.json next to the data (or the app) can preset things, e.g. a
	// server address or an account, without typing on the controller.
	json cfg;
	std::string err;
	configured_addons_.clear();
	std::string cfg_path = data_dir_ + "/config.json";
	if (!file_exists(cfg_path)) cfg_path = base_dir_ + "/config.json";
	if (file_exists(cfg_path)) {
		if (!load_json(cfg_path, cfg, &err)) {
			config_note_ = "config.json is not valid JSON (" + err + ")";
		} else {
#ifndef PLATFORM_PS5_NATIVE
			if (settings_.server_url.empty()) settings_.server_url = jstr(cfg, "server_url");
#endif
			if (cfg.contains("subtitle_languages")) settings_.subtitle_langs = jstr(cfg, "subtitle_languages");
			if (cfg.contains("audio_languages")) settings_.audio_langs = jstr(cfg, "audio_languages");
			const json& ex = jobj(cfg, "extra_addons");
			if (ex.is_array())
				for (auto& v : ex)
					if (v.is_string()) {
						std::string u = normalize_addon_url(v.get<std::string>());
						if (std::find(configured_addons_.begin(), configured_addons_.end(), u) ==
						    configured_addons_.end())
							configured_addons_.push_back(u);
					}
            if (cfg.contains("login_password"))
                config_note_ = "Use the Stremio sign-in code in Settings to connect your account.";

		}
	}
	load_profile_account(j);
	w_sub_size = settings_.sub_size;
	bt::Engine::get().set_speed_profile(static_cast<bt::SpeedProfile>(settings_.torrent_speed_profile));
	save_settings();
}

void App::load_profile_account(const json& legacy_settings) {
    const bool legacy = account_profiles_.active() == AccountProfiles::legacy_id;
    json profile;
    if (account_profiles_.valid() && !legacy)
        load_json(AccountProfiles::account_path(data_dir_, account_profiles_.active()), profile);
    const auto& account = account_profiles_.valid() && legacy ? legacy_settings : profile;
    settings_.auth_key = jstr(account, "auth_key");
    settings_.user_email = jstr(account, "user_email");
    settings_.torbox_key = jstr(account, "torbox_key");
    settings_.extra_addons.clear();
    const auto& addons = jobj(account, "extra_addons");
    if (addons.is_array())
        for (const auto& addon : addons)
            if (addon.is_string()) settings_.extra_addons.push_back(addon.get<std::string>());
    if (legacy && account_profiles_.valid())
        for (const auto& addon : configured_addons_)
            if (std::find(settings_.extra_addons.begin(), settings_.extra_addons.end(), addon) == settings_.extra_addons.end())
                settings_.extra_addons.push_back(addon);
}

void App::save_settings() {
#ifdef PLATFORM_PS5_NATIVE
    settings_.server_url.clear();
    settings_.builtin_torrents = true;
#endif
    ui_reduced_motion = settings_.reduced_motion;
    ui_sounds = settings_.ui_sounds;
    ui_high_contrast = settings_.high_contrast;
    ui_show_stats = settings_.show_stats;
    ui_sound_volume = settings_.sound_volume;
    ui_language = settings_.ui_language;
    refresh_clock();
    if (offline_) return;
    ++*settings_io_epoch_;
    settings_pending_ = true;
    settings_save_at_ = now_seconds() + 0.4;
}

bool App::flush_settings(bool synchronous) {
    if (offline_ || (!synchronous && (!settings_pending_ || settings_writing_))) return true;
    json j = {
        {"schema_version", 8}, {"server_url", settings_.server_url},
        {"download_directory", settings_.download_directory},
        {"download_sort", settings_.download_sort},
        {"builtin_torrents", settings_.builtin_torrents},
        {"torrent_speed_profile", settings_.torrent_speed_profile},
        {"subtitle_languages", settings_.subtitle_langs}, {"auto_subtitles", settings_.auto_subtitles},
        {"subtitle_size", settings_.sub_size}, {"audio_languages", settings_.audio_langs},
        {"subtitle_color", settings_.sub_color}, {"subtitle_effect", settings_.sub_effect},
        {"subtitle_font", settings_.sub_font}, {"subtitle_background_opacity", settings_.sub_background_opacity},
        {"autoplay_next", settings_.autoplay_next},
        {"next_episode_delay_seconds", settings_.next_episode_delay_seconds},
        {"reduced_motion", settings_.reduced_motion}, {"ui_sounds", settings_.ui_sounds},
        {"high_contrast", settings_.high_contrast}, {"show_stats", settings_.show_stats},
        {"sound_volume", settings_.sound_volume}, {"seek_seconds", settings_.seek_seconds},
        {"media_volume", settings_.media_volume},
        {"shoulder_seek_seconds", settings_.shoulder_seek_seconds},
        {"date_format", settings_.date_format}, {"date_components", settings_.date_components},
        {"controller_ambient_light", settings_.controller_ambient_light},
        {"hdr_output", settings_.hdr_output}, {"diagnostics_server", settings_.diagnostics_server},
        {"vpn_enabled", settings_.vpn_enabled}, {"vpn_forwarded_port", settings_.vpn_forwarded_port},
        {"vpn_tunnel_tcp_port", settings_.vpn_tunnel_tcp_port}, {"vpn_tunnel_udp_port", settings_.vpn_tunnel_udp_port},
        {"subtitle_offset_ms", settings_.subtitle_offset_ms},
        {"display_output_mode", display_output_preference_name(settings_.display_resolution)},
		{"display_refresh", settings_.display_refresh},
		{"audio_passthrough", settings_.audio_passthrough},
		{"player_engine", settings_.builtin_player ? "builtin" : "vlc"},
        {"ui_language", settings_.ui_language}, {"ui_language_mode", settings_.ui_language_mode}
    };
    json account = {{"auth_key", settings_.auth_key}, {"user_email", settings_.user_email},
                    {"torbox_key", settings_.torbox_key},
                    {"extra_addons", settings_.extra_addons}};
    const auto path = data_dir_ + "/settings.json";
    const bool profile_writable = account_profiles_.valid();
    const bool legacy_active = profile_writable && account_profiles_.active() == AccountProfiles::legacy_id;
    const bool keep_legacy = account_profiles_.contains(AccountProfiles::legacy_id);
    const auto account_path = AccountProfiles::account_path(data_dir_, account_profiles_.active());
    auto mutex = settings_io_mutex_;
    auto epoch = settings_io_epoch_;
    const auto version = epoch->load();
    auto write = [j = std::move(j), account = std::move(account), path, account_path,
                  profile_writable, legacy_active, keep_legacy, mutex, epoch, version]() mutable {
        std::lock_guard<std::mutex> lock(*mutex);
        if (epoch->load() != version) return true;
        if (legacy_active) j.update(account);
        else {
            if (profile_writable && !save_json(account_path, account)) return false;
            if (keep_legacy) {
                // Device preferences remain global without overwriting the inactive
                // legacy profile's account keys in the shared settings file.
                json legacy;
                if (load_json(path, legacy) && legacy.is_object())
                    for (const auto& [key, value] : account.items()) {
                        const auto it = legacy.find(key);
                        if (it != legacy.end()) j[key] = *it;
                    }
            }
        }
        return save_json(path, j);
    };
    settings_pending_ = false;
    if (synchronous) return write();
    settings_writing_ = true;
    g_tasks.run<bool>(std::move(write), [this, epoch, version](bool& ok) {
        settings_writing_ = false;
        if (!ok && epoch->load() == version) show_toast("Could not save Stremio settings.");
    });
    return true;
}

void App::load_progress() {
	if (!account_profiles_.valid()) return;
	json j;
	if (!load_json(AccountProfiles::progress_path(data_dir_, account_profiles_.active()), j)) return;
	const auto load = [&](const json& items, std::map<std::string, Progress>& destination) {
		if (!items.is_object()) return;
		for (auto it = items.begin(); it != items.end(); ++it) {
			if (!it.value().is_object() || it.key().size() > 8192) continue;
			Progress p;
			p.type = jstr(it.value(), "type");
			p.name = jstr(it.value(), "name");
			p.poster = jstr(it.value(), "poster");
			p.video_id = jstr(it.value(), "video_id");
			p.time = jnum(it.value(), "time");
			p.duration = jnum(it.value(), "duration");
			const auto integer = [&](const char* key, int64_t fallback) {
				const auto found = it.value().find(key);
				if (found == it.value().end() || !found->is_number_integer() ||
				    (found->is_number_unsigned() && found->get<uint64_t>() > uint64_t(INT64_MAX))) return fallback;
				return found->get<int64_t>();
			};
			p.updated = integer("updated", 0);
			p.download_id = jstr(it.value(), "download_id");
			p.download_source = jstr(it.value(), "download_source");
			p.download_prefix = integer("download_prefix", 0);
			p.download_total = integer("download_total", -1);
			if (!std::isfinite(p.time) || p.time < 0 || !std::isfinite(p.duration) || p.duration < 0) continue;
			destination[it.key()] = std::move(p);
		}
	};
	load(jobj(j, "items"), progress_);
	load(jobj(j, "videos"), video_progress_);
	// Existing installs have only one bookmark per series. Seed the new video
	// map without replacing a newer, independently saved episode bookmark.
	for (const auto& [media_id, progress] : progress_)
		video_progress_.try_emplace(video_progress_key(progress.type, media_id, progress.video_id), progress);
	const json& w = jobj(j, "watched");
	if (w.is_array())
		for (auto& v : w)
			if (v.is_string()) watched_.insert(v.get<std::string>());
}

void App::save_progress() {
	if (!persist_progress())
		dlog("Playback progress could not be saved to %s (errno %d)", data_dir_.c_str(), errno);
}

bool App::persist_progress() {
	if (offline_ || !account_profiles_.valid()) return true;
	json j;
	const auto save = [](const std::map<std::string, Progress>& entries) {
		json items = json::object();
		for (const auto& kv : entries) {
			items[kv.first] = json{{"type", kv.second.type},         {"name", kv.second.name},
		                       {"poster", kv.second.poster},     {"video_id", kv.second.video_id},
		                       {"time", kv.second.time},         {"duration", kv.second.duration},
		                       {"updated", kv.second.updated}, {"download_id", kv.second.download_id},
		                       {"download_source", kv.second.download_source},
		                       {"download_prefix", kv.second.download_prefix}, {"download_total", kv.second.download_total}};
		}
		return items;
	};
	j["items"] = save(progress_);
	j["videos"] = save(video_progress_);
	j["watched"] = json(std::vector<std::string>(watched_.begin(), watched_.end()));
	return save_json(AccountProfiles::progress_path(data_dir_, account_profiles_.active()), j);
}

std::string App::server() const {
#ifdef PLATFORM_PS5_NATIVE
	return {};
#else
	std::string s = trim(settings_.server_url);
	while (!s.empty() && s.back() == '/') s.pop_back();
	if (!s.empty() && !starts_with(s, "http://") && !starts_with(s, "https://")) s = "http://" + s;
	return s;
#endif
}

static std::vector<std::string> lang_list(const std::string& s) {
	std::vector<std::string> out;
	for (auto& part : split(s, ',')) {
		std::string p = trim(part);
		if (p.empty() || p == "-") continue;
		out.push_back(language_to_iso639_2(p));
	}
	return out;
}

std::vector<std::string> App::pref_sub_langs() const { return lang_list(settings_.subtitle_langs); }
std::vector<std::string> App::pref_audio_langs() const { return lang_list(settings_.audio_langs); }

// ---------------------------------------------------------------------------
// Addons and library

const Addon* App::find_addon(const std::string& url) const {
	for (auto& a : addons_)
		if (a->transport_url == url) return a.get();
	return nullptr;
}

void App::load_addons() {
	if (offline_) return;
	// Only the first model is staged. Later catalog callbacks update the
	// existing shelves without re-opening the loading screen.
	if (signed_in() && home_rows.empty() && !home_startup_.active())
		home_startup_.begin(now_seconds());
	struct Result {
		std::vector<std::shared_ptr<Addon>> addons;
		std::vector<std::string> errors;
		bool auth_failed = false;
		bool transient = false;   // the account collection could not be reached
		bool from_cache = false;  // account add-ons came from the saved collection
		json collection;          // fresh account collection to save
	};
	std::string key = settings_.auth_key;
	std::vector<std::string> extra = settings_.extra_addons;
	json cached;
	if (!key.empty() && !load_account_cache("addons", cached)) cached = json();
	int gen = ++addons_gen_;
	const int account_gen = account_generation_;
	addons_loading_ = true;
	if (home_rows.empty()) dirty_all();

	bg<Result>(
	    [key, extra, cached]() {
		    Result r;
		    std::set<std::string> seen;
		    auto add_collection = [&](const json& list) {
			    if (!list.is_array()) return;
			    for (auto& e : list) {
				    auto a = std::make_shared<Addon>();
				    std::string url = jstr(e, "transportUrl");
				    if (parse_addon(jobj(e, "manifest"), url, *a)) {
					    a->from_account = true;
					    if (seen.insert(url).second) r.addons.push_back(a);
				    }
			    }
		    };
		    if (!key.empty()) {
			    ApiResult ar = api_addon_collection(key);
			    if (ar.ok) {
				    const json& list = jobj(ar.result, "addons");
				    add_collection(list);
				    if (list.is_array()) r.collection = list;
			    } else {
				    r.transient = ar.transient;
				    std::string l = lower(ar.error);
				    if (!ar.transient && (l.find("session") != std::string::npos || l.find("auth") != std::string::npos))
					    r.auth_failed = true;
				    if (ar.transient && cached.is_array() && !cached.empty()) {
					    add_collection(cached);
					    r.from_cache = !r.addons.empty();
				    }
				    if (r.from_cache)
					    r.errors.push_back("Stremio is not responding; showing your saved add-ons. Retrying shortly.");
				    else
					    r.errors.push_back("Could not load your addons (" + ar.error + ")");
			    }
		    }
		    std::vector<std::string> urls;
		    if (r.addons.empty()) urls = {kCinemetaUrl, kOpenSubtitlesUrl};
		    for (auto& u : extra) urls.push_back(u);
		    for (auto& u : urls) {
			    if (seen.count(u)) continue;
			    auto a = std::make_shared<Addon>();
			    std::string err;
			    if (fetch_addon(u, *a, err)) {
				    seen.insert(u);
				    r.addons.push_back(a);
			    } else {
				    r.errors.push_back("Could not reach " + http_log_target(u) + " (" + err + ")");
			    }
		    }
		    return r;
	    },
	    [this, gen, account_gen](Result& r) {
		    if (gen != addons_gen_) return;
		    addons_loading_ = false;
		    if (account_gen == account_generation_ && r.collection.is_array())
			    save_account_cache("addons", r.collection);
		    const bool had_account_addons = std::any_of(addons_.begin(), addons_.end(),
		        [](const auto& a) { return a->from_account; });
		    if (r.transient) schedule_account_retry(true, false);
		    else if (account_gen == account_generation_ && r.collection.is_array()) account_retry_count_ = 0;
		    // Never replace a working account list with only the built-in
		    // fallbacks because of one failed request.
		    if (r.transient && !r.from_cache && had_account_addons) {
			    dlog("addons: keeping %zu loaded after transient failure", addons_.size());
			    show_toast("Stremio is not responding; keeping your add-ons. Retrying shortly.", 6);
			    return;
		    }
		    addons_.clear();
		    for (auto& a : r.addons) addons_.push_back(std::make_unique<Addon>(*a));
		    if (!r.errors.empty()) show_toast(r.errors.front(), 6);
		    if (r.auth_failed) show_toast("Your Stremio session expired. Sign in again in Settings.", 8);
		    dlog("addons: %zu loaded%s", addons_.size(), r.from_cache ? " (saved collection)" : "");
		    on_addons_loaded();
	    });
}

void App::on_addons_loaded() {
	banner.clear();
	build_home();
	if (view == "discover") enter_discover();
	if (view == "addons") enter_addons();
	if (view == "settings") settings_refresh();
	dirty_all();
}

std::string App::account_cache_path(const char* name) const {
	return path_dir(AccountProfiles::progress_path(data_dir_, account_profiles_.active())) + "/" + name + "-cache.json";
}

// The file records a hash of the session token so a different sign-in on the
// same profile never sees another account's saved data.
bool App::load_account_cache(const char* name, json& out) const {
	if (settings_.auth_key.empty()) return false;
	json j;
	if (!load_json(account_cache_path(name), j) || !j.is_object()) return false;
	if (jstr(j, "session") != std::to_string(fnv1a(settings_.auth_key))) return false;
	if (!j.contains("data")) return false;
	out = j["data"];
	return true;
}

void App::save_account_cache(const char* name, const json& data) const {
	if (settings_.auth_key.empty()) return;
	if (!save_json(account_cache_path(name), json{{"session", std::to_string(fnv1a(settings_.auth_key))}, {"data", data}}))
		dlog("account cache: could not save %s", name);
}

void App::remove_account_caches() const {
	for (const char* name : {"addons", "library"}) ::unlink(account_cache_path(name).c_str());
}

void App::schedule_account_retry(bool addons, bool library) {
	static constexpr double kDelays[] = {15, 30, 60, 120};
	if (account_retry_count_ >= int(std::size(kDelays))) {
		dlog("account: automatic reload stopped after %d attempts; press Square on Add-ons to retry", account_retry_count_);
		return;
	}
	account_retry_addons_ |= addons;
	account_retry_library_ |= library;
	const double at = now_seconds() + kDelays[account_retry_count_];
	if (!account_retry_at_ || at < account_retry_at_) account_retry_at_ = at;
}

void App::account_retry_tick() {
	if (!account_retry_at_ || offline_) return;
	if (now_seconds() < account_retry_at_) return;
	if (vpn::enabled() && !vpn::healthy()) return;  // retried once the tunnel is back
	const bool addons = account_retry_addons_, library = account_retry_library_;
	account_retry_addons_ = account_retry_library_ = false;
	account_retry_at_ = 0;
	++account_retry_count_;
	dlog("account: automatic reload %d (addons=%d library=%d)", account_retry_count_, int(addons), int(library));
	if (addons) load_addons();
	if (library && signed_in()) load_library();
}

void App::load_library() {
	if (offline_) return;
	const int account_gen = account_generation_;
	const auto revision = library_revision_;
	// An older snapshot must never replace an optimistic favorite/progress
	// change. The serial writer refreshes the account after its queue drains.
	if (library_write_inflight_ || !library_pending_changes_.empty()) {
		library_refresh_pending_ = true;
		return;
	}
	library_refresh_pending_ = false;
	const auto load_generation = ++library_load_generation_;
	std::string key = settings_.auth_key;
	if (key.empty()) return;
	if (!library_loaded_ && library_.empty()) {
		json cached;
		if (load_account_cache("library", cached) && cached.is_array() && !cached.empty()) {
			for (auto& it : cached) {
				std::string id = jstr(it, "_id");
				if (!id.empty()) library_[id] = it;
			}
			library_loaded_ = !library_.empty();
			if (library_loaded_) {
				dlog("library: %zu saved items shown while refreshing", library_.size());
				refresh_library_membership();
				dirty_all();
			}
		}
	}
	bg<ApiResult>([key]() { return api_library_get(key); },
	              [this, account_gen, revision, load_generation](ApiResult& r) {
		              if (account_gen != account_generation_ || load_generation != library_load_generation_) return;
		              if (revision != library_revision_ || library_write_inflight_ || !library_pending_changes_.empty()) {
		                  library_refresh_pending_ = true;
		                  if (!library_write_inflight_ && library_pending_changes_.empty()) load_library();
		                  return;
		              }
		              if (!r.ok) {
		                  library_initial_settled_ = true;
			              if (r.transient) schedule_account_retry(false, true);
			              if (r.transient && library_loaded_)
				              show_toast("Stremio is not responding; showing your saved library. Retrying shortly.", 6);
			              else
				              show_toast("Could not load your library: " + r.error);
			              return;
		              }
		              library_.clear();
		              if (r.result.is_array())
			              for (auto& it : r.result) {
				              std::string id = jstr(it, "_id");
				              if (!id.empty()) library_[id] = it;
			              }
		              library_loaded_ = true;
		              library_initial_settled_ = true;
		              save_account_cache("library", r.result.is_array() ? r.result : json::array());
		              account_retry_count_ = 0;
		              dlog("library: %zu items", library_.size());
		              refresh_library_membership();
		              dirty_all();
	              });
}

// ---------------------------------------------------------------------------
// Views and input

void App::set_view(const std::string& v) {
	if (next_episode_visible && watching_) watch_stop(true);
	else watch_cancel_next_episode();
	g_art.clear_queue();
	if (v != "downloads") download_series_id.clear();
	view = v;
	zone = "content";
	if (v == "home") nav_sel = 0, refresh_home_cards();
	else if (v == "discover") nav_sel = 1, enter_discover();
	else if (v == "library") nav_sel = 2, enter_library();
	else if (v == "downloads") nav_sel = 3, downloads_refresh();
	else if (v == "addons") nav_sel = 4, enter_addons();
	else if (v == "settings") nav_sel = 4, enter_settings();
	dirty_all();
}

void App::nav_button(Btn b) {
	// Old persisted/fixture focus values cannot reactivate the header. It is
	// an indicator only; shoulder buttons own main-page changes.
	zone = (view == "discover" || view == "library") ? "filters" : "content";
	if (b == Btn::L1 || b == Btn::R1) browse_shortcut(b);
}

void App::open_search() {
	view = "search";
	zone = "searchbox";
	dirty_all();
	on_button(Btn::Cross);
}

// Buttons that do the same thing on every page outside the player.
bool App::browse_shortcut(Btn b) {
	static const char* views[] = {"home", "discover", "library", "downloads", "settings"};
	switch (b) {
	case Btn::L1:  // previous / next page of the menu
	case Btn::R1: {
		if (view == "search" || view == "addons") return false;
		int next = nav_sel + (b == Btn::L1 ? -1 : 1);
		if (next < 0 || next > 4) return true;
		set_view(views[next]);
		return true;
	}
	case Btn::L2:  // page up / down
	case Btn::R2:
		if (zone != "content") return true;
		for (int i = 0; i < 5 && zone == "content"; i++) on_button(b == Btn::L2 ? Btn::Up : Btn::Down);
		return true;
	case Btn::Touchpad:
	case Btn::L3:
	case Btn::R3:
		return true;
	case Btn::Triangle:  // Search has one explicit controller shortcut.
		open_search();
		return true;
	default: return false;
	}
}

void App::on_button(Btn b) {
	if (home_startup_visible()) return;
	if (input_visible_) return;  // the system keyboard dialog has the controller
	if (directory_picker_visible) { directory_picker_button(b); return; }
	if (download_directory_notice) {
		if (b == Btn::Cross || b == Btn::Circle) { download_directory_notice = false; dirty_all(); }
		return;
	}
	if (dd_visible) return dropdown_button(b);
	if (login_visible) {
		if (b == Btn::Circle) {
			if (login_dismissible()) login_close();
			else exit_ = true;
		}
		else if (b == Btn::Cross) request_login_code();
		return;
	}
	if (next_episode_visible) { watch_next_episode_button(b); return; }
	if (launch_visible && !watching_) {  // the server is still preparing the stream
		if (b == Btn::Circle) {
			if (launch_cancel_) *launch_cancel_ = true;
			w_gen_++;
			launch_visible = false;
			if (w_torrent_slot_) { downloads_.set_torrent_playback_active(false); w_torrent_slot_ = false; }
			t_visible = false;
			dirty_all();
		}
		return;
	}
	if (watching_) {
		if (menu_visible) return watch_menu_button(b);
		return watch_button(b);
	}
	if (view == "detail") {
		return detail_button(b);
	}
	if (view == "downloads" && (!download_series_id.empty() || b == Btn::L2 || b == Btn::R2)) {
		downloads_button(b);
		return;
	}
	if (browse_shortcut(b)) return;

	if (zone == "nav") nav_button(b);
	if (zone == "searchbox") {
		switch (b) {
		case Btn::Cross:
			open_input("Search", view == "search" ? search_query : "", "Type, then press Enter",
			           [this](const std::string& q) {
				           if (!trim(q).empty()) start_search(trim(q));
			           });
			break;
		case Btn::Down: zone = "content"; break;
		case Btn::Left:
		case Btn::Circle:
			if (view == "search") {
				static const char* views[] = {"home", "discover", "library", "downloads", "settings"};
				set_view(views[std::clamp(nav_sel, 0, 4)]);
			} else zone = "content";
			break;
		default: break;
		}
		dirty_all();
		return;
	}
	if (view == "home") board_button(b);
	else if (view == "search") search_button(b);
	else if (view == "discover") discover_button(b);
	else if (view == "library") library_button(b);
	else if (view == "downloads") downloads_button(b);
	else if (view == "addons") addons_button(b);
	else if (view == "settings") settings_button(b);
	if (zone == "nav") zone = (view == "discover" || view == "library") ? "filters" : "content";
}

void App::on_text(const std::string& utf8) {
	if (!input_visible_) return;
	input_value += utf8;
}

// ---------------------------------------------------------------------------
// Frame

std::string App::art(const std::string& url, ArtKind kind, bool want) {
	if (url.empty()) return "";
	if (!want) return g_art.peek_cached(url, kind);
	const auto priority = kind == ArtKind::Logo || kind == ArtKind::LogoBox || kind == ArtKind::LaunchLogo ||
	    kind == ArtKind::Backdrop || kind == ArtKind::Qr ? ArtPriority::Immediate : ArtPriority::Visible;
	return g_art.get_async(url, kind, [this](const std::string& path) {
		if (!path.empty()) images_dirty_ = true;
	}, priority, this);
}

void App::refresh_images() {
	if (view == "home") refresh_home_cards();
	if (view == "search") refresh_search_cards();
	if (view == "discover") {
		for (size_t i = 0; i < disc_cards.size() && i < disc_items_.size(); i++) {
			bool near = int(i) / kDiscCols >= disc_sel / kDiscCols - 1 && int(i) / kDiscCols <= disc_sel / kDiscCols + 2;
			disc_cards[i].image = art(disc_items_[i].poster, ArtKind::PosterLarge, near);
		}
		discover_preview();
	}
	if (view == "library") {
		for (size_t i = 0; i < lib_cards.size() && i < lib_items_.size(); i++) {
			bool near = int(i) / 7 >= lib_sel / 7 - 2 && int(i) / 7 <= lib_sel / 7 + 3;
			lib_cards[i].image = art(lib_items_[i].poster, ArtKind::Poster, near);
		}
	}
	if (view == "detail") {
		d_background = art(d_meta_loaded_ && !d_meta_.background.empty() ? d_meta_.background : d_item_.background, ArtKind::Backdrop);
		d_logo = art(d_meta_loaded_ && !d_meta_.logo.empty() ? d_meta_.logo : d_item_.logo, ArtKind::LogoBox);
		for (size_t i = 0; i < d_episodes.size() && i < d_season_videos_.size(); i++) {
			bool near = std::abs(int(i) - d_episode_sel) <= 6;
			const auto& thumbnail = d_season_videos_[i]->thumbnail;
			d_episodes[i].thumb = art(thumbnail.empty() ? d_item_.background : thumbnail, ArtKind::Thumb, near);
		}
	}
	if (view == "addons")
		for (size_t i = 0; i < addon_rows.size() && i < addons_.size(); i++)
			addon_rows[i].logo = art(jstr(addons_[i]->manifest, "logo"), ArtKind::Icon);
	if (launch_visible) {
		launch_image = w_offline_ ? w_download_background_ : art(w_item_.background, ArtKind::Background);
		launch_logo = w_offline_ ? w_download_logo_ : art(w_item_.logo, ArtKind::LaunchLogo);
	}
	dirty_all();
}

bool App::visible_art_missing() const {
	if (login_visible) return false;
	if (launch_visible) return !w_offline_ && ((!w_item_.background.empty() && launch_image.empty()) ||
	                           (!w_item_.logo.empty() && launch_logo.empty()));
	if (watching_) return false;
	auto posters_missing = [](const std::vector<UiCard>& cards, const std::vector<Item>& items, int begin, int end) {
		for (int i = std::max(0, begin); i < end && i < int(cards.size()) && i < int(items.size()); ++i)
			if (cards[i].image.empty() && !items[i].poster.empty()) return true;
		return false;
	};
	if (view == "home" || view == "search") {
		const auto& rows = view == "home" ? home_rows : search_rows;
		const auto& source = view == "home" ? board_ : search_;
		const auto& mapping = view == "home" ? home_map_ : search_map_;
		const int selected = view == "home" ? home_row : search_row;
		const int col = view == "home" ? home_col : search_col;
		for (int row = std::max(0, selected - 1); row <= selected + 1 && row < int(rows.size()) && row < int(mapping.size()); ++row) {
			if (mapping[row] < 0 || mapping[row] >= int(source.size())) continue;
			const int focus = row == selected ? col : 0;
			if (posters_missing(rows[row].cards, source[mapping[row]].items, focus - 2, focus + 9)) return true;
		}
	} else if (view == "discover") {
		if (disc_sel >= 0 && disc_sel < int(disc_items_.size())) {
			const auto& item = disc_items_[disc_sel];
			if (!item.logo.empty() && dp_logo.empty()) return true;
		}
		const int row = disc_sel / kDiscCols;
		return posters_missing(disc_cards, disc_items_, (row - 1) * kDiscCols, (row + 3) * kDiscCols);
	} else if (view == "library") {
		const int row = lib_sel / 7;
		return posters_missing(lib_cards, lib_items_, (row - 1) * 7, (row + 3) * 7);
	} else if (view == "detail") {
		const auto& background = d_meta_loaded_ && !d_meta_.background.empty() ? d_meta_.background : d_item_.background;
		const auto& logo = d_meta_loaded_ && !d_meta_.logo.empty() ? d_meta_.logo : d_item_.logo;
		if ((!background.empty() && d_background.empty()) || (!logo.empty() && d_logo.empty())) return true;
		if (d_series && d_zone != "streams") {
			for (int i = std::max(0, d_episode_sel - 6); i <= d_episode_sel + 6 && i < int(d_episodes.size()) && i < int(d_season_videos_.size()); ++i)
				if (d_episodes[i].thumb.empty() && (!d_season_videos_[i]->thumbnail.empty() || !d_item_.background.empty())) return true;
		}
	} else if (view == "addons") {
		for (int i = std::max(0, (addon_sel / kAddonCols - 1) * kAddonCols);
		     i < (addon_sel / kAddonCols + 3) * kAddonCols && i < int(addon_rows.size()) && i < int(addons_.size()); ++i)
			if (addon_rows[i].logo.empty() && !jstr(addons_[i]->manifest, "logo").empty()) return true;
	}
	return false;
}

void App::refresh_clock() {
	const std::time_t now = std::time(nullptr);
	std::tm local{};
	if (!localtime_r(&now, &local)) return;
	char value[16];
	std::snprintf(value, sizeof(value), "%02d:%02d", local.tm_hour, local.tm_min);
	const auto current_date = calendar_date(local, settings_.ui_language, settings_.date_format, settings_.date_components);
	if (clock != value || date != current_date) {
		clock = value;
		date = current_date;
		dirty_all();
	}
}

std::pair<std::string, std::string> App::ambient_artwork() const {
	if (login_visible || !settings_.controller_ambient_light) return {};
	if ((watching_ || launch_visible) && w_offline_)
		return {"download:" + w_download_id_, w_download_poster_.empty() ? w_download_background_ : w_download_poster_};
	if (view == "downloads" && download_sel >= 0 && download_sel < int(download_rows.size()))
		return {"download:" + download_rows[download_sel].id, download_rows[download_sel].image};
	const Item* item = nullptr;
	if (watching_ || launch_visible) item = &w_item_;
	else if (view == "detail") item = &d_item_;
	else if (view == "discover" && disc_sel >= 0 && disc_sel < int(disc_items_.size())) item = &disc_items_[disc_sel];
	else if (view == "library" && lib_sel >= 0 && lib_sel < int(lib_items_.size())) item = &lib_items_[lib_sel];
	else if (view == "home" || view == "search") {
		const auto& mapping = view == "home" ? home_map_ : search_map_;
		const auto& source = view == "home" ? board_ : search_;
		const int row = view == "home" ? home_row : search_row;
		const int col = view == "home" ? home_col : search_col;
		if (row >= 0 && row < int(mapping.size()) && mapping[row] >= 0 && mapping[row] < int(source.size())) {
			const auto& items = source[mapping[row]].items;
			if (col >= 0 && col < int(items.size())) item = &items[col];
		}
	}
	if (!item || item->id.empty()) return {};
	std::string path;
	for (const auto kind : {ArtKind::Poster, ArtKind::PosterLarge}) {
		path = g_art.peek_cached(item->poster, kind);
		if (!path.empty()) break;
	}
	if (path.empty())
		for (const auto kind : {ArtKind::Background, ArtKind::Backdrop, ArtKind::Still}) {
			path = g_art.peek_cached(item->background, kind);
			if (!path.empty()) break;
		}
	return {item->type + ":" + item->id, path};
}

void App::update() {
	g_tasks.drain();
	input_poll();
	vpn_tick();
	if (view == "settings" && vpn_status_display_ != vpn::status_text())
		settings_refresh();
	if (directory_picker_committing) directory_picker_tick();
	double now = now_seconds();
	if (!offline_ && !network_start_pending_ && signed_in() && now >= download_art_refresh_at_) {
		download_art_refresh_at_ = now + 2;
		refresh_download_artwork();
	}
	if (view == "downloads" && now >= download_refresh_at_) {
		download_refresh_at_ = now + 0.25;
		if (download_revision_ != downloads_.revision()) downloads_refresh();
	}

	if (now - last_clock_ > 1) {
		last_clock_ = now;
		refresh_clock();
	}
	if (!toast.empty() && now > toast_until_) {
		toast.clear();
		dirty("toast");
	}
	bool b = busy_count_ > 0 || addons_loading_;
	if (b != busy) {
		busy = b;
		dirty("busy");
	}
	if (login_visible) login_poll();
	update_install_tick();
	if (t_visible) torrent_stats_poll();
	saved_stream_tick();
	if (watching_ || launch_visible) watch_update();
	watch_next_episode_tick();
	// A row whose requests all failed has no success callback to wake it.
	// Revisit only visible missing artwork; ArtCache enforces each URL's
	// retry backoff, and a completed row stops this work automatically.
	if (now >= images_retry_at_) {
		images_retry_at_ = now + 2;
		if (visible_art_missing()) images_dirty_ = true;
	}
	if (images_dirty_ && now - images_refreshed_ > 0.25) {
		images_dirty_ = false;
		images_refreshed_ = now;
		refresh_images();
	}
	update_preview_metadata();
	refresh_home_preview();
	if (settings_pending_ && now >= settings_save_at_) flush_settings();
	all_dirty_ = false;
}
