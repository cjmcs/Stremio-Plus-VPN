// Stremio - account linking and text entry state.
#include <algorithm>
#include <cmath>
#include "app.h"
#include "account_link_session.h"
#include "vpn.h"

// ---------------------------------------------------------------------------
// Sign in with a code

namespace {
// The Link API has no TTL field. This is the application's own pairing
// window; an expired screen cannot accept a late approval from its old poll.
constexpr int kLinkWindowSeconds = 5 * 60;

void discard_link_session(const account_link::Result& result) {
    // A cancelled/expired login must not leave a newly created device session
    // behind. Never revoke the credential originally returned by link/read.
    if (result.stage != account_link::Stage::Ready || !result.separately_issued) return;
    const auto key = result.key;
    g_tasks.run([key]() { api_logout(key); });
}
}

void App::request_login_code() {
	if (login_visible && login_state != LoginState::loading) login_start();
}

void App::login_start() {
	if (!account_profiles_.valid()) return;
	int gen = ++login_gen_;
	login_visible = true;
	login_state = LoginState::loading;
	login_seconds_remaining = 0;
	login_code.clear();
	login_code_raw_.clear();
	login_qr_url_.clear();
	login_qr.clear();
	login_link = "link.stremio.com";
	login_status = "Loading...";
	login_polling_ = false;
	dirty_all();
	bg<LinkCode>([]() { return link_create(); },
	             [this, gen](LinkCode& lc) {
		             if (gen != login_gen_ || !login_visible) return;
		             if (!lc.ok) {
			             login_state = LoginState::error;
			             login_status = "Could not get a code: " + lc.error;
			             dirty_all();
			             return;
		             }
		             login_state = LoginState::ready;
		             login_code_raw_ = lc.code;
		             login_code = lc.code;
		             std::string shown = lc.link;
		             if (starts_with(shown, "https://")) shown = shown.substr(8);
		             login_link = shown;
		             login_qr_url_ = "https://link.stremio.com/qr?data=" + url_encode(lc.link);
		             login_qr = art(login_qr_url_, ArtKind::Qr);
		             login_status = "Waiting for you to approve the sign-in on your phone or computer...";
		             login_next_poll_ = now_seconds() + 3;
		             login_seconds_remaining = kLinkWindowSeconds;
		             login_expires_ = now_seconds() + kLinkWindowSeconds;
		             dirty_all();
	             });
}

void App::login_poll() {
	if (!login_visible || login_state != LoginState::ready) return;
	const double now = now_seconds();
	const int remaining = std::max(0, static_cast<int>(std::ceil(login_expires_ - now)));
	if (remaining != login_seconds_remaining) {
		login_seconds_remaining = remaining;
		dirty("login_seconds_remaining");
	}
	if (now >= login_expires_) {
		++login_gen_; // Discard an approval still in flight for the expired code.
		login_polling_ = false;
		login_state = LoginState::expired;
		login_status = "The sign-in code expired. Request a new link.";
		login_code_raw_.clear();
		login_code.clear();
		login_qr_url_.clear();
		login_qr.clear();
		dirty_all();
		return;
	}
	if (login_qr.empty() && !login_qr_url_.empty()) {
		// The QR image may have arrived since.
		std::string q = art(login_qr_url_, ArtKind::Qr, false);
		if (!q.empty()) {
			login_qr = q;
			dirty("login_qr");
		}
	}
	if (login_code_raw_.empty() || login_polling_ || now < login_next_poll_) return;
	login_polling_ = true;
	int gen = login_gen_;
	std::string code = login_code_raw_;
	g_tasks.run<account_link::Result>(
	    [code]() {
		    const auto approval = link_read(code);
		    return account_link::complete(approval.ok, jstr(approval.result, "authKey"),
		        [](const std::string& token) {
			        // This runs on the worker, not the UI thread. This is the
			        // official account login step after device-code approval.
			        const auto session = api_call("loginWithToken",
			            json{{"type", "LoginWithToken"}, {"token", token}});
			        return account_link::SessionReply{session.ok, jstr(session.result, "authKey")};
		        });
	    },
	    [this, gen](account_link::Result& result) {
		    if (gen != login_gen_ || !login_visible || login_state != LoginState::ready) {
			    discard_link_session(result);
			    return;
		    }
		    if (now_seconds() >= login_expires_) {
			    discard_link_session(result);
			    login_poll();
			    return;
		    }
		    login_polling_ = false;
		    login_next_poll_ = now_seconds() + 3;
		    if (result.stage == account_link::Stage::Ready) login_done(result.key);
		    else if (result.stage == account_link::Stage::Failed) {
			    // A failed exchange is not another pending approval. Clear the
			    // consumed code and offer retry, without exposing server tokens.
			    login_done("");
		    }
	    });
}

void App::login_close() {
	login_gen_++;
	login_visible = false;
	login_state = LoginState::loading;
	login_seconds_remaining = 0;
	login_polling_ = false;
	login_code_raw_.clear();
	login_code.clear();
	login_qr_url_.clear();
	login_qr.clear();
	dirty_all();
}

void App::login_done(const std::string& auth_key) {
	if (auth_key.empty()) {
		login_state = LoginState::error;
		login_seconds_remaining = 0;
		login_code_raw_.clear();
		login_code.clear();
		login_qr_url_.clear();
		login_qr.clear();
		login_status = ui_language == "it" ? "Accesso non completato. Riprova." : "Sign-in was not completed. Please try again.";
		dirty_all();
		return;
	}
	login_close();
	++account_generation_;
	account_retry_addons_ = account_retry_library_ = false; account_retry_at_ = 0; account_retry_count_ = 0;
	if (download_art_cancel_) download_art_cancel_->store(true);
	if (preview_metadata_cancel_) preview_metadata_cancel_->store(true);
	++preview_metadata_generation_;
	preview_metadata_.clear();
	preview_metadata_key_.clear();
	preview_metadata_loading_ = false;
	++library_revision_;
	library_pending_changes_.clear();
	library_write_inflight_ = false;
	library_refresh_pending_ = false;
	settings_.auth_key = auth_key;
	downloads_.set_enabled(!offline_);
	save_settings();
	// Persist the device session before exposing the signed-in screen, instead
	// of relying on the ordinary settings debounce after the browser closes.
	flush_settings(true);
	show_toast(ui_language == "it" ? "Accesso effettuato" : "Signed in");
	const int account_gen = account_generation_;
	bg<ApiResult>([auth_key]() { return api_get_user(auth_key); },
	              [this, account_gen](ApiResult& r) {
		              if (account_gen != account_generation_) return;
		              if (!r.ok) return;
		              settings_.user_email = jstr(r.result, "email");
		              user = settings_.user_email.empty() ? "" : std::string(1, char(toupper((unsigned char)settings_.user_email[0])));
		              save_settings();
		              settings_refresh();
		              show_toast("Signed in as " + settings_.user_email);
	              });
	library_.clear();
	library_loaded_ = false;
	library_initial_settled_ = false;
	load_addons();
	load_library();
	settings_refresh();
	set_view("home");
	zone = "content";
}

void App::sign_out() {
	if (next_episode_visible && watching_) watch_stop(true);
	else watch_cancel_next_episode();
	login_close(); // Invalidate every pending code/poll before removing this session.
	++account_generation_;
	account_retry_addons_ = account_retry_library_ = false; account_retry_at_ = 0; account_retry_count_ = 0;
	if (download_art_cancel_) download_art_cancel_->store(true);
	d_meta_pending_ = false;
	d_pending_video_id_.clear();
	d_stream_source_names_.clear();
	d_stream_source_urls_.clear();
	d_source_preferred_.clear();
	d_seasons.clear();
	d_season_sel = 0;
	if (preview_metadata_cancel_) preview_metadata_cancel_->store(true);
	++preview_metadata_generation_;
	preview_metadata_.clear();
	preview_metadata_key_.clear();
	preview_metadata_loading_ = false;
	++library_revision_;
	library_pending_changes_.clear();
	library_write_inflight_ = false;
	library_refresh_pending_ = false;
	std::string key = settings_.auth_key;
	if (!key.empty()) g_tasks.run([key]() { api_logout(key); });
	remove_account_caches();
	settings_.auth_key.clear();
	pause_account_downloads();
	settings_.user_email.clear();
	user.clear();
	library_.clear();
	library_loaded_ = false;
	library_initial_settled_ = false;
	save_settings();
	// Session removal must not wait for the ordinary settings debounce. The
	// epoch also prevents an older settings writer from restoring the token.
	flush_settings(true);
	show_toast(ui_language == "it" ? "Account disconnesso" : "Signed out");
	load_addons();
	settings_refresh();
	login_start();
}

void App::pause_account_downloads() {
	downloads_.set_enabled(false);
	// Device downloads remain accessible, but do not resume another profile's queue.
	for (const auto& entry : downloads_.snapshot())
		if (entry.state == DownloadState::Queued || entry.state == DownloadState::Waiting)
			downloads_.pause(entry.id);
}

std::string App::account_profile_name(const AccountProfiles::Profile& profile) const {
	return profile.id == AccountProfiles::legacy_id && ui_language == "it" ? "Predefinito" : profile.name;
}

std::string App::active_account_profile_name() const {
	for (const auto& profile : account_profiles_.entries())
		if (profile.id == account_profiles_.active()) return account_profile_name(profile);
	return {};
}

void App::open_account_profiles() {
	if (offline_ || !account_profiles_.valid()) return;
	const bool italian = ui_language == "it";
	const auto t = [italian](const char* it, const char* en) { return std::string(italian ? it : en); };
	const auto profiles = account_profiles_.entries();
	std::vector<std::string> options;
	int selected = 0;
	for (const auto& p : profiles) {
		const bool active = p.id == account_profiles_.active();
		if (active) selected = int(options.size());
		options.push_back(account_profile_name(p) + (active ? t(" (attivo)", " (active)") : ""));
	}
	const bool can_create = profiles.size() < AccountProfiles::limit;
	if (can_create) options.push_back(t("Crea profilo…", "Create profile…"));
	open_dropdown(t("Profili locali", "Local profiles"), options, selected,
	    [this, t, profiles, can_create](int index) {
		    if (can_create && size_t(index) == profiles.size()) {
			    open_input(t("Nome del profilo", "Profile name"), "", t("Nome", "Name"),
			        [this, t](const std::string& value) {
				        const std::string name = trim(value);
				        if (!AccountProfiles::valid_name(name)) {
					        show_toast(t("Inserisci un nome breve e valido.", "Enter a short, valid profile name."));
					        return;
				        }
				        if (!account_profiles_.create(data_dir_, name))
					        show_toast(t("Impossibile creare il profilo.", "Could not create the profile."));
				        settings_refresh();
				        open_account_profiles();
			        });
			    return;
		    }
		    if (index < 0 || size_t(index) >= profiles.size()) return;
		    const auto& p = profiles[size_t(index)];
		    const bool active = p.id == account_profiles_.active();
		    if (active && profiles.size() == 1) return;
		    std::vector<std::string> actions{t("Annulla", "Cancel")};
		    if (!active) actions.push_back(t("Usa questo profilo", "Switch to this profile"));
		    if (profiles.size() > 1) actions.push_back(t("Rimuovi profilo…", "Delete profile…"));
		    open_dropdown(account_profile_name(p), actions, 0,
		        [this, t, active, p](int action) {
			        if (action == 0) return;
			        if (!active && action == 1) {
				        switch_account_profile(p.id);
				        return;
			        }
			        open_dropdown(t("Rimuovere il profilo ", "Delete profile ") + account_profile_name(p) + "?",
			            {t("Annulla", "Cancel"), t("Rimuovi dati locali", "Delete local data")}, 0,
			            [this, id = p.id](int confirm) { if (confirm == 1) delete_account_profile(id); });
		        });
	    });
}

void App::switch_account_profile(const std::string& id) {
	if (offline_ || watching_ || launch_visible || download_relocation_active() ||
	    id == account_profiles_.active() || !account_profiles_.contains(id)) return;
	save_settings(); // Invalidate the old asynchronous settings writer before committing the selection.
	if (!flush_settings(true) || !persist_progress() || !account_profiles_.select(data_dir_, id)) {
		show_toast(ui_language == "it" ? "Impossibile cambiare profilo." : "Could not switch profiles.");
		return;
	}
	reload_account_profile();
}

void App::delete_account_profile(const std::string& id) {
	if (offline_ || watching_ || launch_visible || download_relocation_active() || !account_profiles_.contains(id)) return;
	if (account_profiles_.entries().size() < 2) return;
	const bool was_active = id == account_profiles_.active();
	save_settings();
	if (!flush_settings(true) || !account_profiles_.erase(data_dir_, id)) {
		show_toast(ui_language == "it" ? "Impossibile rimuovere il profilo." : "Could not delete the profile.");
		return;
	}
	if (was_active) reload_account_profile();
	const auto remove_file = [](const std::string& path) {
		return ::unlink(path.c_str()) == 0 || errno == ENOENT;
	};
	const auto progress_path = AccountProfiles::progress_path(data_dir_, id);
	bool cleaned = remove_file(progress_path);
	if (!remove_file(progress_path + ".tmp")) cleaned = false;
	if (id == AccountProfiles::legacy_id) {
		save_settings();
		if (!flush_settings(true)) cleaned = false;
	} else {
		const auto account_path = AccountProfiles::account_path(data_dir_, id);
		if (!remove_file(account_path)) cleaned = false;
		if (!remove_file(account_path + ".tmp")) cleaned = false;
		if (::rmdir(AccountProfiles::directory(data_dir_, id).c_str()) != 0 && errno != ENOENT) cleaned = false;
	}
	if (!cleaned)
		show_toast(ui_language == "it" ? "Profilo rimosso, ma non tutti i dati sono stati cancellati."
		                               : "Profile removed, but some local data could not be deleted.");
	settings_refresh();
}

void App::reload_account_profile() {
	login_close();
	++account_generation_;
	account_retry_addons_ = account_retry_library_ = false; account_retry_at_ = 0; account_retry_count_ = 0;
	++addons_gen_; ++home_gen_; ++search_gen_; ++disc_gen_; ++d_gen_; ++d_meta_gen_;
	++preview_metadata_generation_;
	for (auto* cancel : {&home_cancel_, &search_cancel_, &disc_cancel_, &d_stream_cancel_, &d_meta_cancel_,
	                     &preview_metadata_cancel_, &download_art_cancel_})
		if (*cancel) (*cancel)->store(true);
	++*settings_io_epoch_;
	settings_pending_ = false;
	pause_account_downloads();
	progress_.clear(); video_progress_.clear(); watched_.clear();
	library_.clear(); library_loaded_ = false; library_initial_settled_ = false;
	++library_revision_;
	library_pending_changes_.clear();
	library_write_inflight_ = false; library_refresh_pending_ = false;
	lib_type_.clear(); lib_chip = lib_sel = 0;
	addons_.clear(); addon_rows.clear(); addon_sel = 0; addons_loading_ = false;
	home_startup_.cancel();
	board_.clear(); home_map_.clear(); home_rows.clear(); home_row = home_col = 0;
	strip_first_.clear();
	banner.clear();
	home_preview_name.clear(); home_preview_background.clear(); home_preview_logo.clear();
	home_preview_description.clear(); home_preview_meta.clear();
	search_.clear(); search_map_.clear(); search_rows.clear(); search_row = search_col = search_pending_ = 0;
	search_query.clear(); search_status.clear();
	disc_catalogs_.clear(); disc_types_.clear(); disc_type_.clear(); disc_filter_catalog_key_.clear();
	disc_items_.clear(); disc_cards.clear(); disc_chips.clear(); disc_loading_ = false;
	disc_sel = disc_chip = 0;
	dp_name.clear(); dp_logo.clear(); dp_still.clear(); dp_runtime.clear(); dp_year.clear();
	dp_imdb.clear(); dp_genres.clear(); dp_desc.clear(); dp_cast.clear(); dp_directors.clear();
	d_meta_pending_ = false; d_pending_video_id_.clear(); d_source_preferred_.clear();
	d_stream_list_.clear(); d_stream_buckets_.clear(); d_streams.clear();
	d_stream_source_names_.clear(); d_stream_source_urls_.clear(); d_source_urls_.clear(); d_sources.clear();
	preview_metadata_.clear(); preview_metadata_key_.clear(); preview_metadata_loading_ = false;
	g_art.clear_queue();
	json legacy;
	if (account_profiles_.active() == AccountProfiles::legacy_id)
		load_json(data_dir_ + "/settings.json", legacy);
	load_profile_account(legacy);
	load_progress();
	user = settings_.user_email.empty() ? "" : std::string(1, char(toupper((unsigned char)settings_.user_email[0])));
	show_toast({});
	library_refresh();
	settings_refresh();
	downloads_.set_enabled(signed_in());
	network_start_pending_ = vpn::enabled() && !vpn::healthy();
	if (!network_start_pending_) {
		load_addons();
		if (signed_in()) load_library();
	}
	dirty_all();
}

// ---------------------------------------------------------------------------
// Text entry

// Keyboard state is rendered by ps5-homebrew-ui on the same OpenGL surface.
void App::open_input(const std::string& title, const std::string& value, const std::string& hint,
                     std::function<void(const std::string&)> done) {
    input_title = title;
    input_hint = hint;
    input_value = value;
    input_done_ = std::move(done);
    input_visible_ = true;
    input_opened_ = now_seconds();
    dirty_all();
}

void App::input_finish(bool ok) {
    input_visible_ = false;
    auto fn = std::move(input_done_);
    input_done_ = nullptr;
    const std::string value = input_value;
    dirty_all();
    if (ok && fn) fn(value);
}

void App::input_submit() { if (input_visible_) input_finish(true); }
void App::input_poll() {}
