// SPDX-License-Identifier: GPL-3.0-or-later
#include "app.h"

#include "http.h"
#include "self_update.h"
#include "sha256.h"
#include "util.h"

#include <cerrno>
#include <exception>
#include <fcntl.h>
#include <unistd.h>

namespace {
using release_update::Status;
constexpr char kTitle[] = "PPSA74126";

struct InstallResult {
	bool ok = false;
	std::string error, tag;
};
}

struct App::UpdateInstall {
	std::atomic<uint64_t> received{0};
	std::atomic<uint64_t> total{0};
	std::atomic<bool> installing{false};
	std::atomic<bool> cancel{false};
};

std::string App::update_check_status() const {
	const bool italian = settings_.ui_language != "en";
	if (offline_) return italian ? "Non disponibile offline" : "Unavailable offline";
	if (update_exit_at_ > 0) return italian ? "Installato: riavvio…" : "Installed: restarting…";
	if (update_install_) {
		if (update_install_->installing) return italian ? "Installazione…" : "Installing…";
		const uint64_t total = update_install_->total, received = update_install_->received;
		const int percent = total ? int(received * 100 / total) : 0;
		return (italian ? "Download " : "Downloading ") + std::to_string(percent) + "%";
	}
	switch (update_check_.status) {
	case Status::unchecked:
		return "v" STREMIO_VERSION;
	case Status::checking:
		return italian ? "Controllo in corso…" : "Checking…";
	case Status::available:
		return update_check_.tag + (italian ? " disponibile" : " available");
	case Status::current:
		return italian ? "Nessun aggiornamento" : "No update needed";
	case Status::no_stable_release:
		return italian ? "Nessuna versione stabile" : "No stable release";
	case Status::unavailable:
		return italian ? "GitHub non raggiungibile" : "Could not check GitHub";
	case Status::invalid_metadata:
		return italian ? "Dati della versione non validi" : "Invalid release metadata";
	}
	return {};
}

void App::activate_update_check() {
	if (update_exit_at_ > 0) return;
	if (update_install_) {
		const bool italian = settings_.ui_language != "en";
		if (update_install_->installing) return;
		open_dropdown(italian ? "Aggiornamento in corso" : "Update in progress",
		              {italian ? "Continua" : "Continue", italian ? "Annulla il download" : "Cancel download"}, 0,
		              [this](int selected) { if (selected == 1) cancel_update_install(); });
		return;
	}
	if (update_check_.status == Status::available) show_update_offer();
	else check_for_updates();
}

void App::check_for_updates() {
	if (offline_ || update_check_.status == Status::checking) return;
	update_check_ = {Status::checking};
	const auto cancel = update_check_cancel_ = std::make_shared<std::atomic<bool>>(false);
	settings_refresh();
	g_tasks.run<release_update::Result>([cancel] {
		try { return release_update::check(STREMIO_VERSION, cancel.get()); }
		catch (const std::exception&) { return release_update::Result{Status::unavailable}; }
	}, [this](release_update::Result& result) {
		update_check_cancel_.reset();
		update_check_ = std::move(result);
		if (view != "settings") return;
		settings_refresh();
		if (zone != "content" || dd_visible || login_visible || input_visible_ ||
		    directory_picker_visible || download_directory_notice ||
		    s_rows[s_sel].id != "check_updates") return;
		if (update_check_.status == Status::available) show_update_offer();
		else show_toast(update_check_status());
	});
}

void App::show_update_instructions() {
	const bool italian = settings_.ui_language != "en";
	std::string message = italian
		? "Su un computer, apri la pagina e scegli la versione " + update_check_.tag + ":\n"
		: "On a computer, open this page and select " + update_check_.tag + ":\n";
	message += release_update::kReleasesPage;
	message += italian
		? "\nScarica il file supportato dal tuo loader PS5. Verifica l'hash SHA-256 (due righe per file):"
		: "\nDownload the file supported by your PS5 loader. Verify its SHA-256 (two lines per file):";
	for (const auto& package : update_check_.packages)
		message += "\n" + package.name + ":\n" + package.sha256.substr(0, 32) + "\n" + package.sha256.substr(32);
	message += italian
		? "\nFai un backup di /data/Stremio. Chiudi l'app e installa con il tuo loader, senza eliminare /data/Stremio."
		: "\nBack up /data/Stremio. Close the app and install with your loader without deleting /data/Stremio.";
	open_dropdown(italian ? "Aggiornamento manuale" : "Manual update",
	              {"OK", italian ? "Controlla di nuovo" : "Check again"}, 0,
	              [this](int selected) { if (selected == 1) check_for_updates(); }, message);
}

void App::show_update_offer() {
	const bool italian = settings_.ui_language != "en";
	const std::string message = italian
		? "Stremio Plus scarica " + update_check_.tag + " da GitHub (attraverso la VPN se attiva), verifica "
		  "l'hash SHA-256 e sostituisce questa installazione. Account, impostazioni e download in /data/Stremio "
		  "restano invariati. Al termine l'app si chiude: riaprila dalla schermata Home."
		: "Stremio Plus downloads " + update_check_.tag + " from GitHub (through the VPN when enabled), verifies "
		  "its SHA-256 and replaces this installation. Your account, settings and downloads in /data/Stremio are "
		  "kept. The app closes when it finishes: start it again from the home screen.";
	open_dropdown(italian ? "Aggiornamento " + update_check_.tag : "Update " + update_check_.tag,
	              {italian ? "Installa ora" : "Install now", italian ? "Istruzioni manuali" : "Manual steps",
	               italian ? "Non ora" : "Not now"}, 0,
	              [this](int selected) {
		              if (selected == 0) install_update();
		              else if (selected == 1) show_update_instructions();
	              }, message);
}

void App::cancel_update_install() {
	if (update_install_) update_install_->cancel = true;
}

void App::update_install_tick() {
	if (update_exit_at_ > 0 && now_seconds() >= update_exit_at_) exit_ = true;
	if (!update_install_ || view != "settings") return;
	const uint64_t total = update_install_->total;
	const int shown = update_install_->installing ? 101 : total ? int(update_install_->received * 100 / total) : 0;
	if (shown == update_install_shown_) return;
	update_install_shown_ = shown;
	settings_refresh();
}

void App::install_update() {
	if (offline_ || update_install_ || update_check_.status != Status::available) return;
	const auto job = update_install_ = std::make_shared<UpdateInstall>();
	update_install_shown_ = -1;
	const auto release = update_check_;
	const std::string app_dir = base_dir_;
	settings_refresh();
	g_tasks.run<InstallResult>([job, release, app_dir]() -> InstallResult {
		InstallResult result;
		result.tag = release.tag;
		try {
			const auto target = self_update::locate(app_dir, kTitle);
			if (target.layout == self_update::Layout::none) { result.error = target.error; return result; }
			const release_update::Package* package = nullptr;
			for (const auto& candidate : release.packages)
				if (candidate.name == target.asset()) package = &candidate;
			if (!package) { result.error = "This release has no " + target.asset() + "."; return result; }
			if (!self_update::prepare_work(target.work)) {
				result.error = "Cannot write to " + target.work + ".";
				return result;
			}
			dlog("update: %s into %s (%s)", release.tag.c_str(), target.installed().c_str(), package->name.c_str());
			job->total = package->size;
			const std::string file = target.work + (target.layout == self_update::Layout::image
			                                        ? "/download.ffpfsc" : "/download.zip");
			const int fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
			if (fd < 0) { result.error = "Cannot write to " + target.work + "."; return result; }
			Sha256 hash;
			bool written = true;
			const auto response = http_download(package->url(), [&](const char* data, size_t size) {
				hash.add(data, size);
				for (size_t done = 0; done < size;) {
					const ssize_t n = ::write(fd, data + done, size - done);
					if (n <= 0) { written = false; return false; }
					done += size_t(n);
				}
				job->received += size;
				return true;
			}, package->size, &job->cancel);
			const bool synced = ::fsync(fd) == 0;
			::close(fd);
			const auto discard = [&] { ::unlink(file.c_str()); };
			if (job->cancel) { discard(); result.error = "cancelled"; return result; }
			if (!written || !synced) {
				discard();
				result.error = "The update could not be saved. Is there enough free space?";
				return result;
			}
			if (!response.ok() || job->received != package->size) {
				discard();
				result.error = "The download failed (" + (response.ok() ? std::string("incomplete") : response.describe()) + ").";
				return result;
			}
			if (hash.hex() != package->sha256) {
				discard();
				result.error = "The download does not match the release checksum.";
				return result;
			}
			job->installing = true;
			std::string error;
			if (target.layout == self_update::Layout::folder) {
				error = self_update::unpack_zip(file, target.work + "/new", kTitle);
				discard();
				if (error.empty()) error = self_update::swap_folder(target, kTitle);
				if (!error.empty()) self_update::prepare_work(target.work);
			} else {
				error = self_update::swap_image(target, kTitle);
				if (!error.empty()) discard();
			}
			dlog("update: %s", error.empty() ? "installed" : error.c_str());
			result.error = error;
			result.ok = error.empty();
		} catch (const std::exception&) {
			result.error = "The update stopped unexpectedly.";
		}
		return result;
	}, [this, job](InstallResult& result) {
		if (update_install_ == job) update_install_.reset();
		const bool italian = settings_.ui_language != "en";
		if (result.ok) {
			update_exit_at_ = now_seconds() + 10;
			open_dropdown(italian ? "Aggiornamento installato" : "Update installed",
			              {italian ? "Chiudi Stremio Plus" : "Close Stremio Plus"}, 0,
			              [this](int) { exit_ = true; },
			              italian ? result.tag + " è installato. L'app si chiude tra pochi secondi: riaprila dalla schermata Home. "
			                                     "Se non si apre, riavvia la PS5."
			                      : result.tag + " is installed. The app closes in a few seconds: start it again from the home screen. "
			                                     "If it does not open, restart the PS5.");
		} else if (result.error == "cancelled") {
			show_toast(italian ? "Aggiornamento annullato" : "Update cancelled");
		} else {
			open_dropdown(italian ? "Aggiornamento non riuscito" : "Update failed",
			              {"OK", italian ? "Istruzioni manuali" : "Manual steps"}, 0,
			              [this](int selected) { if (selected == 1) show_update_instructions(); },
			              result.error + (italian ? "\nL'installazione attuale non è stata modificata."
			                                      : "\nThe current installation was not changed."));
		}
		if (view == "settings") settings_refresh();
	});
}
