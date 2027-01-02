// Stremio - persistent, typed settings for the native homebrew UI.
// Copyright (C) 2026 Stremio PS5 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "app.h"
#include "calendar_date.h"
#include "download_directory.h"
#include "ui_language.h"
#include "http.h"
#include "net_transport.h"
#include "tasks.h"
#include "vpn.h"
#include "vpn_config.h"
#include "vpn_speed_test.h"
#include "torrent/engine.h"
#include "torbox.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <algorithm>
#include <cmath>
#include <cerrno>
#include <cstdlib>
#include <exception>

namespace {
enum Row {
    Account, AccountProfilesRow, Language, DateComponents, DateFormat, TorrentSpeed, DownloadDirectory, SubLangs, AutoSubs, SubSize,
    SubBackground, SubColor, SubEffect, SubFont, SubDelay,
    AudioLangs, Autoplay, NextEpisodeDelay, SeekStep, ShoulderSeekStep, Resolution, ReducedMotion, Contrast,
    ControllerLight, Sounds, Volume, Statistics, Addons, Reload, DiagServer, Exit,
    AudioPassthrough, DisplayRefresh, HdrOutput, Vpn, VpnConfig, VpnConnection, VpnSpeedTest,
    VpnForwardedPort, VpnTunnelTcpPort, VpnTunnelUdpPort,
    CheckUpdates, TorBox, PlayerEngine, Count
};

struct LanguageChoice { const char* code; const char* italian; const char* english; };
constexpr LanguageChoice languages[] = {
    {"ita", "Italiano", "Italian"}, {"eng", "Inglese", "English"},
    {"fre", "Francese", "French"}, {"ger", "Tedesco", "German"},
    {"spa", "Spagnolo", "Spanish"}, {"por", "Portoghese", "Portuguese"},
    {"pob", "Portoghese (Brasile)", "Portuguese (Brazil)"},
    {"alb", "Albanese", "Albanian"}, {"ara", "Arabo", "Arabic"},
    {"bos", "Bosniaco", "Bosnian"}, {"bul", "Bulgaro", "Bulgarian"},
    {"cat", "Catalano", "Catalan"}, {"cze", "Ceco", "Czech"},
    {"chi", "Cinese", "Chinese"}, {"kor", "Coreano", "Korean"},
    {"hrv", "Croato", "Croatian"}, {"dan", "Danese", "Danish"},
    {"heb", "Ebraico", "Hebrew"}, {"est", "Estone", "Estonian"},
    {"fin", "Finlandese", "Finnish"}, {"jpn", "Giapponese", "Japanese"},
    {"gre", "Greco", "Greek"}, {"hin", "Hindi", "Hindi"},
    {"ind", "Indonesiano", "Indonesian"}, {"lav", "Lettone", "Latvian"},
    {"lit", "Lituano", "Lithuanian"}, {"mac", "Macedone", "Macedonian"},
    {"may", "Malese", "Malay"}, {"nor", "Norvegese", "Norwegian"},
    {"dut", "Olandese", "Dutch"}, {"per", "Persiano", "Persian"},
    {"pol", "Polacco", "Polish"}, {"rum", "Rumeno", "Romanian"},
    {"rus", "Russo", "Russian"}, {"srp", "Serbo", "Serbian"},
    {"slo", "Slovacco", "Slovak"}, {"slv", "Sloveno", "Slovenian"},
    {"swe", "Svedese", "Swedish"}, {"tha", "Thailandese", "Thai"},
    {"tur", "Turco", "Turkish"}, {"ukr", "Ucraino", "Ukrainian"},
    {"hun", "Ungherese", "Hungarian"}, {"vie", "Vietnamita", "Vietnamese"}
};
constexpr int next_episode_delays[] = {5, 10, 15, 30, 60, 120};

std::string byte_count(uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double value = double(bytes);
    int unit = 0;
    while (value >= 1024 && unit < 4) { value /= 1024; ++unit; }
    char text[32];
    std::snprintf(text, sizeof(text), unit ? "%.1f %s" : "%.0f %s", value, units[unit]);
    return text;
}

std::string vpn_state_label(vpn::State state, bool italian) {
    switch (state) {
    case vpn::State::Disabled: return italian ? "VPN disattivata" : "VPN disabled";
    case vpn::State::Connecting: return italian ? "Connessione…" : "Connecting";
    case vpn::State::Connected: return italian ? "Connessa" : "Connected";
    case vpn::State::Reconnecting: return italian ? "Riconnessione…" : "Reconnecting";
    case vpn::State::Blocked: return italian ? "Bloccata — nessuna connessione protetta" : "Blocked — no protected connection";
    case vpn::State::InvalidConfig: return italian ? "Configurazione non valida" : "Invalid configuration";
    }
    return "";
}

std::string reachability_label(vpn::Reachability value, bool italian) {
    switch (value) {
    case vpn::Reachability::NotForwarded: return italian ? "nessuna porta inoltrata (solo in uscita)" : "no forwarded port (outgoing only)";
    case vpn::Reachability::Unverified: return italian ? "non ancora verificata (nessun traffico in ingresso ricevuto)"
                                                      : "not yet verified (no incoming traffic received)";
    case vpn::Reachability::Verified: return italian ? "raggiungibile (traffico in ingresso ricevuto)" : "reachable (incoming traffic received)";
    }
    return "";
}

std::string config_directory() {
    const std::string path = vpn::config_path();
    const size_t slash = path.rfind('/');
    return slash == std::string::npos ? std::string() : path.substr(0, slash);
}

std::string relocation_error(const std::string& error, bool italian) {
    int code = 0;
    const auto marker = error.find("(errno ");
    if (marker != std::string::npos) code = static_cast<int>(std::strtol(error.c_str() + marker + 7, nullptr, 10));
    if (code == ENOSPC || code == EDQUOT)
        return italian ? "Spazio insufficiente. Libera spazio sull'unità e riprova in questa cartella."
                       : "Not enough space. Free space on the drive and retry in this folder.";
    if (code == EROFS)
        return italian ? "L'unità è di sola lettura. Rendila scrivibile e riprova in questa cartella."
                       : "The drive is read-only. Make it writable and retry in this folder.";
    if (code == ENOENT || code == ENODEV || code == ENXIO)
        return italian ? "L'unità o la cartella non è disponibile. Ricollega l'unità e riprova in questa cartella."
                       : "The drive or folder is unavailable. Reconnect the drive and retry in this folder.";
    if (code == EACCES || code == EPERM)
        return italian ? "Accesso alla cartella negato. Controlla i permessi e riprova in questa cartella."
                       : "Folder access was denied. Check its permissions and retry in this folder.";
    if (code == EBUSY || code == ETIMEDOUT)
        return italian ? "Il disco è ancora occupato o non ha risposto. Attendi e riprova in questa cartella."
                       : "The drive is still busy or did not respond. Wait and retry in this folder.";
    if (code == EEXIST)
        return italian ? "Un file nella destinazione è in conflitto. Controlla la cartella e riprova."
                       : "A file conflicts with the destination. Check the folder and retry.";
    if (code == ELOOP || code == ENOTDIR || code == EINVAL || code == ENAMETOOLONG)
        return italian ? "Scegli una cartella valida, senza collegamenti simbolici."
                       : "Choose a valid folder without symbolic links.";
    if (error.find("relocation is pending") != std::string::npos)
        return italian ? "Lo spostamento deve essere completato. Riprova nella stessa destinazione."
                       : "The move needs to be completed. Retry the same destination.";
    if (error.find("relocation is in progress") != std::string::npos)
        return italian ? "Spostamento in corso. Attendi il completamento."
                       : "Downloads are being moved. Wait for the move to finish.";
    return italian ? "Impossibile completare lo spostamento. Riprova in questa cartella."
                   : "Could not complete the move. Retry in this folder.";
}

std::string language_label(const std::string& code, bool italian) {
    for (const auto& lang : languages)
        if (code == lang.code) return italian ? lang.italian : lang.english;
    return language_name(code);
}

std::vector<std::string> selected_languages(const std::string& value) {
    std::vector<std::string> selected;
    for (const auto& part : split(value, ',')) {
        const auto code = language_to_iso639_2(part);
        if (code.empty() || code == "-" || std::find(selected.begin(), selected.end(), code) != selected.end()) continue;
        selected.push_back(code);
    }
    return selected;
}

std::string language_summary(const std::string& value, bool italian, bool subtitles = false) {
    const auto selected = selected_languages(value);
    if (selected.empty()) return subtitles ? (italian ? "Selezione manuale" : "Manual selection")
                                          : (italian ? "Predefinite del video" : "Video defaults");
    std::vector<std::string> names;
    for (const auto& code : selected) names.push_back(language_label(code, italian));
    return join(names, ", ");
}
}

void App::enter_settings() {
    settings_refresh();
}

void App::settings_refresh() {
    const bool italian = settings_.ui_language != "en";
    const auto t = [italian](const char* it, const char* en) { return std::string(italian ? it : en); };
    s_rows.assign(Count, UiSetting{});
    auto row = [&](int i, const char* id, std::string label, std::string hint, std::string value = "") -> UiSetting& {
        auto& r = s_rows[i]; r.id = id; r.label = std::move(label); r.hint = std::move(hint); r.value = std::move(value);
        return r;
    };
    auto toggle = [&](int i, bool enabled) {
        auto& r = s_rows[i]; r.kind = "toggle"; r.on = enabled; r.number = enabled ? 1.0f : 0.0f;
        r.value = enabled ? t("Attivo", "On") : t("Disattivo", "Off");
    };
    auto choice = [&](int i, std::vector<std::string> values, int selected) {
        auto& r = s_rows[i]; r.kind = "choice"; r.options = std::move(values); r.selected = selected;
        r.number = float(selected); r.value = r.options.at(size_t(selected));
    };
    auto slider = [&](int i, float value, float lo, float hi, float step, const char* unit) {
        auto& r = s_rows[i]; r.kind = "slider"; r.number = value; r.minimum = lo; r.maximum = hi; r.step = step;
        r.value = std::to_string(int(value)) + unit;
    };
    row(Account, "account", signed_in() ? t("Esci dall'account", "Sign out") : t("Account Stremio", "Stremio account"),
        signed_in() ? t("Disconnetti questa PS5 dal tuo account Stremio.", "Sign this PS5 out of your Stremio account.")
                    : t("Accedi dal telefono con QR o codice. Le password non si inseriscono sulla TV.", "Sign in from your phone with a QR or link code."),
        signed_in() ? settings_.user_email
                    : t("Accedi", "Sign in")).enabled = account_profiles_.valid();
    row(AccountProfilesRow, "account_profiles", t("Profili locali", "Local profiles"),
        t("Crea, cambia o rimuovi profili. Ogni profilo ha il proprio account e i propri progressi.",
          "Create, switch or remove profiles. Each profile has its own account and watch history."),
        account_profiles_.valid() ? active_account_profile_name()
                                  : t("Errore di archiviazione", "Storage error")).enabled = !offline_ && account_profiles_.valid();
    row(Language, "ui_language", t("Lingua dell'interfaccia", "Interface language"), "");
    choice(Language, {t("Automatico (sistema)", "Automatic (system)"), "English", "Italiano"},
        settings_.ui_language_mode == "en" ? 1 : settings_.ui_language_mode == "it" ? 2 : 0);
    row(DateComponents, "date_components", t("Elementi della data", "Date components"),
        t("Scegli giorno della settimana, giorno, mese e anno. Senza selezioni la data è nascosta.",
          "Choose weekday, day, month and year. No selections hides the date."),
        settings_.date_components ? calendar_date_now(settings_.ui_language, settings_.date_format, settings_.date_components)
                                  : t("Nascosta", "Hidden")).kind = "checklist";
    row(DateFormat, "date_format", t("Formato della data", "Date format"),
        t("Anteprima: ", "Preview: ") + calendar_date_now(settings_.ui_language, settings_.date_format,
            settings_.date_components ? settings_.date_components : kAllDateComponents));
    choice(DateFormat, {t("Breve", "Short"), t("Esteso", "Long"), t("Numerico", "Numeric"), "ISO"},
        settings_.date_format == "long" ? 1 : settings_.date_format == "numeric" ? 2 : settings_.date_format == "iso" ? 3 : 0);
    row(TorrentSpeed, "torrent_speed_profile", t("Profilo torrent", "Torrent profile"),
        t("Prestazioni del motore integrato. Ultra veloce è il profilo massimo.",
          "Built-in engine performance. Ultra fast is the maximum profile."));
    choice(TorrentSpeed, {t("Bilanciato", "Balanced"), t("Veloce", "Fast"), t("Ultra veloce", "Ultra fast")},
           std::clamp(settings_.torrent_speed_profile, 0, 2));
    row(DownloadDirectory, "download_directory", t("Cartella dei download", "Download folder"),
        t("Scegli dove salvare i video. Se cambi cartella, i download vengono spostati nella nuova destinazione.",
          "Choose where videos are saved. Changing the folder moves your downloads to the new destination."),
        settings_.download_directory.empty() ? t("Non selezionata", "Not selected") : settings_.download_directory);
    row(SubLangs, "subtitle_languages", t("Lingue dei sottotitoli", "Subtitle languages"),
        t("Le lingue selezionate sono preferite nell'ordine di scelta.", "Selected languages are preferred in the order you choose them."),
        language_summary(settings_.subtitle_langs, italian, true)).kind = "checklist";
    row(AutoSubs, "auto_subtitles", t("Sottotitoli automatici", "Automatic subtitles"),
        t("Scegli la prima traccia disponibile nella lingua preferita.", "Select the first available subtitle in your preferred language.")); toggle(AutoSubs, settings_.auto_subtitles);
    row(SubSize, "subtitle_size", t("Dimensione sottotitoli", "Subtitle size"), "");
    choice(SubSize, {t("Piccola", "Small"), t("Media", "Medium"), t("Grande", "Large")}, settings_.sub_size == "sub-s" ? 0 : settings_.sub_size == "sub-l" ? 2 : 1);
    row(SubBackground, "subtitle_background_opacity", t("Opacità sfondo sottotitoli", "Subtitle background opacity"),
        t("Da trasparente a coprente. L'anteprima si aggiorna subito.", "From transparent to opaque. The preview updates immediately."));
    slider(SubBackground, float(settings_.sub_background_opacity), 0, 100, 5, "%");
    row(SubColor, "subtitle_color", t("Colore sottotitoli", "Subtitle color"), "");
    choice(SubColor, {t("Bianco", "White"), t("Giallo", "Yellow"), t("Verde", "Green"), t("Ciano", "Cyan")},
        settings_.sub_color == "yellow" ? 1 : settings_.sub_color == "green" ? 2 : settings_.sub_color == "cyan" ? 3 : 0);
    row(SubEffect, "subtitle_effect", t("Effetto sottotitoli", "Subtitle effect"), "");
    choice(SubEffect, {t("Nessuno", "None"), t("Contorno", "Outline"), t("Ombra", "Shadow"), t("Rilievo", "Raised"), t("Inciso", "Depressed")},
        settings_.sub_effect == "none" ? 0 : settings_.sub_effect == "outline" ? 1 : settings_.sub_effect == "raised" ? 3 : settings_.sub_effect == "depressed" ? 4 : 2);
    row(SubFont, "subtitle_font", t("Font sottotitoli", "Subtitle font"), "");
    choice(SubFont, {"DejaVu Sans", "DejaVu Serif", "DejaVu Sans Mono"},
        settings_.sub_font == "serif" ? 1 : settings_.sub_font == "mono" ? 2 : 0);
    row(SubDelay, "subtitle_offset_ms", t("Sincronizzazione sottotitoli", "Subtitle timing"),
        t("Valori positivi ritardano il testo. Regolabile anche durante la riproduzione.", "Positive values delay subtitles. Also adjustable during playback."));
    slider(SubDelay, float(settings_.subtitle_offset_ms), -10000, 10000, 250, " ms");
    row(AudioLangs, "audio_languages", t("Lingue audio", "Audio languages"),
        t("Le lingue selezionate sono preferite nell'ordine di scelta. Senza selezioni viene usata la traccia predefinita.",
          "Selected languages are preferred in the order you choose them. No selection uses the default track."),
        language_summary(settings_.audio_langs, italian)).kind = "checklist";
    row(Autoplay, "autoplay_next", t("Prossimo episodio automatico", "Autoplay next episode"),
        t("Mostra il prossimo episodio al termine del video, con un conto alla rovescia.",
          "Show the next episode when a video ends, with a countdown.")); toggle(Autoplay, settings_.autoplay_next);
    row(NextEpisodeDelay, "next_episode_delay_seconds", t("Attesa per il prossimo episodio", "Next episode countdown"),
        t("Tempo disponibile per riprodurre subito o ignorare il prossimo episodio.",
          "Time to choose Watch now or Ignore before the next episode starts."));
    int delay_choice = 2;
    for (int i = 0; i < 6; ++i) if (settings_.next_episode_delay_seconds == next_episode_delays[i]) delay_choice = i;
    choice(NextEpisodeDelay, {"5 s", "10 s", "15 s", "30 s", "60 s", "120 s"}, delay_choice);
    s_rows[NextEpisodeDelay].enabled = settings_.autoplay_next;
    row(SeekStep, "seek_seconds", t("Salto con la croce direzionale", "Directional seek interval"),
        t("Durata di ciascun salto avanti o indietro nel video.", "Time advanced or rewound by each directional seek.")); slider(SeekStep, float(settings_.seek_seconds), 5, 60, 5, " s");
    row(ShoulderSeekStep, "shoulder_seek_seconds", t("Salto con L1 / R1", "L1 / R1 seek interval"),
        t("Durata indipendente dal salto con la croce direzionale.", "Independent from the directional seek interval."));
    slider(ShoulderSeekStep, float(settings_.shoulder_seek_seconds), 5, 300, 5, " s");
    row(Resolution, "display_resolution", t("Risoluzione di uscita", "Output resolution"),
        t("Automatico segue la risoluzione della PS5. Si applica al prossimo avvio. La risoluzione effettiva dipende dalla console e dalla TV; 1080p se non disponibile.",
          "Automatic follows the PS5 resolution. Applies next launch. The effective resolution depends on the console and TV; 1080p if unavailable."));
    choice(Resolution, {t("Automatico (PS5)", "Automatic (PS5)"), "1920 × 1080", "2560 × 1440", "3840 × 2160"},
           std::clamp(settings_.display_resolution + 1, 0, 3));
    row(ReducedMotion, "reduced_motion", t("Riduci animazioni", "Reduce motion"), t("Movimenti ridotti per focus e transizioni.", "Reduce movement in focus and transitions.")); toggle(ReducedMotion, settings_.reduced_motion);
    row(Contrast, "high_contrast", t("Contrasto elevato", "High contrast"), t("Testo e selezioni più leggibili.", "Increase text and focus contrast.")); toggle(Contrast, settings_.high_contrast);
    row(ControllerLight, "controller_ambient_light", t("Colore DualSense dal titolo", "DualSense title color"),
        t("La luce del controller riprende i colori dominanti della copertina. Disattiva per usare il viola Stremio.",
          "The controller light follows the cover's dominant colors. Turn off to use Stremio purple."));
    toggle(ControllerLight, settings_.controller_ambient_light);
    row(Sounds, "ui_sounds", t("Suoni dell'interfaccia", "Interface sounds"), t("Conferme sonore durante la navigazione.", "Audio feedback for navigation and actions.")); toggle(Sounds, settings_.ui_sounds);
    row(Volume, "sound_volume", t("Volume dell'interfaccia", "Interface volume"), t("Regola i suoni dei menu.", "Adjust menu sound volume.")); slider(Volume, float(settings_.sound_volume), 0, 100, 5, "%");
    row(Statistics, "show_stats", t("Statistiche di riproduzione", "Playback statistics"),
        t("Decoder, frame, buffer e fotogrammi scartati. Durante lo streaming verifica anche l'IP pubblico tramite servizi esterni (HTTP, STUN per i torrent UDP e segnalazioni dei peer per i torrent TCP).",
          "Decoder, frame rate, buffer and dropped frames. During streaming, also checks your public IP using external services (HTTP, STUN for torrent UDP and peer reports for torrent TCP).")); toggle(Statistics, settings_.show_stats);
    row(Addons, "addons", t("Add-on", "Add-ons"),
        t("Gli add-on sincronizzati con il tuo account Stremio.", "Add-ons synchronized with your Stremio account."));
    row(Reload, "reload", t("Aggiorna add-on e cataloghi", "Refresh add-ons and catalogs"), "");
    row(Exit, "exit", t("Esci da Stremio", "Exit Stremio"), "");
    row(AudioPassthrough, "audio_passthrough", "Audio passthrough",
        t("Invia Dolby Digital, Dolby Digital Plus, DTS e Dolby TrueHD (Atmos compreso) al ricevitore HDMI come bitstream originale. PCM se il ricevitore non elenca il formato. Si applica al prossimo video.",
          "Send Dolby Digital, Dolby Digital Plus, DTS and Dolby TrueHD (Atmos included) to the HDMI receiver as the original bitstream. PCM when the receiver does not list the format. Applies to the next video."));
    toggle(AudioPassthrough, settings_.audio_passthrough);
    row(PlayerEngine, "player_engine", t("Lettore video", "Video player"),
        t("VLC è il lettore predefinito. Il lettore integrato (FFmpeg) è sperimentale e supporta HDR10 e HLG. Usa VLC per il passthrough audio e Dolby Vision profilo 5. Si applica al prossimo video.",
          "VLC is the default player. The experimental built-in player (FFmpeg) supports HDR10 and HLG. Use VLC for audio passthrough and Dolby Vision Profile 5. Applies to the next video."));
    choice(PlayerEngine, {"VLC", t("Integrato (sperimentale)", "Built-in (experimental)")},
           Player::resolve_engine(settings_.builtin_player ? Player::Engine::Builtin : Player::Engine::Vlc) ==
               Player::Engine::Builtin ? 1 : 0);
    s_rows[PlayerEngine].enabled = Player::engine_available(Player::Engine::Vlc) &&
                                   Player::engine_available(Player::Engine::Builtin);
    row(DisplayRefresh, "display_refresh", t("Uscita 120 Hz", "120 Hz output"),
        t("Automatico abilita l'uscita ad alta frequenza quando supportata. Solo riproduzione ripristina la frequenza di sistema nei menu.",
          "Auto enables supported high refresh output. Playback only restores the system refresh rate in menus."));
    choice(DisplayRefresh, {t("Disattivata", "Off"), t("Automatico", "Auto"), t("Solo riproduzione", "Playback only")},
        settings_.display_refresh);
    row(HdrOutput, "hdr_output", t("Uscita HDR", "HDR output"),
        t("Passa la console in HDR10 mentre un video HDR10, HLG o Dolby Vision (profilo 7 o 8) è in riproduzione su uno schermo HDR. Richiede l'impostazione PS5 HDR: Attivo quando supportato.",
          "Switches the console to HDR10 while an HDR10, HLG or Dolby Vision (profile 7 or 8) video plays on an HDR display. Needs the PS5 setting HDR: On When Supported."));
    toggle(HdrOutput, settings_.hdr_output);
    row(DiagServer, "diagnostics_server", t("Server di diagnostica", "Diagnostics server"),
        t("Pubblica il registro dell'app via HTTP sulla porta 9029, per i test da un computer sulla stessa rete. Nessuna autenticazione: solo in casa. Disabilitato quando la VPN è attiva.",
          "Serves the app log over HTTP on port 9029, for testing from a computer on the same network. No authentication: home networks only. Disabled while VPN mode is active."));
    toggle(DiagServer, settings_.diagnostics_server);
    const std::string vpn_status = vpn::status_text();
    vpn_status_display_ = vpn_status;
    row(Vpn, "vpn_enabled", t("WireGuard VPN", "WireGuard VPN"),
        t("Instrada tutta la rete di Stremio (account, cataloghi, add-on, streaming, sottotitoli e torrent) attraverso WireGuard. Se il tunnel non è disponibile la rete resta bloccata: Stremio non si connette mai direttamente. Le altre app della PS5 non sono interessate. Si applica al prossimo avvio.",
          "Routes all Stremio networking (account, catalogs, add-ons, streaming, subtitles and torrents) through WireGuard. If the tunnel is unavailable, networking stays blocked: Stremio never falls back to a direct connection. Other PS5 apps are unaffected. Applies on next launch."));
    toggle(Vpn, settings_.vpn_enabled);
    s_rows[Vpn].hint = t("Stato: ", "Status: ") + vpn_status + "\n" + s_rows[Vpn].hint;
    {
        const auto config = vpn_config::inspect(vpn::config_path());
        std::string details;
        if (config.valid) {
            details = t("Endpoint ", "Endpoint ") + config.endpoint + t(", indirizzo ", ", address ") + config.address +
                (config.ipv6 ? t(", IPv6 instradato", ", IPv6 routed") : std::string()) +
                (config.preshared_key ? t(", chiave precondivisa", ", preshared key") : std::string()) + ".";
        } else {
            details = config.error;
        }
        row(VpnConfig, "vpn_config", t("Configurazione WireGuard", "WireGuard configuration"),
            details + "\n" + t("Importa un file .conf standard dalla cartella principale di un'unità USB o da ",
                               "Import a standard .conf file from the root folder of a USB drive or from ") +
                config_directory() + "/import. " +
                t("Le chiavi private non vengono mai mostrate o registrate.", "Private keys are never shown or logged."),
            config.valid ? config.endpoint : t("Nessuna / non valida", "None / invalid"));
    }
    {
        const auto state = vpn::state();
        std::string value = vpn_state_label(state, italian);
        if (settings_.vpn_enabled != vpn::enabled())
            value = t("Riavvio necessario", "Restart required");
        std::string details = vpn::status_text();
        if (vpn::enabled()) {
            const auto traffic = vpn::stats();
            if (traffic.available)
                details += "\n" + t("Traffico: ", "Traffic: ") + "↓ " + byte_count(traffic.bytes_down) + "  ↑ " +
                    byte_count(traffic.bytes_up) + "  · " + std::to_string(traffic.connections) + t(" connessioni", " connections");
            details += "\n" + t("TCP in ingresso: ", "Incoming TCP: ") + reachability_label(vpn::incoming_tcp(), italian);
            details += "\n" + t("UDP in ingresso: ", "Incoming UDP: ") + reachability_label(vpn::incoming_udp(), italian);
            if (!vpn_public_ip_.empty() && vpn::healthy() && vpn_ip_checked_generation_ == vpn::routing_generation())
                details += "\n" + t("IP pubblico VPN (verificato nel tunnel): ", "VPN public IP (checked through the tunnel): ") + vpn_public_ip_;
        }
        details += "\n" + t("Premi per riprovare la connessione o verificare l'IP pubblico attraverso la VPN.",
                            "Press to retry the connection or verify the public IP through the VPN.");
        row(VpnConnection, "vpn_connection", t("Connessione VPN", "VPN connection"), details, value);
    }
    {
        const bool has_result = vpn::healthy() && vpn_speed_generation_ == vpn::routing_generation();
        std::string hint = t("Stima latenza, jitter e velocità verso Cloudflare attraverso la VPN. Cloudflare vede l'IP di uscita della VPN. Usa fino a 12 MiB di dati di test.",
                             "Estimate latency, jitter and speeds to Cloudflare through the VPN. Cloudflare sees the VPN exit IP. Uses up to 12 MiB of test data.");
        if (has_result) hint += "\n" + vpn_speed_result_;
        row(VpnSpeedTest, "vpn_speed_test",
            vpn_speed_cancel_ ? t("Annulla test VPN", "Cancel VPN speed test") : t("Test velocità VPN", "Test VPN speed"), hint,
            vpn_speed_cancel_ ? (vpn_speed_cancel_->load() ? t("Annullamento…", "Cancelling…") : t("In corso…", "Running…"))
                              : has_result ? vpn_speed_result_ : "Cloudflare");
    }
    row(VpnForwardedPort, "vpn_forwarded_port", t("Porta TCP pubblica VPN", "VPN public TCP port"),
        t("Porta TCP pubblica inoltrata dal provider. Zero disattiva i peer in ingresso via TCP. Richiede il riavvio.",
          "Public TCP port forwarded by your provider. Zero disables incoming TCP peers. Requires restart."),
        settings_.vpn_forwarded_port ? std::to_string(settings_.vpn_forwarded_port) : t("Disattiva", "Off"));
    row(VpnTunnelTcpPort, "vpn_tunnel_tcp_port", t("Porta TCP interna VPN", "VPN tunnel TCP port"),
        t("Porta TCP di destinazione nel tunnel. Zero usa la porta TCP pubblica. Richiede il riavvio.",
          "TCP destination port inside the tunnel. Zero uses the public TCP port. Requires restart."),
        settings_.vpn_tunnel_tcp_port ? std::to_string(settings_.vpn_tunnel_tcp_port) : t("Automatica", "Auto"));
    row(VpnTunnelUdpPort, "vpn_tunnel_udp_port", t("Porta UDP interna VPN", "VPN tunnel UDP port"),
        t("Porta UDP di destinazione nel tunnel. -1 usa la porta TCP pubblica; zero disattiva l'inoltro UDP. Richiede il riavvio.",
          "UDP destination port inside the tunnel. -1 uses the public TCP port; zero disables UDP forwarding. Requires restart."),
        settings_.vpn_tunnel_udp_port < 0 ? t("Automatica", "Auto") : std::to_string(settings_.vpn_tunnel_udp_port));
    row(CheckUpdates, "check_updates", t("Controlla aggiornamenti", "Check for updates"),
        t("Controlla le versioni stabili di Stremio Plus e le installa nella cartella o nell'immagine in uso, dopo la verifica SHA-256. Account, impostazioni e download restano invariati.",
          "Checks for stable Stremio Plus releases and installs them over the folder or image in use after SHA-256 verification. Your account, settings and downloads are kept."),
        update_check_status()).enabled = !offline_ && update_exit_at_ == 0;
    row(TorBox, "torbox", "TorBox",
        t("Le fonti torrent vengono inviate a TorBox per cercare copie in cache. Configura la chiave API del profilo.",
          "Torrent sources are sent to TorBox to look for cached copies. Configure this profile's API key."),
        torbox_checking_ ? t("Verifica…", "Checking…") :
        settings_.torbox_key.empty() ? t("Non collegato", "Not connected") : t("Collegato", "Connected")).enabled = !offline_ && !torbox_checking_;
    s_sel = std::clamp(s_sel, 0, Count - 1);
    dirty_all();
}

void App::set_setting_value(int row, float value) {
    if (!std::isfinite(value)) return;
    const int n = int(std::lround(value));
    switch (row) {
    case Language:
        settings_.ui_language_mode = n == 1 ? "en" : n == 2 ? "it" : "auto";
        settings_.ui_language = resolve_ui_language(settings_.ui_language_mode, system_ui_language_); break;
    case DateFormat: { const char* values[] = {"short", "long", "numeric", "iso"}; settings_.date_format = values[std::clamp(n, 0, 3)]; break; }
    case TorrentSpeed:
        settings_.torrent_speed_profile = std::clamp(n, 0, 2);
        bt::Engine::get().set_speed_profile(static_cast<bt::SpeedProfile>(settings_.torrent_speed_profile));
        break;
    case AutoSubs: settings_.auto_subtitles = n != 0; break;
    case SubSize: settings_.sub_size = n <= 0 ? "sub-s" : n >= 2 ? "sub-l" : "sub-m"; w_sub_size = settings_.sub_size; break;
    case SubBackground: settings_.sub_background_opacity = std::clamp(n, 0, 100); break;
    case SubColor: { const char* values[] = {"white", "yellow", "green", "cyan"}; settings_.sub_color = values[std::clamp(n, 0, 3)]; break; }
    case SubEffect: { const char* values[] = {"none", "outline", "shadow", "raised", "depressed"}; settings_.sub_effect = values[std::clamp(n, 0, 4)]; break; }
    case SubFont: { const char* values[] = {"sans", "serif", "mono"}; settings_.sub_font = values[std::clamp(n, 0, 2)]; break; }
    case SubDelay: settings_.subtitle_offset_ms = std::clamp(n, -10000, 10000); w_sub_delay_ = settings_.subtitle_offset_ms / 1000.0; break;
    case Autoplay: settings_.autoplay_next = n != 0; break;
    case NextEpisodeDelay: settings_.next_episode_delay_seconds = next_episode_delays[std::clamp(n, 0, 5)]; break;
    case SeekStep: settings_.seek_seconds = std::clamp(n, 5, 60); break;
    case ShoulderSeekStep: settings_.shoulder_seek_seconds = std::clamp(n, 5, 300); break;
    case Resolution: settings_.display_resolution = std::clamp(n, 0, 3) - 1; break;
    case ReducedMotion: settings_.reduced_motion = n != 0; break;
    case Contrast: settings_.high_contrast = n != 0; break;
    case ControllerLight: settings_.controller_ambient_light = n != 0; break;
    case Sounds: settings_.ui_sounds = n != 0; break;
    case Volume: settings_.sound_volume = std::clamp(n, 0, 100); break;
    case Statistics: settings_.show_stats = n != 0; break;
    case AudioPassthrough: settings_.audio_passthrough = n != 0; break;
    case PlayerEngine: settings_.builtin_player = n == 1; break;
    case DisplayRefresh: settings_.display_refresh = std::clamp(n, 0, 2); break;
    case HdrOutput: settings_.hdr_output = n != 0; break;
    case DiagServer: settings_.diagnostics_server = n != 0; break;
    case Vpn: {
        const bool enable = n != 0;
        settings_.vpn_enabled = enable;
        vpn::set_enabled(enable);
        break;
    }
    default: return;
    }
    save_settings(); settings_refresh();
}

void App::settings_button(Btn button) {
    if (button == Btn::Up) { if (s_sel > 0) --s_sel; }
    else if (button == Btn::Down) { if (s_sel + 1 < Count) ++s_sel; }
    else if (button == Btn::Circle || button == Btn::Left) { zone = "content"; }
    else if (button == Btn::Cross && s_sel >= 0 && s_sel < int(s_rows.size())) {
        const auto setting = s_rows[s_sel];
        if (setting.kind == "toggle") set_setting_value(s_sel, setting.on ? 0 : 1);
        else if (setting.kind == "choice") {
            const int row = s_sel;
            open_dropdown(setting.label, setting.options, setting.selected, [this, row](int i) { set_setting_value(row, float(i)); });
        } else switch (s_sel) {
        case Account:
            if (!signed_in()) login_start();
            else {
                const bool italian = settings_.ui_language != "en";
                open_dropdown(italian ? "Uscire dall'account Stremio?" : "Sign out of Stremio?",
                    {italian ? "Annulla" : "Cancel", italian ? "Esci dall'account" : "Sign out"},
                    0, [this](int selected) { if (selected == 1) sign_out(); });
            }
            break;
        case AccountProfilesRow: open_account_profiles(); break;
        case SubLangs:
        case AudioLangs: open_language_checklist(s_sel == AudioLangs); break;
        case DateComponents: open_date_checklist(); break;
        case DownloadDirectory: open_download_directory_picker(); break;
        case VpnConfig: open_vpn_config_menu(); break;
        case VpnConnection: open_vpn_connection_menu(); break;
        case VpnSpeedTest: run_vpn_speed_test(); break;
        case VpnForwardedPort:
        case VpnTunnelTcpPort:
        case VpnTunnelUdpPort: {
            const bool italian = settings_.ui_language != "en";
            const int selection = s_sel;
            const bool udp = selection == VpnTunnelUdpPort;
            const int port = udp ? settings_.vpn_tunnel_udp_port : selection == VpnTunnelTcpPort
                           ? settings_.vpn_tunnel_tcp_port : settings_.vpn_forwarded_port;
            open_input(setting.label, std::to_string(port), udp ? "-1 / 0-65535" : "0-65535",
                [this, italian, selection, udp](const std::string& input) {
                    const std::string value = trim(input);
                    if (!(udp && value == "-1") &&
                        (value.empty() || value.size() > 5 || value.find_first_not_of("0123456789") != std::string::npos ||
                         std::strtoul(value.c_str(), nullptr, 10) > 65535)) {
                        show_toast(italian ? "Inserisci una porta tra 0 e 65535" : "Enter a port from 0 to 65535");
                        return;
                    }
                    const int selected_port = std::atoi(value.c_str());
                    if (udp) settings_.vpn_tunnel_udp_port = selected_port;
                    else if (selection == VpnTunnelTcpPort) settings_.vpn_tunnel_tcp_port = selected_port;
                    else settings_.vpn_forwarded_port = selected_port;
                    save_settings();
                    settings_refresh();
                });
            break;
        }
        case TorBox: if (setting.enabled) open_torbox_settings(); break;
        case Addons: set_view("addons"); break;
        case Reload: account_retry_count_ = 0; load_addons(); if (signed_in()) load_library(); break;
        case CheckUpdates: activate_update_check(); break;
        case Exit: exit_ = true; break;
        default: break;
        }
    }
    settings_refresh();
}

void App::open_torbox_settings() {
    const bool italian = settings_.ui_language == "it";
    const int account = account_generation_;
    const auto edit = [this, italian, account]() {
        open_input("TorBox", "", italian ? "Chiave API da torbox.app" : "API key from torbox.app",
            [this, italian, account](const std::string& input) {
                if (account != account_generation_) return;
                const auto key = trim(input);
                if (!torbox::valid_key(key)) {
                    show_toast(italian ? "Chiave API TorBox non valida." : "Invalid TorBox API key.");
                    return;
                }
                torbox_checking_ = true;
                settings_refresh();
                bg<std::string>([key] { return torbox::verify(key); }, [this, key, account, italian](const std::string& error) {
                    torbox_checking_ = false;
                    if (account == account_generation_) {
                        if (!error.empty()) show_toast(error, 8);
                        else {
                            settings_.torbox_key = key;
                            save_settings();
                            show_toast(italian ? "TorBox collegato." : "TorBox connected.");
                        }
                    }
                    settings_refresh();
                });
            });
    };
    const bool connected = !settings_.torbox_key.empty();
    std::vector<std::string> choices{italian ? "Collega con codice" : "Pair with a code",
                                    italian ? "Inserisci chiave API" : "Enter API key"};
    if (connected) choices.emplace_back(italian ? "Disconnetti" : "Disconnect");
    choices.emplace_back(italian ? "Annulla" : "Cancel");
    open_dropdown("TorBox", choices, 0, [this, account, connected, edit](int selection) {
            if (account != account_generation_) return;
            if (selection == 0) start_torbox_pairing();
            if (selection == 1) edit();
            if (selection == 2 && connected) { settings_.torbox_key.clear(); save_settings(); settings_refresh(); }
        });
}

struct App::TorBoxPairingDialog {
    torbox::Pairing pairing;
    int account;
};

void App::start_torbox_pairing() {
    const auto account = account_generation_;
    const auto generation = dd_generation_;
    torbox_checking_ = true;
    settings_refresh();
    bg<torbox::Pairing>(torbox::start_pairing, [this, account, generation](const torbox::Pairing& result) {
        torbox_checking_ = false;
        if (account != account_generation_ || view != "settings" || generation != dd_generation_) return;
        settings_refresh();
        if (!result.error.empty()) show_toast(result.error);
        else show_torbox_pairing(std::make_shared<TorBoxPairingDialog>(TorBoxPairingDialog{result, account}));
    });
}

void App::show_torbox_pairing(std::shared_ptr<TorBoxPairingDialog> dialog) {
    const bool italian = settings_.ui_language != "en";
    auto& pairing = dialog->pairing;
    open_dropdown("TorBox", {italian ? "Verifica autorizzazione" : "Check authorization", italian ? "Annulla" : "Cancel"}, 0,
        [this, dialog, italian](int choice) {
            if (choice != 0 || dialog->account != account_generation_) return;
            auto& pairing = dialog->pairing;
            const auto now = torbox::Pairing::Clock::now();
            if (now >= pairing.expires) {
                show_toast(italian ? "Codice TorBox scaduto." : "TorBox pairing expired.");
                return;
            }
            if (now < pairing.next) {
                show_torbox_pairing(dialog);
                show_toast(italian ? "Attendi prima di riprovare." : "Wait a moment before retrying.");
                return;
            }
            torbox_checking_ = true;
            settings_refresh();
            const auto generation = dd_generation_;
            bg<torbox::PairingToken>([device = pairing.device] { return torbox::redeem_pairing(device); },
                [this, dialog, generation, italian](const torbox::PairingToken& result) {
                    torbox_checking_ = false;
                    if (dialog->account != account_generation_ || view != "settings" || generation != dd_generation_) return;
                    if (result.pending) {
                        dialog->pairing.next = torbox::Pairing::Clock::now() + dialog->pairing.interval;
                        show_torbox_pairing(dialog);
                        show_toast(italian ? "Autorizzazione in attesa." : "Still waiting for authorization.");
                    } else if (!result.error.empty()) show_toast(result.error);
                    else {
                        settings_.torbox_key = result.key;
                        save_settings();
                        show_toast(italian ? "TorBox collegato." : "TorBox connected.");
                    }
                    settings_refresh();
                });
        }, pairing.verification + "\n" + (italian ? "Codice: " : "Code: ") + pairing.code);
}

void App::open_vpn_config_menu() {
    const bool italian = settings_.ui_language != "en";
    const auto t = [italian](const char* it, const char* en) { return std::string(italian ? it : en); };
    open_dropdown(t("Configurazione WireGuard", "WireGuard configuration"),
        {t("Importa o sostituisci…", "Import or replace…"), t("Verifica configurazione", "Check configuration"),
         t("Rimuovi configurazione", "Remove configuration"), t("Annulla", "Cancel")},
        0, [this, t](int choice) {
            const std::string destination = vpn::config_path();
            if (destination.empty()) return;
            if (choice == 0) {
                const auto candidates = vpn_config::find_candidates(vpn_config::import_directories(config_directory()));
                if (candidates.empty()) {
                    show_toast(t("Nessun file .conf trovato. Copialo nella cartella principale di un'unità USB o in ",
                                 "No .conf file found. Copy one to the root folder of a USB drive or to ") +
                               config_directory() + "/import.", 8);
                    return;
                }
                auto names = candidates;
                names.push_back(t("Annulla", "Cancel"));
                open_dropdown(t("Scegli il file WireGuard", "Choose the WireGuard file"), names, 0,
                    [this, candidates, destination, t](int selected) {
                        if (selected < 0 || size_t(selected) >= candidates.size()) return;
                        vpn_config::Summary summary;
                        if (!vpn_config::import_file(candidates[size_t(selected)], destination, &summary)) {
                            show_toast(t("Importazione non riuscita: ", "Import failed: ") + summary.error, 10);
                        } else {
                            vpn_public_ip_.clear();
                            show_toast(t("Configurazione importata (", "Configuration imported (") + summary.endpoint +
                                       t("). Puoi eliminare la copia sull'unità USB.", "). You can delete the copy on the USB drive."), 8);
                            vpn::reload_config();
                        }
                        settings_refresh();
                    });
            } else if (choice == 1) {
                const auto summary = vpn_config::inspect(destination);
                show_toast(summary.valid ? t("Configurazione valida: ", "Configuration is valid: ") + summary.endpoint
                                         : summary.error, 8);
                if (summary.valid) vpn::retry();
            } else if (choice == 2) {
                open_dropdown(t("Rimuovere la configurazione WireGuard?", "Remove the WireGuard configuration?"),
                    {t("Annulla", "Cancel"), t("Rimuovi", "Remove")}, 0, [this, destination, t](int confirm) {
                        if (confirm != 1) return;
                        std::string error;
                        if (!vpn_config::remove(destination, &error)) { show_toast(error, 8); return; }
                        vpn_public_ip_.clear();
                        vpn::reload_config();
                        show_toast(vpn::enabled()
                            ? t("Configurazione rimossa. La rete di Stremio resta bloccata finché non ne importi un'altra o disattivi la VPN.",
                                "Configuration removed. Stremio networking stays blocked until you import another or turn the VPN off.")
                            : t("Configurazione rimossa.", "Configuration removed."), 10);
                        settings_refresh();
                    });
            }
            settings_refresh();
        });
}

void App::open_vpn_connection_menu() {
    const bool italian = settings_.ui_language != "en";
    const auto t = [italian](const char* it, const char* en) { return std::string(italian ? it : en); };
    if (!vpn::enabled()) {
        show_toast(settings_.vpn_enabled ? t("Riavvia l'app per attivare la VPN.", "Restart the app to turn the VPN on.")
                                         : t("Attiva WireGuard VPN e riavvia l'app.", "Turn on WireGuard VPN and restart the app."), 6);
        return;
    }
    open_dropdown(t("Connessione VPN", "VPN connection"),
        {t("Riprova connessione", "Retry connection"), t("Verifica IP pubblico", "Verify public IP"), t("Annulla", "Cancel")},
        0, [this, t](int choice) {
            if (choice == 0) {
                vpn::retry();
                show_toast(t("Nuovo tentativo di connessione…", "Retrying the VPN connection…"), 4);
            } else if (choice == 1) {
                check_vpn_public_ip(true);
            }
        });
}

void App::run_vpn_speed_test() {
    const bool italian = settings_.ui_language != "en";
    if (vpn_speed_cancel_) {
        vpn_speed_cancel_->store(true);
        settings_refresh();
        return;
    }
    const HttpRouting routing;
    if (!routing.vpn || !routing.valid()) {
        show_toast(italian ? "Connetti la VPN prima di avviare il test." : "Connect the VPN before starting the speed test.", 6);
        return;
    }
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    vpn_speed_cancel_ = cancel;
    vpn_speed_generation_.reset();
    vpn_speed_result_.clear();
    settings_refresh();
    g_tasks.run<vpn_speed_test::Result>([routing, cancel] {
        return vpn_speed_test::run(routing, *cancel);
    }, [this, routing, cancel, italian](const vpn_speed_test::Result& result) {
        vpn_speed_cancel_.reset();
        if (cancel->load()) {
            show_toast(italian ? "Test VPN annullato." : "VPN speed test cancelled.");
        } else if (!routing.valid()) {
            show_toast(italian ? "Test interrotto: connessione VPN cambiata." : "Test stopped: the VPN connection changed.", 6);
        } else if (!result.error.empty()) {
            show_toast((italian ? "Test VPN non riuscito: " : "VPN speed test failed: ") + result.error, 8);
        } else {
            char text[160];
            std::snprintf(text, sizeof(text), italian
                ? "%.1f ms (jitter %.1f ms) · %.1f Mbps giù / %.1f Mbps su"
                : "%.1f ms (jitter %.1f ms) · %.1f Mbps down / %.1f Mbps up",
                result.latency_ms, result.jitter_ms, result.download_mbps, result.upload_mbps);
            vpn_speed_result_ = text;
            vpn_speed_generation_ = routing.generation;
            show_toast(vpn_speed_result_, 8);
        }
        settings_refresh();
    });
}

void App::check_torrent_udp_ip() {
    const auto route = net::current_route();
    if (!route.valid() || torrent_udp_checking_ || torrent_udp_checked_generation_ == route.generation) return;
    torrent_udp_checking_ = true;
    torrent_udp_checked_generation_ = route.generation;
    torrent_udp_ip_.clear();
    g_tasks.run<std::string>([route] {
        static const std::pair<const char*, uint16_t> servers[] = {
            {"stun.cloudflare.com", 3478}, {"stun.l.google.com", 19302}};
        for (const auto& server : servers) {
            if (!route.valid()) break;
            std::vector<sockaddr_in> addresses;
            if (!net::resolve_ipv4(server.first, server.second, addresses) || addresses.empty()) continue;
            const auto address = net::stun_public_ipv4(addresses.front(), 5000, nullptr);
            if (!address.empty()) return address;
        }
        return std::string();
    }, [this, route](std::string& address) {
        torrent_udp_checking_ = false;
        if (route.valid()) torrent_udp_ip_ = address;
        dirty_all();
    });
}

void App::check_vpn_public_ip(bool manual) {
    const bool italian = settings_.ui_language != "en";
    const auto route = net::current_route();
    if (manual && (!route.vpn || !route.valid())) {
        show_toast(italian ? "La VPN non è connessa." : "The VPN is not connected.", 5);
        return;
    }
    if (!route.valid()) return;
    if (vpn_ip_checking_) return;
    if (!manual && vpn_ip_checked_generation_ == route.generation) return;
    vpn_ip_checking_ = true;
    vpn_ip_checked_generation_ = route.generation;
    vpn_public_ip_.clear();
    if (manual) show_toast(italian ? "Verifica dell'IP pubblico attraverso la VPN…" : "Checking the public IP through the VPN…", 4);
    g_tasks.run<std::string>([route] {
        const auto valid = [](std::string text) {
            while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
            unsigned char bytes[16];
            return text.size() < 64 && (inet_pton(AF_INET, text.c_str(), bytes) == 1 ||
                                        inet_pton(AF_INET6, text.c_str(), bytes) == 1) ? text : std::string();
        };
        if (!route.valid()) return std::string();
        auto response = http_get("https://api.ipify.org/", 10);
        if (response.ok()) {
            const auto address = valid(response.body);
            if (!address.empty()) return address;
        }
        if (!route.valid()) return std::string();
        response = http_get("https://one.one.one.one/cdn-cgi/trace", 10);
        if (response.ok()) {
            const auto at = response.body.find("\nip=");
            if (at != std::string::npos) {
                const auto end = response.body.find('\n', at + 4);
                return valid(response.body.substr(at + 4, end == std::string::npos ? std::string::npos : end - at - 4));
            }
        }
        return std::string();
    }, [this, italian, manual, route](std::string& address) {
        vpn_ip_checking_ = false;
        if (route.valid()) vpn_public_ip_ = address;
        if (manual) {
            show_toast(vpn_public_ip_.empty()
                ? (italian ? "Impossibile verificare l'IP pubblico attraverso la VPN." : "Could not verify the public IP through the VPN.")
                : (italian ? "IP pubblico VPN: " : "VPN public IP: ") + vpn_public_ip_, 8);
            settings_refresh();
        } else {
            dirty_all();
        }
    });
}

void App::open_download_directory_picker() {
    directory_picker_visible = true;
    directory_picker_shutdown_ = false;
    if (directory_picker_committing) { dirty_all(); return; }
    directory_picker_path.clear();
    directory_picker_entries.clear();
    directory_picker_sel = 0;
    const auto relocation = downloads_.relocation_status();
    const bool resuming = relocation.pending && !relocation.destination.empty();
    auto path = resuming ? relocation.destination : downloads_.download_directory();
    if (path.empty()) path = settings_.download_directory;
#ifdef PLATFORM_PS5_NATIVE
    if (path.empty()) path = "/mnt";
#else
    if (path.empty()) path = data_dir_;
#endif
    browse_download_directory(path, !resuming);
}

void App::close_download_directory_picker(bool shutting_down) {
    if (directory_picker_committing && !shutting_down) return;
    directory_picker_visible = false;
    directory_picker_shutdown_ = shutting_down;
    if (directory_picker_cancel_) directory_picker_cancel_->store(true);
    ++directory_picker_generation_;
    directory_picker_loading = false;
    dirty_all();
}

bool App::download_relocation_active() const {
    return directory_picker_committing || downloads_.relocation_status().active;
}

void App::directory_picker_tick() {
    if (!directory_picker_committing || directory_picker_shutdown_) return;
    const auto progress = downloads_.relocation_status();
    if (!progress.active) return;
    const bool italian = ui_language == "it";
    const std::string status = progress.phase == "moving"
        ? (italian ? "Spostamento dei download…" : "Moving downloads…")
        : progress.phase == "verifying"
            ? (italian ? "Verifica dei download spostati…" : "Verifying moved downloads…")
        : progress.phase == "saving"
            ? (italian ? "Completamento dello spostamento…" : "Finishing the move…")
            : (italian ? "Preparazione dello spostamento…" : "Preparing to move downloads…");
    const auto total = progress.phase == "preparing" && progress.bytes_total <= 0
        ? int64_t(-1) : std::max<int64_t>(0, progress.bytes_total);
    const auto done = std::max<int64_t>(0, progress.bytes_done);
    const int count = std::max(0, progress.files_total);
    const int finished = std::clamp(progress.files_done, 0, count);
    if (directory_picker_status == status && directory_move_title == progress.title &&
        directory_move_done == done && directory_move_total == total &&
        directory_move_items_done == finished && directory_move_items_total == count) return;
    directory_picker_status = status;
    directory_move_title = progress.title;
    directory_move_done = done;
    directory_move_total = total;
    directory_move_items_done = finished;
    directory_move_items_total = count;
    dirty_all();
}

void App::browse_download_directory(const std::string& path, bool nearest, const std::string& focus) {
    if (directory_picker_committing) return;
    if (directory_picker_cancel_) directory_picker_cancel_->store(true);
    const auto cancel = std::make_shared<std::atomic<bool>>(false);
    directory_picker_cancel_ = cancel;
    const int generation = ++directory_picker_generation_;
    directory_picker_loading = true;
    directory_picker_error = false;
    directory_picker_status = ui_language == "it" ? "Lettura delle cartelle…" : "Reading folders…";
    dirty_all();
    g_tasks.run<download_directory::Listing>([path, nearest, cancel]() {
        auto current = download_directory::normalize(path);
        if (current.empty()) current = "/";
        auto result = download_directory::list(current, cancel);
        while (nearest && result.error && current != "/" && !cancel->load()) {
            current = download_directory::parent(current);
            result = download_directory::list(current, cancel);
        }
        return result;
    }, [this, generation, focus](download_directory::Listing& result) {
        if (generation != directory_picker_generation_ || !directory_picker_visible || directory_picker_shutdown_) return;
        directory_picker_loading = false;
        if (result.error) {
            directory_picker_error = true;
            directory_picker_status = download_directory::error_text(result.error, ui_language == "it");
            if (directory_picker_path.empty()) directory_picker_path = result.path.empty() ? "/" : result.path;
            dirty_all();
            return;
        }
        directory_picker_path = result.path;
        directory_picker_entries = std::move(result.folders);
        if (directory_picker_path != "/") directory_picker_entries.insert(directory_picker_entries.begin(), "..");
        const auto selected = std::find(directory_picker_entries.begin(), directory_picker_entries.end(), focus);
        directory_picker_sel = selected == directory_picker_entries.end() ? 0
            : static_cast<int>(selected - directory_picker_entries.begin());
        directory_picker_error = false;
        directory_picker_status = result.limited
            ? (ui_language == "it" ? "Elenco molto grande: apri una sottocartella per restringere la scelta."
                                    : "This folder is very large. Open a subfolder to narrow the list.")
            : "";
        const auto relocation = downloads_.relocation_status();
        if (!result.limited && relocation.pending && result.path == relocation.destination)
            directory_picker_status = ui_language == "it"
                ? "Conferma questa cartella per completare lo spostamento interrotto."
                : "Confirm this folder to finish the interrupted move.";
        dirty_all();
    });
}

void App::directory_picker_button(Btn button) {
    if (!directory_picker_visible) return;
    if (directory_picker_committing) return;
    if (button == Btn::Circle) { close_download_directory_picker(); return; }
    if (button == Btn::Options) {
        browse_download_directory(directory_picker_path.empty() ? "/" : directory_picker_path);
        return;
    }
    if (directory_picker_loading) return;
    const int count = static_cast<int>(directory_picker_entries.size());
    if (button == Btn::Up || button == Btn::Down || button == Btn::L1 || button == Btn::R1) {
        const int delta = button == Btn::Up ? -1 : button == Btn::Down ? 1 : button == Btn::L1 ? -6 : 6;
        directory_picker_sel = std::clamp(directory_picker_sel + delta, 0, std::max(0, count - 1));
        dirty_all();
    } else if (button == Btn::Left && directory_picker_path != "/") {
        const auto slash = directory_picker_path.find_last_of('/');
        browse_download_directory(download_directory::parent(directory_picker_path), false,
                                  directory_picker_path.substr(slash + 1));
    } else if (button == Btn::Cross && count > 0) {
        const auto entry = directory_picker_entries[static_cast<std::size_t>(std::clamp(directory_picker_sel, 0, count - 1))];
        if (entry == "..") {
            const auto slash = directory_picker_path.find_last_of('/');
            browse_download_directory(download_directory::parent(directory_picker_path), false,
                                      directory_picker_path.substr(slash + 1));
        } else browse_download_directory(download_directory::child(directory_picker_path, entry));
    } else if (button == Btn::Square && !directory_picker_path.empty()) {
        const auto path = directory_picker_path;
        const int generation = ++directory_picker_generation_;
        const auto cancel = std::make_shared<std::atomic<bool>>(false);
        directory_picker_cancel_ = cancel;
        directory_picker_loading = true;
        directory_picker_error = false;
        directory_picker_status = ui_language == "it" ? "Creazione della cartella…" : "Creating folder…";
        dirty_all();
        g_tasks.run<download_directory::Creation>([path, cancel]() {
            if (cancel->load()) return download_directory::Creation{};
            return download_directory::create(path);
        }, [this, generation](download_directory::Creation& result) {
            if (generation != directory_picker_generation_ || !directory_picker_visible || directory_picker_shutdown_) return;
            directory_picker_loading = false;
            if (result.error || result.path.empty()) {
                directory_picker_error = true;
                directory_picker_status = download_directory::error_text(result.error, ui_language == "it");
                dirty_all();
                return;
            }
            browse_download_directory(result.path);
        });
    } else if (button == Btn::Triangle && !directory_picker_path.empty()) {
        struct Result { bool ok = false; std::string error, path; };
        const auto path = directory_picker_path;
        if (launch_cancel_) launch_cancel_->store(true);
        autoplay_pending_ = false;
        if (watching_ || launch_visible) watch_stop(false);
        else watch_cancel_next_episode();
        directory_picker_committing = true;
        directory_picker_error = false;
        directory_move_done = 0;
        directory_move_total = -1;
        directory_move_items_done = directory_move_items_total = 0;
        directory_move_title.clear();
        directory_picker_status = ui_language == "it" ? "Preparazione dello spostamento…" : "Preparing to move downloads…";
        dirty_all();
        g_tasks.run<Result>([this, path]() {
            Result result;
            try {
                result.ok = downloads_.set_download_directory(path, result.error);
            } catch (const std::exception& error) {
                dlog("Download relocation raised an exception: %s", error.what());
                result.error = "The download move was interrupted. Retry the same destination.";
            } catch (...) {
                dlog("Download relocation raised an unknown exception");
                result.error = "The download move was interrupted. Retry the same destination.";
            }
            result.path = downloads_.download_directory();
            return result;
        }, [this](Result& result) {
            directory_picker_committing = false;
            if (directory_picker_shutdown_) return;
            // The registry is authoritative even after a partially completed
            // move. Refresh the inventory before reporting any failure.
            settings_.download_directory = result.path;
            save_settings();
            settings_refresh();
            downloads_refresh();
            if (result.ok) {
                if (directory_picker_visible) close_download_directory_picker();
                show_toast(ui_language == "it" ? "Cartella dei download aggiornata" : "Download folder updated");
            } else {
                directory_picker_error = true;
                dlog("Download directory change failed: %s", result.error.c_str());
                directory_picker_status = relocation_error(result.error, ui_language == "it");
                if (!directory_picker_visible) show_toast(directory_picker_status, 8);
                dirty_all();
            }
        });
    }
}

void App::open_language_checklist(bool audio) {
    const bool italian = ui_language != "en";
    const auto selected = selected_languages(audio ? settings_.audio_langs : settings_.subtitle_langs);
    // Keep configured preferences first, including uncommon provider codes;
    // opening and closing the picker never silently removes a preference.
    auto codes = selected;
    for (const auto& lang : languages)
        if (std::find(codes.begin(), codes.end(), lang.code) == codes.end()) codes.emplace_back(lang.code);
    std::vector<std::string> labels;
    for (const auto& code : codes) labels.push_back(language_label(code, italian));
    open_dropdown(audio ? (italian ? "Lingue audio" : "Audio languages")
                        : (italian ? "Lingue dei sottotitoli" : "Subtitle languages"),
        labels, 0, [this, audio, codes](int index) {
            if (index < 0 || size_t(index) >= codes.size()) return;
            auto& value = audio ? settings_.audio_langs : settings_.subtitle_langs;
            auto selected = selected_languages(value);
            const auto it = std::find(selected.begin(), selected.end(), codes[index]);
            if (it == selected.end()) selected.push_back(codes[index]);
            else selected.erase(it);
            value = join(selected, ", ");
            for (size_t i = 0; i < dd_options.size() && i < codes.size(); ++i)
                dd_options[i].active = std::find(selected.begin(), selected.end(), codes[i]) != selected.end();
            save_settings(); settings_refresh();
        });
    dd_multiselect = true;
    for (size_t i = 0; i < dd_options.size(); ++i) {
        dd_options[i].active = std::find(selected.begin(), selected.end(), codes[i]) != selected.end();
        dd_options[i].lang = codes[i];
    }
    dirty_all();
}

void App::open_date_checklist() {
    const bool italian = settings_.ui_language != "en";
    const std::vector<std::string> labels = italian
        ? std::vector<std::string>{"Giorno della settimana", "Giorno", "Mese", "Anno"}
        : std::vector<std::string>{"Weekday", "Day", "Month", "Year"};
    open_dropdown(italian ? "Elementi della data" : "Date components", labels, 0, [this](int index) {
        if (index < 0 || index > 3) return;
        settings_.date_components ^= 1 << index;
        for (size_t i = 0; i < dd_options.size(); ++i)
            dd_options[i].active = (settings_.date_components & (1 << i)) != 0;
        save_settings(); settings_refresh();
    });
    dd_multiselect = true;
    for (size_t i = 0; i < dd_options.size(); ++i) {
        dd_options[i].active = (settings_.date_components & (1 << i)) != 0;
        dd_options[i].lang.clear();
    }
    dirty_all();
}
