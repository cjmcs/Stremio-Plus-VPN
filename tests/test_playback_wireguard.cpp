// Native VLC playback through the production WireGuard sidecar (VPN mode).
// Driven by native/wireguard_sidecar/playback_e2e_test.go, which owns the
// provider, media origins and the failure injections; see
// tests/run_playback_wireguard_tests.py. Markers in the work directory
// synchronise each injected failure with the player state observed here.
#include "diagnostics.h"
#include "http.h"
#include "player.h"
#include "subtitles.h"
#include "util.h"
#include "vpn.h"

#include <SDL.h>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>

namespace {

std::string g_dir;
std::ostringstream g_result;
int g_checks = 0;

[[noreturn]] void fail(const char* format, ...) {
	va_list args;
	va_start(args, format);
	fprintf(stderr, "playback-wireguard: ");
	vfprintf(stderr, format, args);
	fprintf(stderr, "\n");
	va_end(args);
	fflush(stderr);
	_exit(1);
}

#define CHECK(condition, ...) \
	do { \
		++g_checks; \
		if (!(condition)) fail(__VA_ARGS__); \
	} while (0)

double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

bool wait_for(double timeout, const std::function<bool()>& ready) {
	const double end = now() + timeout;
	while (now() < end) {
		if (ready()) return true;
		usleep(50000);
	}
	return ready();
}

void marker(const std::string& name) {
	const std::string path = g_dir + "/" + name;
	std::ofstream(path + ".tmp") << "";
	CHECK(rename((path + ".tmp").c_str(), path.c_str()) == 0, "marker %s", name.c_str());
}

// Hands one injection step to the Go test and waits until it is applied.
void step(const std::string& name) {
	marker(name);
	CHECK(wait_for(120, [&] { return access((g_dir + "/" + name + "-done").c_str(), F_OK) == 0; }),
	      "timed out waiting for %s", name.c_str());
	printf("STEP %s applied\n", name.c_str());
}

struct Session {
	Player player;
	Player::VideoFrame frame;
	int frames = 0;
	double last_pts = -1;
	void pump() {
		if (player.take_frame(frame)) {
			++frames;
			last_pts = frame.pts;
		}
	}
	// Pumps frames until ready() or failure; returns false on timeout/failure.
	bool until(double timeout, const std::function<bool()>& ready) {
		const double end = now() + timeout;
		while (now() < end) {
			pump();
			if (ready()) return true;
			if (player.state() == Player::State::Failed) return false;
			SDL_Delay(4);
		}
		return false;
	}
	void pump_for(double seconds) {
		const double end = now() + seconds;
		while (now() < end && player.state() != Player::State::Failed) { pump(); SDL_Delay(4); }
	}
	// Waits for a user-visible failure; returns its delay or -1.
	double failure_within(double timeout) {
		const double start = now();
		const double end = start + timeout;
		while (now() < end) {
			pump();
			if (player.state() == Player::State::Failed) return now() - start;
			SDL_Delay(4);
		}
		return -1;
	}
};

const std::vector<std::string> kAddonHeaders = {"X-Stremio-Test: addon-only", "Authorization: Bearer addon-secret"};

Player::Options remote(const std::string& url) {
	Player::Options options;
	options.url = url;
	options.headers = kAddonHeaders;
	return options;
}

void json_field(const std::string& key, double value) { g_result << ",\"" << key << "\":" << value; }
void json_field(const std::string& key, const std::string& value) {
	g_result << ",\"" << key << "\":\"" << diagnostics_redact(value) << "\"";
}

void start_and_seek(const char* name, const std::string& url, double seek_to) {
	Session s;
	const double t0 = now();
	s.player.open(remote(url));
	CHECK(s.until(30, [&] { return s.frames > 2 && s.player.position() >= 0.25; }),
	      "%s did not start: state=%d error=%s", name, int(s.player.state()), s.player.error().c_str());
	json_field(std::string(name) + "_first_frame_s", now() - t0);
	CHECK(s.frame.w == 640 && s.frame.h == 360, "%s changed video dimensions", name);
	if (seek_to > 0) {
		const int before = s.frames;
		const double t1 = now();
		s.player.seek(seek_to);
		CHECK(s.until(30, [&] { return s.frames > before && s.last_pts >= seek_to - 0.2 &&
		                               s.player.position() >= seek_to; }),
		      "%s seek to %.1f failed: state=%d pts=%.2f error=%s", name, seek_to, int(s.player.state()),
		      s.last_pts, s.player.error().c_str());
		json_field(std::string(name) + "_seek_s", now() - t1);
	}
	const auto audio = s.player.audio_tracks();
	const auto subtitles = s.player.subtitle_tracks();
	if (!subtitles.empty()) {
		// Selecting an adaptive subtitle track makes VLC fetch its segments.
		s.player.select_subtitle(subtitles[0].stream);
		s.pump_for(3);
		CHECK(s.player.state() != Player::State::Failed, "%s failed after selecting subtitles: %s", name,
		      s.player.error().c_str());
	}
	json_field(std::string(name) + "_audio_tracks", double(audio.size()));
	json_field(std::string(name) + "_subtitle_tracks", double(subtitles.size()));
	s.player.close();
	printf("PASS %s playback%s through WireGuard (audio=%zu subtitles=%zu)\n", name,
	       seek_to > 0 ? " and seek" : "", audio.size(), subtitles.size());
}

void play_live(const char* name, const std::string& url) {
	Session s;
	s.player.open(remote(url));
	CHECK(s.until(40, [&] { return s.frames > 2; }), "%s did not start: state=%d error=%s", name,
	      int(s.player.state()), s.player.error().c_str());
	const double first = s.last_pts;
	// Long enough that the origin publishes several more segments: playback
	// can only continue by refreshing the playlist/manifest.
	CHECK(s.until(40, [&] { return s.last_pts >= first + 5; }), "%s did not keep playing: pts %.2f -> %.2f state=%d %s",
	      name, first, s.last_pts, int(s.player.state()), s.player.error().c_str());
	s.player.close();
	printf("PASS %s live playback across refreshes\n", name);
}

bool reopen_after_recovery(const char* name, const std::string& url) {
	CHECK(wait_for(60, [] { return vpn::healthy(); }), "VPN did not recover after %s: %s", name,
	      vpn::status_text().c_str());
	Session s;
	s.player.open(remote(url));
	const bool ok = s.until(40, [&] { return s.frames > 2 && s.player.position() >= 0.25; });
	CHECK(ok, "playback did not resume after %s: %s", name, s.player.error().c_str());
	s.player.close();
	printf("PASS playback reopened after %s\n", name);
	return ok;
}

}  // namespace

int main(int argc, char** argv) {
	if (argc != 2) return 2;
	setvbuf(stdout, nullptr, _IONBF, 0);
	g_dir = argv[1];
	const std::string local = getenv("STREMIO_PLAYBACK_LOCAL") ? getenv("STREMIO_PLAYBACK_LOCAL") : "";
	SDL_setenv("SDL_AUDIODRIVER", "dummy", 1);
	if (SDL_Init(SDL_INIT_AUDIO | SDL_INIT_TIMER | SDL_INIT_EVENTS) != 0) return 3;
	diagnostics_start(g_dir + "/diagnostics/logs");
	http_init(g_dir + "/ca-bundle.crt");
	vpn::configure(true, g_dir, {}, true);
	CHECK(wait_for(30, [] { return vpn::healthy(); }), "VPN never became healthy: %s", vpn::status_text().c_str());
	g_result << "{\"mode\":\"vpn\"";

	// 1. Progressive HTTPS with add-on headers and a Range seek.
	start_and_seek("https_progressive", "https://media.test/progressive.mkv", 5.0);
	// 2. HLS: redirected entry, cross-origin absolute audio rendition, AES-128
	//    key on a third origin, relative segments, a WebVTT subtitle rendition.
	start_and_seek("hls", "https://media.test/hls/start", 4.0);
	// 3. DASH: redirected manifest, relative video, absolute BaseURL audio.
	start_and_seek("dash", "https://media.test/dash/start", 4.0);
	// 4. Live HLS and DASH: playback depends on playlist/manifest refreshes.
	play_live("hls_live", "https://media.test/hls-live/a/index.m3u8");
	play_live("dash_live", "https://media.test/dash-live/a/manifest.mpd");

	// 5. External subtitles: fetched by the shared HTTP client, parsed locally.
	{
		const auto response = http_get("https://media.test/subs/external.srt", 15);
		CHECK(response.ok(), "external subtitle fetch failed: %d", response.status);
		const auto cues = parse_subtitle_file(response.body);
		CHECK(cues.size() == 1 && cues[0].rml.find("Protected subtitle") != std::string::npos,
		      "external subtitle did not parse");
		printf("PASS external subtitle through WireGuard\n");
	}

	// 6. Remote references that must never open a direct or non-HTTP input.
	{
		Session s;
		s.player.open(remote("https://media.test/redirect-loopback"));
		CHECK(s.failure_within(30) >= 0, "a redirect to loopback was not rejected");
		json_field("redirect_loopback_error", s.player.error());
		s.player.close();
		Session evil;
		evil.player.open(remote("https://media.test/hls/evil.m3u8"));
		evil.pump_for(6);
		CHECK(evil.frames == 0, "a playlist of file/loopback/rtp references produced video");
		evil.player.close();
		printf("PASS loopback redirects and file/loopback/RTP playlist entries are refused\n");
	}

	// 7. Sidecar killed during progressive playback; offline playback while blocked.
	{
		Session s;
		s.player.open(remote("https://media.test/progressive.mkv"));
		CHECK(s.until(30, [&] { return s.frames > 2; }), "progressive did not start before sidecar kill");
		step("cut-sidecar");
		const double failed = s.failure_within(60);
		CHECK(failed >= 0, "no user-visible error after the sidecar stopped (state=%d)", int(s.player.state()));
		json_field("sidecar_kill_error_s", failed);
		json_field("sidecar_kill_error", s.player.error());
		CHECK(s.player.error().find("VPN") != std::string::npos, "sidecar kill error is not meaningful: %s",
		      s.player.error().c_str());
		s.player.close();
		CHECK(!vpn::healthy(), "VPN still reported healthy without a sidecar");
		Session blocked;
		blocked.player.open(remote("https://media.test/progressive.mkv"));
		CHECK(blocked.failure_within(15) >= 0, "remote playback opened while the VPN was blocked");
		json_field("blocked_open_error", blocked.player.error());
		blocked.player.close();
		Session offline;
		Player::Options options;
		options.url = local;
		offline.player.open(options);
		CHECK(offline.until(20, [&] { return offline.frames > 2 && offline.player.position() >= 0.25; }),
		      "completed local playback failed while the VPN was blocked: %s", offline.player.error().c_str());
		offline.player.close();
		printf("PASS sidecar kill: error after %.1fs, remote blocked, local playback continues\n", failed);
		step("restore-sidecar");
		reopen_after_recovery("sidecar restart", "https://media.test/progressive.mkv");
	}

	// 8. Tunnel down (provider stops answering) during live HLS, which can
	//    only continue by fetching: buffered media may play, then remote
	//    fetching must end in a visible error rather than an endless wait.
	{
		Session s;
		s.player.open(remote("https://media.test/hls-live/b/index.m3u8"));
		CHECK(s.until(40, [&] { return s.frames > 2; }), "live HLS did not start before the tunnel cut");
		step("cut-tunnel");
		const double failed = s.failure_within(150);
		CHECK(failed >= 0, "no user-visible error after the tunnel went down (state=%d)", int(s.player.state()));
		json_field("tunnel_down_error_s", failed);
		json_field("tunnel_down_error", s.player.error());
		CHECK(!s.player.error().empty(), "tunnel down produced an empty error");
		s.player.close();
		printf("PASS tunnel down during live HLS: error after %.1fs: %s\n", failed, s.player.error().c_str());
		step("restore-tunnel");
		reopen_after_recovery("tunnel restore", "https://media.test/hls/start");
	}

	// 9. Tunnel DNS failure during live DASH, then new opens fail until restored.
	{
		Session s;
		s.player.open(remote("https://media.test/dash-live/c/manifest.mpd"));
		CHECK(s.until(40, [&] { return s.frames > 2; }), "live DASH did not start before the DNS failure");
		step("fail-dns");
		s.pump_for(8);
		json_field("dns_failure_live_state", double(int(s.player.state())));
		s.player.close();
		Session fresh;
		fresh.player.open(remote("https://cdn.test/dash/manifest.mpd"));
		const double failed = fresh.failure_within(60);
		CHECK(failed >= 0, "DASH opened without tunnel DNS");
		json_field("dns_failure_error_s", failed);
		json_field("dns_failure_error", fresh.player.error());
		CHECK(fresh.player.error().find("DNS") != std::string::npos, "DNS failure error is not meaningful: %s",
		      fresh.player.error().c_str());
		fresh.player.close();
		printf("PASS tunnel DNS failure: new opens fail after %.1fs without system DNS\n", failed);
		step("restore-dns");
		reopen_after_recovery("DNS restore", "https://media.test/dash/start");
	}

	// 10. SOCKS capacity exhausted by other sessions: bounded failure, then recovery.
	{
		step("exhaust");
		Session s;
		s.player.open(remote("https://media.test/progressive.mkv"));
		const double failed = s.failure_within(60);
		CHECK(failed >= 0, "playback did not fail with the proxy at capacity (state=%d)", int(s.player.state()));
		json_field("capacity_error_s", failed);
		json_field("capacity_error", s.player.error());
		CHECK(s.player.error().find("VPN") != std::string::npos, "capacity error is not meaningful: %s",
		      s.player.error().c_str());
		s.player.close();
		printf("PASS proxy capacity exhausted: error after %.1fs\n", failed);
		step("release");
		reopen_after_recovery("capacity release", "https://media.test/progressive.mkv");
	}

	g_result << ",\"checks\":" << g_checks << "}\n";
	std::ofstream(g_dir + "/result.json") << g_result.str();
	vpn::configure(false, g_dir, {}, false);
	diagnostics_stop();
	SDL_Quit();
	printf("PLAYBACK_WG_OK checks=%d\n", g_checks);
	fflush(stdout);
	_exit(0);
}
