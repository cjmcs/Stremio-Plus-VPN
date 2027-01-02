// SPDX-License-Identifier: GPL-3.0-or-later
// Chooses the playback engine for each video. Only the selected engine is
// constructed; switching closes the other one before the new one opens, so
// the two never hold the audio output or a decoder at the same time.
#include "player.h"

#include <algorithm>

#include "hwdec_ps5.h"
#include "util.h"

bool Player::engine_available(Engine engine) {
#ifdef STREMIO_USE_LIBVLC
	(void)engine;
	return true;
#else
	return engine == Engine::Builtin;
#endif
}

Player::Engine Player::resolve_engine(Engine requested) {
	if (engine_available(requested)) return requested;
	return requested == Engine::Vlc ? Engine::Builtin : Engine::Vlc;
}

// The selected engine always has an idle instance, so seeking or pausing
// before the first open() behaves as it did with a single engine.
void Player::create_engine() {
#ifdef STREMIO_USE_LIBVLC
	if (engine_ == Engine::Vlc) {
		if (!vlc_) vlc_ = std::make_unique<VlcPlayer>();
		vlc_->set_volume(volume_percent_);
		return;
	}
#endif
	if (!builtin_) builtin_ = std::make_unique<FfmpegPlayer>();
	builtin_->set_volume(volume_percent_);
}

Player::Player() : engine_(resolve_engine(Engine::Vlc)) { create_engine(); }

Player::~Player() { close(); }

template <typename F> auto Player::with_engine(F&& f) const {
#ifdef STREMIO_USE_LIBVLC
	if (engine_ == Engine::Vlc) return f(vlc_.get());
#endif
	return f(builtin_.get());
}

void Player::open(const Options& opts) {
	const Engine wanted = resolve_engine(opts.engine);
	if (wanted != engine_) {
		close();
		builtin_.reset();
#ifdef STREMIO_USE_LIBVLC
		vlc_.reset();
#endif
		// The built-in player keeps hardware decoders for the next video.
		HwDecoder::release_idle();
		engine_ = wanted;
	}
	dlog("player: %s engine", engine_ == Engine::Vlc ? "VLC" : "built-in");
	volume_percent_ = playback_volume::clamp_percent(opts.volume_percent);
	create_engine();
#ifdef STREMIO_USE_LIBVLC
	if (engine_ == Engine::Vlc) {
		vlc_->open(opts);
		return;
	}
#endif
	builtin_->open(opts);
}

void Player::poll() {
#ifdef STREMIO_USE_LIBVLC
	if (engine_ != Engine::Vlc || !vlc_) return;
	double resume = 0;
	Options options;
	if (!vlc_->take_builtin_handoff(resume, options)) return;
	dlog("player: continuing in the built-in engine at %.3fs after the VLC hardware path was rejected", resume);
	options.engine = Engine::Builtin;
	options.start = resume;
	options.volume_percent = volume_percent_;
	// The position was already played, so it lies inside a growing download.
	options.progressive_resume_limit = std::max(options.progressive_resume_limit, resume);
	open(options);
#endif
}

void Player::close() {
	if (builtin_) builtin_->close();
#ifdef STREMIO_USE_LIBVLC
	if (vlc_) vlc_->close();
#endif
}

void Player::set_volume(int percent) {
	volume_percent_ = playback_volume::clamp_percent(percent);
	if (builtin_) builtin_->set_volume(volume_percent_);
#ifdef STREMIO_USE_LIBVLC
	if (vlc_) vlc_->set_volume(volume_percent_);
#endif
}

#define PLAYER_FORWARD(result, name, params, args, fallback)                         \
	result Player::name params {                                                     \
		return with_engine([&](auto* backend) -> result { return backend ? backend->name args : fallback; }); \
	}
#define PLAYER_FORWARD_CONST(result, name, params, args, fallback)                   \
	result Player::name params const {                                               \
		return with_engine([&](auto* backend) -> result { return backend ? backend->name args : fallback; }); \
	}
#define PLAYER_FORWARD_VOID(name, params, args)                                      \
	void Player::name params {                                                       \
		with_engine([&](auto* backend) { if (backend) backend->name args; });                          \
	}

PLAYER_FORWARD_CONST(Player::State, state, (), (), State::Idle)
PLAYER_FORWARD_CONST(std::string, error, (), (), std::string())
PLAYER_FORWARD_CONST(bool, paused, (), (), false)
PLAYER_FORWARD_VOID(set_paused, (bool p), (p))
PLAYER_FORWARD_CONST(bool, buffering, (int* percent), (percent), false)
PLAYER_FORWARD_CONST(bool, video_expected, (), (), false)
PLAYER_FORWARD(double, position, (), (), 0.0)
PLAYER_FORWARD_CONST(double, duration, (), (), 0.0)
PLAYER_FORWARD_CONST(bool, progressive_download, (), (), false)
PLAYER_FORWARD_CONST(double, seekable_until, (), (), 0.0)
PLAYER_FORWARD_VOID(seek, (double t), (t))
PLAYER_FORWARD_CONST(std::vector<PlaybackChapter>, chapters, (), (), std::vector<PlaybackChapter>())
PLAYER_FORWARD_CONST(std::vector<Player::Track>, audio_tracks, (), (), std::vector<Player::Track>())
PLAYER_FORWARD_CONST(int, audio_stream, (), (), -1)
PLAYER_FORWARD_VOID(select_audio, (int stream), (stream))
PLAYER_FORWARD_CONST(bool, audio_passthrough_active, (), (), false)
PLAYER_FORWARD_CONST(std::vector<Player::Track>, subtitle_tracks, (), (), std::vector<Player::Track>())
PLAYER_FORWARD_VOID(select_subtitle, (int stream), (stream))
PLAYER_FORWARD(std::string, embedded_subtitle, (int stream, double t), (stream, t), std::string())
PLAYER_FORWARD(bool, take_frame, (VideoFrame& out), (out), false)
PLAYER_FORWARD(std::string, stats, (), (), std::string())
PLAYER_FORWARD_CONST(std::string, codec_summary, (), (), std::string())
PLAYER_FORWARD_CONST(double, source_fps, (), (), 0.0)
PLAYER_FORWARD_CONST(std::string, audio_output_status, (), (), std::string())
PLAYER_FORWARD_VOID(log_stats, (), ())
PLAYER_FORWARD_CONST(bool, too_heavy, (), (), false)
