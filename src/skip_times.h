// Chapter and IntroDB timing adapted from Sp9nky's unofficial Stremio PS5
// port v1.6.3. Adapted for both playback backends and validated media times.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "util.h"

#include <algorithm>
#include <cmath>
#include <string_view>

struct PlaybackChapter {
	std::string title;
	double start, end;
};

struct SkipTimes {
	double intro_start = -1, intro_end = -1, credits_start = -1, credits_end = -1;

	bool offers_intro(double position) const {
		return intro_start >= 0 && position >= intro_start && position < intro_end - 3;
	}
};

inline SkipTimes skip_times(const std::vector<PlaybackChapter>& chapters, SkipTimes fallback, double duration) {
	if (!std::isfinite(duration) || duration <= 0) return {};
	const auto intro_valid = [duration](double start, double end) {
		return std::isfinite(start) && std::isfinite(end) && start >= 0 &&
		       end - start >= 5 && end - start <= 300 && end <= duration * 0.6;
	};
	const auto credits_valid = [duration](double start) {
		return std::isfinite(start) && start >= duration * 0.6 && start <= duration - 5;
	};
	if (!intro_valid(fallback.intro_start, fallback.intro_end)) fallback.intro_start = fallback.intro_end = -1;
	if (!credits_valid(fallback.credits_start) || fallback.credits_end > duration + 20)
		fallback.credits_start = -1;

	bool have_intro = false, have_credits = false;
	for (const auto& chapter : chapters) {
		std::string title = " " + lower(chapter.title) + " ";
		for (char& c : title)
			if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9')) c = ' ';
		const auto matches = [&](std::initializer_list<const char*> words) {
			return std::any_of(words.begin(), words.end(), [&](const char* word) {
				return title.find(" " + std::string(word) + " ") != std::string::npos;
			});
		};
		const bool opening = matches({"intro", "introduction", "opening", "op", "title sequence", "main title", "main titles"});
		if (!have_intro && opening && intro_valid(chapter.start, chapter.end)) {
			fallback.intro_start = chapter.start;
			fallback.intro_end = chapter.end;
			have_intro = true;
		}
		if (!have_credits && !opening && matches({"credits", "outro", "ending", "ed", "end titles"}) &&
		    credits_valid(chapter.start)) {
			fallback.credits_start = chapter.start;
			have_credits = true;
		}
	}
	return fallback;
}

inline SkipTimes introdb_times(const json& result) {
	const auto& intro = jobj(result, "intro");
	const auto& outro = jobj(result, "outro");
	return {jnum(intro, "start_sec", -1), jnum(intro, "end_sec", -1),
	        jnum(outro, "start_sec", -1), jnum(outro, "end_sec", -1)};
}

inline std::string introdb_url(const std::string& video_id) {
	const std::string_view id = video_id;
	const auto first = id.find(':'), last = id.rfind(':');
	if (id.substr(0, 2) != "tt" || first < 3 || first > 15 || first == last) return {};
	const auto digits = [](std::string_view text, size_t limit) {
		return !text.empty() && text.size() <= limit &&
		       std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
	};
	const auto season = id.substr(first + 1, last - first - 1), episode = id.substr(last + 1);
	if (!digits(id.substr(2, first - 2), 13) || !digits(season, 5) || !digits(episode, 5)) return {};
	return "https://api.introdb.app/segments?imdb_id=" + std::string(id.substr(0, first)) +
	       "&season=" + std::string(season) + "&episode=" + std::string(episode);
}
