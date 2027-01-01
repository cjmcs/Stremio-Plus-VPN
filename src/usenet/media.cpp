// SPDX-License-Identifier: GPL-3.0-or-later
#include "media.h"
#include "nntp.h"
#include "nzb.h"
#include "yenc.h"
#include "../torrent/engine.h"
#include "../util.h"

extern "C" {
#include <libavformat/avio.h>
#include <libavutil/error.h>
#include <libavutil/mem.h>
}

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <optional>

namespace usenet {

struct Media {
    HttpRouting routing;
    Server server;
    std::vector<NzbSegment> segments;
    YencPart initial, tail;
    Container format;
};

namespace {
bool usable_part(const YencPart& part, size_t index, size_t count) {
    return (count == 1 ? part.number <= 1 : part.number == index + 1) &&
           (!part.total || part.total == count) &&
           (index != 0 || part.offset == 0) &&
           (index + 1 != count || part.offset + part.data.size() == part.file_size);
}

std::string subject_file(const std::string& subject) {
    const auto quote = subject.find('"');
    const auto end = quote == std::string::npos ? quote : subject.find('"', quote + 1);
    return end == std::string::npos ? std::string() : subject.substr(quote + 1, end - quote - 1);
}

std::optional<Container> video_header(const std::vector<uint8_t>& bytes) {
    const auto match = [&](size_t offset, const char* magic, size_t size) {
        return offset <= bytes.size() && size <= bytes.size() - offset &&
               std::memcmp(bytes.data() + offset, magic, size) == 0;
    };
    if (match(0, "\x1a\x45\xdf\xa3", 4)) return Container::Matroska;
    if (match(0, "RIFF", 4) && match(8, "AVI ", 4)) return Container::Avi;
    if (bytes.size() > 376 && bytes[0] == 0x47 && bytes[188] == 0x47 && bytes[376] == 0x47)
        return Container::TransportStream;
    return std::nullopt;
}

struct Reader {
    std::shared_ptr<const Media> media;
    const std::atomic<bool>* cancel;
    Connection connection;
    YencPart cached;
    uint64_t position = 0;
    std::string error;

    Reader(std::shared_ptr<const Media> source, const std::atomic<bool>* stop)
        : media(std::move(source)), cancel(stop),
          connection(media->server, media->routing, [this] { return stopped(); }) {}

    bool stopped() const { return (cancel && cancel->load()) || !media->routing.valid(); }

    bool load(size_t index) {
        if ((!connection.is_open() && connection.open() != Nntp::Ok)) {
            error = connection.error();
            return false;
        }
        std::string wire;
        if (connection.body(media->segments[index].id, &wire) != Nntp::Ok) {
            error = connection.error();
            return false;
        }
        YencPart part;
        const uint64_t part_size = media->initial.data.size();
        if (!decode_yenc(wire, part) || !usable_part(part, index, media->segments.size()) ||
            part.file_size != media->initial.file_size || part.name != media->initial.name ||
            part.offset != index * part_size || part.data.size() != part_size) {
            error = "A Usenet video article failed its integrity check.";
            return false;
        }
        cached = std::move(part);
        return true;
    }

    const YencPart* locate() {
        const auto& first = media->initial;
        const auto index = size_t(position / first.data.size());
        if (index == 0) return &first;
        if (index == media->segments.size() - 1) return &media->tail;
        return (cached.number == index + 1 || load(index)) ? &cached : nullptr;
    }
};

int read(void* opaque, uint8_t* output, int size) {
    auto& reader = *static_cast<Reader*>(opaque);
    if (reader.stopped()) return AVERROR_EXIT;
    if (reader.position >= reader.media->initial.file_size) return AVERROR_EOF;
    try {
        const auto* part = reader.locate();
        if (reader.stopped()) return AVERROR_EXIT;
        if (!part) return AVERROR(EIO);
        const size_t offset = size_t(reader.position - part->offset);
        const size_t count = std::min(size_t(size), part->data.size() - offset);
        std::memcpy(output, part->data.data() + offset, count);
        reader.position += count;
        return int(count);
    } catch (const std::bad_alloc&) {
        return AVERROR(ENOMEM);
    }
}

int64_t seek(void* opaque, int64_t offset, int flags) {
    auto& reader = *static_cast<Reader*>(opaque);
    if (reader.stopped()) return AVERROR_EXIT;
    const auto length = int64_t(reader.media->initial.file_size);
    const auto mode = flags & ~AVSEEK_FORCE;
    if (mode == AVSEEK_SIZE) return length;
    int64_t base = 0;
    if (mode == SEEK_CUR) base = int64_t(reader.position);
    else if (mode == SEEK_END) base = length;
    else if (mode != SEEK_SET) return AVERROR(EINVAL);
    if (offset < -base || offset > length - base) return AVERROR(EINVAL);
    return int64_t(reader.position = base + offset);
}
}  // namespace

std::shared_ptr<const Media> prepare_media(const std::string& nzb_url, const std::vector<std::string>& servers,
    int season, int episode, const std::atomic<bool>* cancel, std::string& error) {
    const HttpRouting routing;
    if (!routing.vpn || !routing.valid()) { error = "Connect to WireGuard before opening Usenet."; return {}; }
    std::vector<Server> providers;
    for (const auto& address : servers) {
        Server config;
        if (parse_server(address, &config) && config.tls) providers.push_back(std::move(config));
        if (providers.size() == 4) break;
    }
    if (providers.empty()) { error = "This Usenet source has no valid TLS provider."; return {}; }
    Nzb index;
    if (!fetch_nzb(nzb_url, routing, cancel, index, error)) return {};
    std::vector<bt::FileInfo> choices;
    choices.reserve(index.files.size());
    for (const auto& file : index.files) {
        int64_t size = 0;
        for (const auto& segment : file.segments) size += segment.encoded_bytes;
        const auto path = subject_file(file.subject);
        const auto name = lower(path);
        if (ends_with(name, ".mkv") || ends_with(name, ".webm") || ends_with(name, ".avi") || ends_with(name, ".ts"))
            choices.push_back({path, size, 0});
        else
            choices.push_back({{}, 0, 0});
    }
    const int chosen = bt::Engine::guess_file(choices, season, episode);
    if (chosen < 0 || choices[size_t(chosen)].path.empty()) {
        error = "This NZB contains no supported direct video; archived Usenet releases are not supported.";
        return {};
    }
    auto& selected = index.files[size_t(chosen)];
    if (selected.segments.empty()) { error = "This Usenet video has no articles."; return {}; }
    for (const auto& provider : providers) {
        const auto stop = [&] { return (cancel && cancel->load()) || !routing.valid(); };
        if (stop()) break;
        Connection connection(provider, routing, stop);
        std::string wire;
        if (connection.open() != Nntp::Ok || connection.body(selected.segments.front().id, &wire) != Nntp::Ok) {
            error = connection.error();
            continue;
        }
        YencPart first;
        if (!decode_yenc(wire, first) || first.data.empty() || first.file_size > kMaxReleaseBytes ||
            !usable_part(first, 0, selected.segments.size()) || first.name != choices[size_t(chosen)].path) {
            error = "The first Usenet video article failed its integrity check.";
            continue;
        }
        const auto format = video_header(first.data);
        if (!format) {
            error = "The Usenet payload is not a supported video container.";
            continue;
        }
        YencPart last;
        const size_t count = selected.segments.size();
        if (count > 1) {
            if (connection.body(selected.segments.back().id, &wire) != Nntp::Ok) {
                error = connection.error();
                continue;
            }
            if (!decode_yenc(wire, last) || !usable_part(last, count - 1, count) || last.name != first.name ||
                last.file_size != first.file_size ||
                last.offset != uint64_t(count - 1) * first.data.size() ||
                last.data.empty() || last.data.size() > first.data.size()) {
                error = "The final Usenet video article failed its integrity check.";
                continue;
            }
        }
        if (stop()) break;
        error.clear();
        return std::make_shared<const Media>(Media{routing, provider, std::move(selected.segments),
            std::move(first), std::move(last), *format});
    }
    if (cancel && cancel->load()) error = "cancelled";
    else if (!routing.valid()) error = "The VPN route changed during Usenet playback startup.";
    else if (error.empty()) error = "No Usenet provider served the video.";
    return {};
}

AVIOContext* open_media(const std::shared_ptr<const Media>& media, const std::atomic<bool>* cancel, std::string& error) {
    if (!media || !media->routing.valid() || (cancel && cancel->load())) {
        error = "The Usenet playback route is no longer available.";
        return nullptr;
    }
    auto reader = std::make_unique<Reader>(media, cancel);
    constexpr int capacity = 64 * 1024;
    auto* buffer = static_cast<uint8_t*>(av_malloc(capacity));
    auto* io = buffer ? avio_alloc_context(buffer, capacity, 0, reader.get(), read, nullptr, seek) : nullptr;
    if (!io) {
        av_free(buffer);
        error = "Could not allocate a Usenet playback buffer.";
        return nullptr;
    }
    io->seekable = AVIO_SEEKABLE_NORMAL;
    reader.release();
    return io;
}

Container container(const Media& media) { return media.format; }

bool owns_media(const AVIOContext* io) { return io && io->read_packet == read; }

void close_media(AVIOContext** io) {
    if (!io || !owns_media(*io)) return;
    delete static_cast<Reader*>((*io)->opaque);
    av_freep(&(*io)->buffer);
    avio_context_free(io);
}

std::string media_error(const AVIOContext* io) {
    return owns_media(io) ? static_cast<const Reader*>(io->opaque)->error : std::string();
}

}  // namespace usenet
