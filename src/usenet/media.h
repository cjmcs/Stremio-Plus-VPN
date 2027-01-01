// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <memory>
#include <string>
#include <vector>

struct AVIOContext;

namespace usenet {

struct Media;
enum class Container { Matroska, Avi, TransportStream };

std::shared_ptr<const Media> prepare_media(const std::string& nzb_url, const std::vector<std::string>& servers,
    int season, int episode, const std::atomic<bool>* cancel, std::string& error);
AVIOContext* open_media(const std::shared_ptr<const Media>& media, const std::atomic<bool>* cancel, std::string& error);
Container container(const Media& media);
bool owns_media(const AVIOContext* io);
void close_media(AVIOContext** io);
std::string media_error(const AVIOContext* io);

}  // namespace usenet
