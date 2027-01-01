// HTTP access for libVLC through Stremio's cancellable curl input.
// The access callback layout follows VLC-PS5's ps5http.c and VideoLAN's
// modules/access/imem-access.c. Same-origin HLS/DASH requests keep add-on headers.
// SPDX-License-Identifier: GPL-3.0-or-later
#define MODULE_NAME stremiohttp
#define MODULE_STRING "stremiohttp"

#include <vlc_common.h>
#include <vlc_access.h>
#include <vlc_plugin.h>
#include <vlc_variables.h>

#include "player_vlc_bridge.h"
#include <cstdlib>
#include <cstring>
#include <new>

namespace {
struct HttpInput {
    void* input = nullptr;
    int64_t size = -1;
    char* type = nullptr;
    ~HttpInput() { free(type); }
};

ssize_t read_input(stream_t* access, void* data, size_t size) {
    auto* input = static_cast<HttpInput*>(access->p_sys);
    // The bridge blocks until data arrives, so a negative result is terminal
    // (cancelled, failed or routing lost; the player records why). VLC 3
    // treats -1 from an access as "retry": its prefetch filter would spin on
    // it forever and block teardown. Report end of stream instead.
    const ssize_t result = stremio_vlc_input_read(input->input, static_cast<unsigned char*>(data), size);
    return result < 0 ? 0 : result;
}

int seek_input(stream_t* access, uint64_t offset) {
    auto* input = static_cast<HttpInput*>(access->p_sys);
    return stremio_vlc_input_seek(input->input, offset) == 0 ? VLC_SUCCESS : VLC_EGENERIC;
}

int control_input(stream_t* access, int query, va_list args) {
    auto* input = static_cast<HttpInput*>(access->p_sys);
    switch (query) {
        case STREAM_CAN_SEEK: *va_arg(args, bool*) = input->size >= 0; break;
        case STREAM_CAN_FASTSEEK: *va_arg(args, bool*) = false; break;
        case STREAM_CAN_PAUSE:
        case STREAM_CAN_CONTROL_PACE: *va_arg(args, bool*) = true; break;
        case STREAM_GET_SIZE:
            if (input->size < 0) return VLC_EGENERIC;
            *va_arg(args, uint64_t*) = uint64_t(input->size);
            break;
        case STREAM_GET_PTS_DELAY:
            *va_arg(args, int64_t*) = INT64_C(1000) * var_InheritInteger(access, "network-caching");
            break;
        case STREAM_GET_CONTENT_TYPE:
            if (!input->type || !*input->type) return VLC_EGENERIC;
            if (!(*va_arg(args, char**) = strdup(input->type))) return VLC_ENOMEM;
            break;
        case STREAM_SET_PAUSE_STATE: break;
        default: return VLC_EGENERIC;
    }
    return VLC_SUCCESS;
}

int open_input(vlc_object_t* object) {
    auto* access = reinterpret_cast<stream_t*>(object);
    void* owner = var_InheritAddress(access, "stremio-http-opaque");
    if (!owner || !access->psz_url) return VLC_EGENERIC;
    auto* input = new(std::nothrow) HttpInput;
    if (!input) return VLC_ENOMEM;
    if (stremio_vlc_http_open(owner, access->psz_url, &input->input, &input->size)) {
        delete input;
        return VLC_EGENERIC;
    }
    char* url = nullptr;
    if (stremio_vlc_http_info(input->input, &url, &input->type) != 0) {
        free(url);
        stremio_vlc_input_close(input->input);
        delete input;
        return VLC_EGENERIC;
    }
    if (*url && strcmp(url, access->psz_url) != 0) {
        // Relative playlist URLs are resolved against the final HTTP response URL.
        const char* location = strstr(url, "://");
        if (!location) {
            free(url);
            stremio_vlc_input_close(input->input);
            delete input;
            return VLC_EGENERIC;
        }
        free(access->psz_url);
        access->psz_url = url;
        access->psz_location = location + 3;
    } else {
        free(url);
    }
    access->p_sys = input;
    access->pf_read = read_input;
    access->pf_block = nullptr;
    access->pf_seek = input->size >= 0 ? seek_input : nullptr;
    access->pf_control = control_input;
    return VLC_SUCCESS;
}

void close_input(vlc_object_t* object) {
    auto* access = reinterpret_cast<stream_t*>(object);
    auto* input = static_cast<HttpInput*>(access->p_sys);
    stremio_vlc_input_close(input->input);
    delete input;
}
}

vlc_module_begin()
    set_shortname("Stremio HTTP")
    set_description("Stremio HTTP input with addon request headers")
    set_category(CAT_INPUT)
    set_subcategory(SUBCAT_INPUT_ACCESS)
    set_capability("access", 500)
    add_shortcut("http", "https")
    set_callbacks(open_input, close_input)
vlc_module_end()
