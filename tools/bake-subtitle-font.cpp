// ps5-homebrew-ui - Offline SDF font atlas baker (host tool).
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
//
// usage: bake_font <font.ttf> <out.huifont> [pixel_size=56] [sdf_range=8] [atlas=1024]
//                  [glyphs=basic|european|thai-regular|thai-bold|cjk|hangul] [additional.ttf ...]
// Bakes printable ASCII plus a few UI symbols into a single-channel signed
// distance field atlas with metrics and kerning (see src/gfx/font_format.hpp).

#define STB_TRUETYPE_IMPLEMENTATION
#include "../vendor/ps5-homebrew-ui/third_party/stb/stb_truetype.h"

#include "../vendor/ps5-homebrew-ui/src/gfx/font_format.hpp"
#include "../vendor/ps5-homebrew-ui/src/gfx/thai_anchors.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string_view>
#include <vector>

namespace
{

namespace ff = hui::gfx::font_format;

struct Baked
{
    int codepoint = 0;
    int w = 0;
    int h = 0;
    int xoff = 0;
    int yoff = 0;
    float advance = 0.0f;
    unsigned char *bitmap = nullptr;
    int x = 0;
    int y = 0;
};

struct Face
{
    std::vector<unsigned char> bytes;
    stbtt_fontinfo font{};

    bool load(const char *path)
    {
        std::ifstream input(path, std::ios::binary);
        bytes.assign(std::istreambuf_iterator<char>(input), {});
        if (!bytes.empty() && stbtt_InitFont(&font, bytes.data(), stbtt_GetFontOffsetForIndex(bytes.data(), 0)))
            return true;
        std::fprintf(stderr, "cannot read font %s\n", path);
        return false;
    }
};

void add_range(std::vector<int> &out, int first, int last)
{
    for (int cp = first; cp <= last; ++cp)
        out.push_back(cp);
}

// european adds the letters of western and central European languages,
// modern Greek and basic Cyrillic (Latin-1 Supplement, Latin Extended-A,
// U+0386 to U+03CE, U+0410 to U+044F, Io), curly quotation marks, the euro
// and the trade mark sign: about 450 more glyphs, which need a 2048 atlas at
// 56 pixels. A face without Greek (Montserrat) simply skips those letters.
std::vector<int> codepoints(bool european)
{
    std::vector<int> result;
    for (int c = 32; c < 127; ++c)
        result.push_back(c);
    if (european)
    {
        for (int c = 0x00A1; c <= 0x017F; ++c)
            result.push_back(c);
        // Greek with its tonos accents and dialytika; three code points in
        // the range are not assigned.
        for (int c = 0x0386; c <= 0x03CE; ++c)
        {
            if (c != 0x0387 && c != 0x038B && c != 0x038D && c != 0x03A2)
                result.push_back(c);
        }
        for (int c = 0x0410; c <= 0x044F; ++c)
            result.push_back(c);
        const int more[] = {0x0401, 0x0451, 0x2018, 0x2019, 0x201C, 0x201D, 0x201E, 0x20AC, 0x2122};
        result.insert(result.end(), std::begin(more), std::end(more));
    }
    // Middle dot, multiplication sign, copyright, degree, en/em dash, bullet,
    // ellipsis, arrows, check mark, and (in fonts that have them) a full
    // block, a black circle and four pointing triangles. Glyphs a font lacks
    // are skipped; test with Font::has_glyph before relying on one.
    const int extra[] = {0x00B7, 0x00D7, 0x00A9, 0x00B0, 0x2013, 0x2014, 0x2022, 0x2026,
                         0x2190, 0x2191, 0x2192, 0x2193, 0x2713, 0x2588, 0x25CF, 0x25B2,
                         0x25B6, 0x25BC, 0x25C0};
    for (const int c : extra)
    {
        // The european set already has the Latin-1 ones.
        if (std::find(result.begin(), result.end(), c) == result.end())
            result.push_back(c);
    }
    // Stremio subtitle shaping emits Hebrew/Arabic presentation forms.
    const int ranges[][2] = {{0x0590,0x06FF},{0x0750,0x077F},{0x08A0,0x08FF},{0xFB1D,0xFDFF},{0xFE70,0xFEFF}};
    for (const auto& range : ranges)
        for (int c = range[0]; c <= range[1]; ++c)
            if (std::find(result.begin(), result.end(), c) == result.end()) result.push_back(c);
    return result;
}

template <typename T> void put(std::vector<unsigned char> &out, const T &value)
{
    const auto *bytes = reinterpret_cast<const unsigned char *>(&value);
    out.insert(out.end(), bytes, bytes + sizeof(T));
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 3)
    {
        std::fprintf(stderr, "usage: %s font.ttf out.huifont [pixel_size] [sdf_range] [atlas]"
                             " [basic|european|thai-regular|thai-bold|cjk|hangul] [additional.ttf ...]\n", argv[0]);
        return 2;
    }
    const float pixel_size = argc > 3 ? std::strtof(argv[3], nullptr) : 56.0f;
    const int range = argc > 4 ? std::atoi(argv[4]) : 8;
    const int atlas_size = argc > 5 ? std::atoi(argv[5]) : 1024;
    const std::string_view mode = argc > 6 ? argv[6] : "basic";
    const bool cjk = mode == "cjk" || mode == "hangul";
    const bool thai = mode == "thai-regular" || mode == "thai-bold";
    const bool extra = cjk || thai;
    std::vector<Face> faces(1 + std::max(0, argc - 7));
    for (std::size_t i = 0; i < faces.size(); ++i)
        if (!faces[i].load(i == 0 ? argv[1] : argv[6 + i]))
            return 1;
    const stbtt_fontinfo &font = faces[0].font;
    const float scale = stbtt_ScaleForMappingEmToPixels(&font, pixel_size);

    std::vector<int> requested;
    if (thai)
    {
        requested = {0x00a0, 0x200b, 0x20aa};
        add_range(requested, 0x0590, 0x05ff);
        add_range(requested, 0xfb1d, 0xfb4f);
        add_range(requested, 0x0e00, 0x0e7f);
        const auto &anchors = mode == "thai-bold" ? thai_anchors::kBold : thai_anchors::kRegular;
        auto add_form = [&](int index) {
            if (index > 0) requested.push_back(ff::kThaiGlyph + index);
        };
        for (int i = 0; i < anchors.n_narrow; ++i)
            add_form(anchors.narrow[i].glyph);
        for (int i = 0; i < anchors.n_stacked; ++i)
            add_form(anchors.stacked[i].small_glyph);
        for (int i = 0; i < anchors.n_forms; ++i)
        {
            add_form(anchors.forms[i].base_glyph);
            add_form(anchors.forms[i].mark_glyph);
        }
        std::sort(requested.begin(), requested.end());
        requested.erase(std::unique(requested.begin(), requested.end()), requested.end());
    }
    else if (mode == "hangul")
    {
        add_range(requested, 0x1100, 0x11ff);
        add_range(requested, 0x3130, 0x318f);
        add_range(requested, 0xa960, 0xa97f);
        add_range(requested, 0xac00, 0xd7ff);
        add_range(requested, 0xffa0, 0xffdc);
    }
    else if (cjk)
    {
        add_range(requested, 0x2000, 0x2e7f);
        add_range(requested, 0x2e80, 0x312f);
        add_range(requested, 0x3190, 0x9fff);
        add_range(requested, 0xf900, 0xfaff);
        add_range(requested, 0xfe10, 0xfe6f);
        add_range(requested, 0xff00, 0xff9f);
        add_range(requested, 0xffdd, 0xffef);
        add_range(requested, 0x1aff0, 0x1b16f);
        add_range(requested, 0x20000, 0x323af);
    }
    else
        requested = codepoints(mode == "european");

    std::vector<Baked> glyphs;
    for (int codepoint : requested)
    {
        const bool thai_glyph = thai && (codepoint >= int(ff::kThaiGlyph) ||
                                        (codepoint >= 0x0e00 && codepoint <= 0x0e7f));
        const stbtt_fontinfo *source = nullptr;
        int index = 0;
        for (const Face &face : faces)
        {
            index = codepoint >= int(ff::kThaiGlyph) ? codepoint - int(ff::kThaiGlyph)
                                                    : stbtt_FindGlyphIndex(&face.font, codepoint);
            if (index != 0 || (!extra && codepoint == ' '))
            {
                source = &face.font;
                break;
            }
        }
        if (source == nullptr)
        {
            if (!extra) std::fprintf(stderr, "skipping U+%04X (not in font)\n", codepoint);
            continue;
        }
        const float glyph_scale = stbtt_ScaleForMappingEmToPixels(source, pixel_size) *
                                  (thai_glyph ? thai_anchors::kEmScale : cjk ? 0.94f : 1.0f);
        Baked glyph;
        glyph.codepoint = codepoint;
        int advance = 0;
        int bearing = 0;
        stbtt_GetGlyphHMetrics(source, index, &advance, &bearing);
        glyph.advance = static_cast<float>(advance) * glyph_scale;
        glyph.bitmap = stbtt_GetGlyphSDF(source, glyph_scale, index, range, 128,
                                             128.0f / static_cast<float>(range), &glyph.w, &glyph.h,
                                             &glyph.xoff, &glyph.yoff);
        glyphs.push_back(glyph);
    }

    // Shelf packing, tallest first, one pixel of spacing.
    std::vector<Baked *> order;
    for (Baked &glyph : glyphs)
        order.push_back(&glyph);
    std::sort(order.begin(), order.end(), [](const Baked *a, const Baked *b) { return a->h > b->h; });
    int pen_x = 1;
    int pen_y = 1;
    int shelf = 0;
    for (Baked *glyph : order)
    {
        if (glyph->bitmap == nullptr)
            continue;
        if (pen_x + glyph->w + 1 > atlas_size)
        {
            pen_x = 1;
            pen_y += shelf + 1;
            shelf = 0;
        }
        if (pen_y + glyph->h + 1 > atlas_size)
        {
            std::fprintf(stderr, "atlas %d is too small\n", atlas_size);
            return 1;
        }
        glyph->x = pen_x;
        glyph->y = pen_y;
        pen_x += glyph->w + 1;
        shelf = std::max(shelf, glyph->h);
    }
    const int atlas_height = std::min(atlas_size, pen_y + shelf + 1);
    std::vector<unsigned char> atlas(static_cast<std::size_t>(atlas_size * atlas_height), 0);
    for (const Baked &glyph : glyphs)
    {
        for (int row = 0; glyph.bitmap != nullptr && row < glyph.h; ++row)
            std::memcpy(&atlas[static_cast<std::size_t>((glyph.y + row) * atlas_size + glyph.x)],
                        glyph.bitmap + row * glyph.w, static_cast<std::size_t>(glyph.w));
    }

    std::vector<ff::Kern> kerns;
    if (!extra)
    {
        for (const Baked &a : glyphs)
        {
            for (const Baked &b : glyphs)
            {
                const int kern = stbtt_GetCodepointKernAdvance(&font, a.codepoint, b.codepoint);
                if (kern != 0)
                    kerns.push_back(ff::Kern{static_cast<std::uint32_t>(a.codepoint),
                                             static_cast<std::uint32_t>(b.codepoint),
                                             static_cast<float>(kern) * scale});
            }
        }
    }

    int ascent = 0;
    int descent = 0;
    int line_gap = 0;
    stbtt_GetFontVMetrics(&font, &ascent, &descent, &line_gap);
    ff::Header header{};
    header.magic = ff::kMagic;
    header.version = ff::kVersion;
    header.atlas_width = static_cast<std::uint16_t>(atlas_size);
    header.atlas_height = static_cast<std::uint16_t>(atlas_height);
    header.pixel_size = pixel_size;
    header.sdf_range = static_cast<float>(range);
    header.ascent = static_cast<float>(ascent) * scale;
    header.descent = static_cast<float>(descent) * scale;
    header.line_gap = static_cast<float>(line_gap) * scale;
    header.glyph_count = static_cast<std::uint32_t>(glyphs.size());
    header.kern_count = static_cast<std::uint32_t>(kerns.size());

    std::vector<unsigned char> out;
    put(out, header);
    std::sort(glyphs.begin(), glyphs.end(), [](const Baked &a, const Baked &b) { return a.codepoint < b.codepoint; });
    for (const Baked &glyph : glyphs)
    {
        ff::Glyph record{};
        record.codepoint = static_cast<std::uint32_t>(glyph.codepoint);
        record.x = static_cast<std::uint16_t>(glyph.x);
        record.y = static_cast<std::uint16_t>(glyph.y);
        record.w = static_cast<std::uint16_t>(glyph.w);
        record.h = static_cast<std::uint16_t>(glyph.h);
        record.offset_x = static_cast<float>(glyph.xoff);
        record.offset_y = static_cast<float>(glyph.yoff);
        record.advance = glyph.advance;
        put(out, record);
    }
    std::sort(kerns.begin(), kerns.end(), [](const ff::Kern &a, const ff::Kern &b) {
        return a.first != b.first ? a.first < b.first : a.second < b.second;
    });
    for (const ff::Kern &kern : kerns)
        put(out, kern);
    out.insert(out.end(), atlas.begin(), atlas.end());

    std::FILE *file = std::fopen(argv[2], "wb");
    if (file == nullptr || std::fwrite(out.data(), 1, out.size(), file) != out.size())
    {
        std::fprintf(stderr, "cannot write %s\n", argv[2]);
        return 1;
    }
    std::fclose(file);
    for (Baked &glyph : glyphs)
        stbtt_FreeSDF(glyph.bitmap, nullptr);
    std::printf("%s: %zu glyphs, %zu kerning pairs, atlas %dx%d, %zu bytes\n", argv[2], glyphs.size(),
                kerns.size(), atlas_size, atlas_height, out.size());
    return 0;
}
