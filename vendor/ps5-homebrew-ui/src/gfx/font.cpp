// ps5-homebrew-ui - Baked SDF font: loading, measuring and glyph layout.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later

#include "gfx/font.hpp"
#include "gfx/thai_anchors.hpp"

#include <algorithm>
#include <cstring>
#include <iterator>

namespace hui::gfx
{

namespace ff = font_format;
namespace ta = ::thai_anchors;

namespace
{
constexpr std::uint32_t kSaraAm = 0x0e33;

bool thai_tone(std::uint32_t cp)
{
    return cp >= 0x0e48 && cp <= 0x0e4b;
}

bool thai_combining(std::uint32_t cp)
{
    return cp == 0x0e31 || (cp >= 0x0e34 && cp <= 0x0e3a) ||
           (cp >= 0x0e47 && cp <= 0x0e4e);
}

bool east_asian(std::uint32_t cp)
{
    return (cp >= 0x1100 && cp <= 0x11ff) || (cp >= 0x2e80 && cp <= 0x9fff) ||
           (cp >= 0xa960 && cp <= 0xa97f) || (cp >= 0xac00 && cp <= 0xd7ff) ||
           (cp >= 0xf900 && cp <= 0xfaff) || (cp >= 0xff00 && cp <= 0xffef) ||
           (cp >= 0x1aff0 && cp <= 0x1b16f) || (cp >= 0x20000 && cp <= 0x323af);
}

bool cjk_break(std::uint32_t before, std::uint32_t after)
{
    // A fallback break for unspaced text, keeping common punctuation with
    // the character it encloses or follows.
    constexpr std::u32string_view open = U"（［｛〈《「『【〔〖〘〚";
    constexpr std::u32string_view close = U"），．？！、。；：］｝〉》」』】〕〗〙〛ー";
    return east_asian(before) && east_asian(after) &&
           open.find(before) == open.npos && close.find(after) == close.npos;
}

template <typename T, typename Predicate>
const T *lookup(const T *values, int count, Predicate predicate)
{
    const T *end = values + count;
    const T *it = std::find_if(values, end, predicate);
    return it == end ? nullptr : it;
}

// Sara am decomposes into nikhahit and sara aa; the tone goes on nikhahit.
std::string split_sara_am(std::string_view text)
{
    constexpr std::string_view am = "\xE0\xB8\xB3", circle = "\xE0\xB9\x8D", aa = "\xE0\xB8\xB2";
    std::string out;
    std::size_t start = 0;
    for (std::size_t at; (at = text.find(am, start)) != std::string_view::npos; start = at + am.size())
    {
        std::size_t tone = at;
        if (at - start >= 3)
        {
            std::size_t end = at - 3;
            if (thai_tone(next_codepoint(text, &end)) && end == at)
                tone = at - 3;
        }
        out.append(text.substr(start, tone - start)).append(circle)
            .append(text.substr(tone, at - tone)).append(aa);
    }
    return out.append(text.substr(start));
}
} // namespace

std::uint32_t next_codepoint(std::string_view text, std::size_t *index)
{
    const auto byte = [&](std::size_t at) { return static_cast<unsigned char>(text[at]); };
    const std::size_t i = *index;
    const unsigned char lead = byte(i);
    int length = 1;
    std::uint32_t value = lead;
    if (lead >= 0xf0 && lead <= 0xf4)
    {
        length = 4;
        value = lead & 0x07u;
    }
    else if (lead >= 0xe0 && lead <= 0xef)
    {
        length = 3;
        value = lead & 0x0fu;
    }
    else if (lead >= 0xc2 && lead <= 0xdf)
    {
        length = 2;
        value = lead & 0x1fu;
    }
    else if (lead >= 0x80)
    {
        *index = i + 1;
        return 0xfffd;
    }
    if (i + static_cast<std::size_t>(length) > text.size())
    {
        *index = text.size();
        return 0xfffd;
    }
    for (int k = 1; k < length; ++k)
    {
        const unsigned char continuation = byte(i + static_cast<std::size_t>(k));
        if ((continuation & 0xc0u) != 0x80u)
        {
            *index = i + 1;
            return 0xfffd;
        }
        value = (value << 6) | (continuation & 0x3fu);
    }
    *index = i + static_cast<std::size_t>(length);
    if ((length == 2 && value < 0x80) || (length == 3 && value < 0x800) ||
        (length == 4 && value < 0x10000) || (value >= 0xd800 && value <= 0xdfff) ||
        value > 0x10ffff)
        return 0xfffd;
    return value;
}

bool Font::load(std::string_view data)
{
    error_.clear();
    if (data.size() < sizeof(ff::Header))
    {
        error_ = "font too small";
        return false;
    }
    std::memcpy(&header_, data.data(), sizeof(header_));
    if (header_.magic != ff::kMagic || header_.version != ff::kVersion ||
        header_.pixel_size <= 0.0f)
    {
        error_ = "not a huifont v1";
        return false;
    }
    const std::size_t glyph_bytes =
        static_cast<std::size_t>(header_.glyph_count) * sizeof(ff::Glyph);
    const std::size_t kern_bytes = static_cast<std::size_t>(header_.kern_count) * sizeof(ff::Kern);
    const std::size_t atlas_bytes = static_cast<std::size_t>(header_.atlas_width) *
                                    static_cast<std::size_t>(header_.atlas_height);
    if (data.size() != sizeof(ff::Header) + glyph_bytes + kern_bytes + atlas_bytes)
    {
        error_ = "font size mismatch";
        return false;
    }
    const char *cursor = data.data() + sizeof(ff::Header);
    // A font may have no glyphs or (monospaced faces) no kerning pairs.
    glyphs_.resize(header_.glyph_count);
    if (glyph_bytes != 0)
        std::memcpy(glyphs_.data(), cursor, glyph_bytes);
    cursor += glyph_bytes;
    kerns_.resize(header_.kern_count);
    if (kern_bytes != 0)
        std::memcpy(kerns_.data(), cursor, kern_bytes);
    cursor += kern_bytes;
    atlas_.assign(reinterpret_cast<const std::uint8_t *>(cursor),
                  reinterpret_cast<const std::uint8_t *>(cursor) + atlas_bytes);
    for (const ff::Glyph &glyph : glyphs_)
    {
        if (glyph.x + glyph.w > header_.atlas_width || glyph.y + glyph.h > header_.atlas_height)
        {
            error_ = "glyph outside atlas";
            return false;
        }
    }
    return true;
}

void Font::add_fallback(const Font &font, std::uint32_t texture)
{
    if (&font != this && texture != 0)
        fallbacks_.push_back({&font, texture});
}

void Font::set_thai_shaping(bool bold)
{
    thai_ = bold ? Thai::bold : Thai::regular;
}

Font::Resolved Font::resolve(std::uint32_t codepoint) const
{
    if (const auto *glyph = find(codepoint))
        return {this, glyph, 0};
    for (const auto &fallback : fallbacks_)
        if (const auto *glyph = fallback.font->find(codepoint))
            return {fallback.font, glyph, fallback.texture};
    return {};
}

bool Font::has_glyph(std::uint32_t codepoint) const
{
    return codepoint < ff::kThaiGlyph && resolve(codepoint).glyph != nullptr;
}

const ff::Glyph *Font::find(std::uint32_t codepoint) const
{
    const auto it =
        std::lower_bound(glyphs_.begin(), glyphs_.end(), codepoint,
                         [](const ff::Glyph &g, std::uint32_t c) { return g.codepoint < c; });
    return it != glyphs_.end() && it->codepoint == codepoint ? &*it : nullptr;
}

float Font::kern(std::uint32_t first, std::uint32_t second) const
{
    const auto it = std::lower_bound(
        kerns_.begin(), kerns_.end(), std::make_pair(first, second),
        [](const ff::Kern &k, const std::pair<std::uint32_t, std::uint32_t> &key)
        { return k.first != key.first ? k.first < key.first : k.second < key.second; });
    return it != kerns_.end() && it->first == first && it->second == second ? it->amount : 0.0f;
}

std::string Font::fit(std::string_view text, float size, float max_width, float tracking) const
{
    if (measure(text, size, tracking) <= max_width)
        return std::string(text);
    constexpr std::string_view kEllipsis = "\xE2\x80\xA6";
    const std::string_view mark = has_glyph(0x2026) ? kEllipsis : std::string_view("...");
    std::string best;
    for (std::size_t index = 0; index < text.size();)
    {
        const std::size_t start = index;
        next_codepoint(text, &index);
        for (std::size_t ahead = index; ahead < text.size(); ahead = index)
        {
            const auto cp = next_codepoint(text, &ahead);
            if (!thai_combining(cp) && cp != kSaraAm)
                break;
            index = ahead;
        }
        std::string candidate(text.substr(0, start));
        while (!candidate.empty() && candidate.back() == ' ')
            candidate.pop_back();
        candidate.append(mark);
        if (measure(candidate, size, tracking) > max_width)
            break;
        best = std::move(candidate);
    }
    return best;
}

float Font::measure(std::string_view text, float size, float tracking) const
{
    return walk(text, size, tracking, nullptr);
}

float Font::layout(std::string_view text, float x, float y, float size, Align align,
                   std::vector<GlyphQuad> &quads, float tracking) const
{
    const std::size_t start = quads.size();
    const float width = walk(text, size, tracking, &quads);
    if (align == Align::center)
        x -= width * 0.5f;
    else if (align == Align::right)
        x -= width;
    for (std::size_t i = start; i < quads.size(); ++i)
    {
        quads[i].x0 += x;
        quads[i].x1 += x;
        quads[i].y0 += y;
        quads[i].y1 += y;
    }
    return width;
}

float Font::walk(std::string_view text, float size, float tracking, std::vector<GlyphQuad> *quads) const
{
    std::string visual, shaped;
    if (visual_order_ && visual_order_(text, visual))
        text = visual;
    if (text.find("\xE0\xB8\xB3") != std::string_view::npos)
    {
        const auto page = resolve(kSaraAm);
        if (page.font && page.font->thai_ != Thai::none)
            text = shaped = split_sara_am(text);
    }
    const float unit = size * ta::kEmScale / 1000.0f;
    struct Cluster
    {
        const Font *font = nullptr;
        const ta::ThaiBasePos *base = nullptr;
        std::uint32_t mark = 0;
        float origin = 0, mark_x = 0, mark_y = 0;
        bool narrow = false;
    } cluster;
    float pen = 0.0f;
    std::uint32_t previous = 0;
    const Font *previous_face = nullptr;
    for (std::size_t index = 0; index < text.size();)
    {
        std::uint32_t codepoint = next_codepoint(text, &index);
        auto page = resolve(codepoint);
        if (!page.font)
        {
            codepoint = '?';
            page = resolve(codepoint);
            if (!page.font)
                continue;
        }
        const Font &face = *page.font;
        const ff::Glyph *glyph = page.glyph;
        const float scale = size / face.header_.pixel_size;
        const auto *anchors = face.thai_ == Thai::bold ? &ta::kBold :
                              face.thai_ == Thai::regular ? &ta::kRegular : nullptr;
        const bool combining = anchors && thai_combining(codepoint);
        const float advance = glyph->advance * scale;
        if (!combining && previous_face)
        {
            pen += tracking;
            if (previous_face == page.font)
                pen += face.kern(previous, codepoint) * scale;
        }
        float x = pen, y = 0.0f;
        int substitute = 0;
        if (quads && anchors && combining && cluster.font == page.font && cluster.base)
        {
            const auto *base = cluster.base;
            const auto *stacked = lookup(anchors->stacked, anchors->n_stacked, [&](const auto &row) {
                return row.vowel_cp == cluster.mark && row.tone_cp == codepoint &&
                       bool(row.narrow_vowel) == cluster.narrow;
            });
            const auto *joined = lookup(anchors->forms, anchors->n_forms,
                [&](const auto &row) { return row.base_cp == base->cp && row.mark_cp == codepoint; });
            const auto *end = std::end(ta::kNarrowBases);
            const bool wide = std::find(std::begin(ta::kNarrowBases), end, base->cp) != end;
            const auto *narrow = wide ? lookup(anchors->narrow, anchors->n_narrow,
                [&](const auto &row) { return row.cp == codepoint; }) : nullptr;
            const auto *mark = lookup(anchors->marks, anchors->n_marks,
                [&](const auto &row) { return row.cp == codepoint; });
            if (stacked)
            {
                x = cluster.mark_x + stacked->dx * unit;
                y = cluster.mark_y + stacked->dy * unit;
                substitute = stacked->small_glyph;
            }
            else if (joined)
            {
                x = cluster.origin + joined->x * unit;
                y = joined->y * unit;
                substitute = joined->mark_glyph;
            }
            else if (narrow || mark)
            {
                const auto cls = narrow ? narrow->cls : mark->cls;
                x = cluster.origin + (base->x[cls] - (narrow ? narrow->ax : mark->ax)) * unit;
                y = -(base->y[cls] - (narrow ? narrow->ay : mark->ay)) * unit;
                if (narrow) substitute = narrow->glyph;
            }
            cluster.mark = codepoint;
            cluster.mark_x = x;
            cluster.mark_y = y;
            cluster.narrow = !stacked && !joined && narrow;
        }
        else if (quads && !combining)
        {
            cluster = {};
            if (anchors)
            {
                cluster.base = lookup(anchors->bases, anchors->n_bases,
                    [&](const auto &row) { return row.cp == codepoint; });
                cluster.font = page.font;
                cluster.origin = pen;
                for (std::size_t ahead = index; cluster.base && ahead < text.size();)
                {
                    const auto mark = next_codepoint(text, &ahead);
                    if (!thai_combining(mark)) break;
                    const auto *joined = lookup(anchors->forms, anchors->n_forms,
                        [&](const auto &row) { return row.base_cp == codepoint && row.mark_cp == mark; });
                    if (joined)
                    {
                        substitute = joined->base_glyph;
                        break;
                    }
                }
            }
        }
        if (substitute)
            if (const auto *form = face.find(ff::kThaiGlyph + substitute))
                glyph = form;
        if (quads && glyph->w > 0 && glyph->h > 0)
        {
            const float inverse_w = 1.0f / face.header_.atlas_width;
            const float inverse_h = 1.0f / face.header_.atlas_height;
            x += glyph->offset_x * scale;
            y += glyph->offset_y * scale;
            quads->push_back({x, y, x + glyph->w * scale, y + glyph->h * scale,
                             glyph->x * inverse_w, glyph->y * inverse_h,
                             (glyph->x + glyph->w) * inverse_w, (glyph->y + glyph->h) * inverse_h,
                             face.sdf_range(size), page.texture});
        }
        if (!combining)
        {
            previous = codepoint;
            previous_face = page.font;
            pen += advance;
        }
    }
    return pen;
}

std::vector<std::string> Font::wrap(std::string_view text, float size, float max_width) const
{
    std::vector<std::string> lines;
    const auto push_line = [&](std::string_view value) {
        if (measure(value, size) > max_width)
        {
            std::size_t start = 0, last_break = 0;
            std::uint32_t previous = 0;
            for (std::size_t at = 0; at < value.size();)
            {
                const std::size_t boundary = at;
                const auto cp = next_codepoint(value, &at);
                if (cjk_break(previous, cp))
                {
                    if (last_break > start && measure(value.substr(start, boundary - start), size) > max_width)
                    {
                        lines.emplace_back(value.substr(start, last_break - start));
                        start = last_break;
                    }
                    last_break = boundary;
                }
                previous = cp;
            }
            if (last_break > start && measure(value.substr(start), size) > max_width)
            {
                lines.emplace_back(value.substr(start, last_break - start));
                start = last_break;
            }
            value.remove_prefix(start);
        }
        lines.emplace_back(value);
    };
    std::string line;
    std::size_t index = 0;
    while (index <= text.size())
    {
        const std::size_t newline = text.find('\n', index);
        const std::string_view paragraph = text.substr(
            index, newline == std::string_view::npos ? std::string_view::npos : newline - index);
        std::size_t word_start = 0;
        line.clear();
        while (word_start <= paragraph.size())
        {
            std::size_t word_end = paragraph.find(' ', word_start);
            if (word_end == std::string_view::npos)
                word_end = paragraph.size();
            const std::string_view word = paragraph.substr(word_start, word_end - word_start);
            const std::string candidate =
                line.empty() ? std::string(word) : line + " " + std::string(word);
            if (!line.empty() && measure(candidate, size) > max_width)
            {
                push_line(line);
                line.assign(word);
            }
            else
            {
                line = candidate;
            }
            word_start = word_end + 1;
        }
        push_line(line);
        if (newline == std::string_view::npos)
            break;
        index = newline + 1;
    }
    return lines;
}

} // namespace hui::gfx
