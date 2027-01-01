#include "bidi.h"
#include "gfx/draw_list.hpp"
#include "subtitles.h"
#include "util.h"

#include <cassert>
#include <cmath>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <iterator>

using namespace hui::gfx;

namespace {

Font load(const char* name) {
    std::ifstream stream(std::string("app/hui/fonts/") + name + ".huifont", std::ios::binary);
    assert(stream);
    const std::string bytes(std::istreambuf_iterator<char>{stream}, {});
    Font font;
    assert(font.load(bytes));
    return font;
}

void near(float actual, float expected, float tolerance = .001f) {
    if (std::abs(actual - expected) > tolerance)
        std::cerr << "Expected " << expected << ", got " << actual << '\n';
    assert(std::abs(actual - expected) <= tolerance);
}

// Reference ink boxes from HarfBuzz, in design units, from Sp9nky v1.6.3's
// tools/tests/thai_expected.txt (GPL-3.0-or-later).
void thai_reference(const Font& font, std::string_view text, std::initializer_list<int> bounds) {
    constexpr float em = 56, scale = em * 1.08f / 1000, pad = 8;
    std::vector<GlyphQuad> quads;
    const auto width = font.layout(text, 0, 0, em, Align::left, quads);
    near(width, font.measure(text, em));
    assert(quads.size() * 4 == bounds.size());
    auto next = bounds.begin();
    for (const auto& glyph : quads) {
        assert(glyph.texture == 41 || glyph.texture == 44);
        for (const float edge : {glyph.x0 + pad, glyph.y0 + pad, glyph.x1 - pad, glyph.y1 - pad})
            near(edge, *next++ * scale, 2.1f);
    }
}

} // namespace

int main() {
    auto regular = load("inter-regular");
    auto bold = load("inter-semibold");
    auto normal_fallback = load("international-regular");
    auto bold_fallback = load("international-bold");
    auto cjk = load("international-cjk");
    auto hangul = load("international-hangul");
    assert(!regular.has_glyph(U'ש') && !regular.has_glyph(U'ก') && !regular.has_glyph(U'語'));
    normal_fallback.set_thai_shaping(false);
    bold_fallback.set_thai_shaping(true);
    regular.add_fallback(normal_fallback, 41);
    bold.add_fallback(bold_fallback, 44);
    for (auto* font : {&regular, &bold}) {
        font->add_fallback(cjk, 42);
        font->add_fallback(hangul, 43);
        for (const auto cp : U"שלום₪ก่ำ日本語カナ汉语臺灣한국뷁ﾡ※")
            if (cp) assert(font->has_glyph(cp));
        assert(!font->has_glyph(0x10ffff));
    }
    for (auto* page : {&normal_fallback, &bold_fallback, &cjk, &hangul}) page->discard_atlas();

    thai_reference(regular, "กั่", {66,-558,519,0, 267,-779,640,-635, 455,-952,540,-789});
    thai_reference(regular, "กุ่", {66,-558,519,0, 390,64,519,261, 420,-846,508,-635});
    thai_reference(regular, "ญู", {66,-558,810,10, 493,64,792,265});
    thai_reference(regular, "ปิ่", {81,-745,523,10, 31,-706,377,-635, 294,-950,379,-787});
    thai_reference(regular, "ป่ำ", {81,-745,523,10, 161,-791,379,-611, 228,-1009,313,-846, 615,-558,930,0});
    thai_reference(bold, "ปิ่", {70,-745,564,13, -4,-729,368,-624, 239,-978,369,-792});
    thai_reference(bold, "ป่ำ", {70,-745,564,13, 119,-800,370,-602, 192,-1037,322,-851, 655,-561,1000,0});
    near(regular.measure("กั่", 56, 4), regular.measure("ก", 56));
    near(regular.measure("ก่ำ", 56, 4), regular.measure("ก", 56) + regular.measure("า", 56) + 4);
    assert(regular.fit("กั่กั่กั่กั่", 56, regular.measure("กั่…", 56) + .01f) == "กั่…");
    const auto wrapped = regular.wrap("日本語、仮名", 56, regular.measure("日本語", 56) + .01f);
    assert(wrapped.size() > 1);
    std::string rejoined;
    for (const auto& line : wrapped) {
        assert(!line.starts_with("、"));
        assert(regular.measure(line, 56) <= regular.measure("日本語", 56) + .01f);
        rejoined += line;
    }
    assert(rejoined == "日本語、仮名");

    DrawList list;
    const auto width = list.text(regular, kFontHandleBase | 1u, "Aשก漢한A", 100, 30, 30, Color::rgb(0xffffff),
                                 Align::center, 3);
    near(width, regular.measure("Aשก漢한A", 30, 3));
    assert(list.instances().size() == 6 && list.runs().size() == 3);
    assert(list.runs()[0].texture == 41 && list.runs()[1].texture == 42 && list.runs()[2].texture == 43);
    near(list.instances()[0].params[2], 1);
    near(list.instances()[2].params[0], normal_fallback.sdf_range(30));
    near(list.instances()[3].params[0], cjk.sdf_range(30));

    const std::string thai_874 = "\xBB\xE8\xD3 \xA1\xD8\xE8";
    for (const std::string hint : {"th", "THA", "Thai", "th-TH"})
        assert(to_utf8(thai_874, hint) == "ป่ำ กุ่");
    std::string untagged_thai, utf8;
    for (int i = 0; i < 5; ++i) {
        untagged_thai += thai_874 + " ";
        utf8 += "ป่ำ กุ่ ";
    }
    assert(to_utf8(untagged_thai, "") == utf8);
    assert(to_utf8("\x91\xA1\x92\xDA\xDB\x85", "th") == "‘ก’ฺ�…");
    assert(to_utf8("café", "th") == "café");
    assert(to_utf8("caf\xe9", "fr") == "café");
    const auto cues = parse_subtitle_file(to_utf8("1\n00:00:00,000 --> 00:00:02,000\n" + thai_874, "tha"));
    assert(cues.size() == 1 && cues[0].rml == "ป่ำ กุ่");
#ifdef HAVE_FRIBIDI
    regular.set_visual_order([](std::string_view text, std::string& visual) {
        if (!has_rtl(text)) return false;
        visual = bidi_visual(std::string(text));
        return true;
    });
    std::vector<GlyphQuad> title, first;
    regular.layout("שלום", 0, 0, 36, Align::left, title);
    normal_fallback.layout("ם", 0, 0, 36, Align::left, first);
    assert(title.size() == 4 && first.size() == 1);
    near(title[0].u0, first[0].u0);
    near(title[0].v0, first[0].v0);
    assert(subtitle_text_to_rml("שלום") == "םולש");
#endif
    std::cout << "International font coverage, Thai shaping and legacy subtitles passed\n";
}
