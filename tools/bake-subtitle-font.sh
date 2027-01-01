#!/usr/bin/env bash
# Rebuild subtitle and shared international UI atlases without a console or SDK.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
FONT_BUILD_DIR=${FONT_BUILD_DIR:-"$ROOT/build/font-baker"}
HOST_CXX=${HOST_CXX:-clang++-18}
mkdir -p "$FONT_BUILD_DIR"
"$HOST_CXX" -std=c++20 -O2 -w "$ROOT/tools/bake-subtitle-font.cpp" -o "$FONT_BUILD_DIR/bake-subtitle-font"
"$FONT_BUILD_DIR/bake-subtitle-font" "$ROOT/vendor/ps5-homebrew-ui/third_party/fonts/DejaVuSans.ttf" \
    "$ROOT/app/hui/fonts/subtitles.huifont" 56 8 4096 european
"$FONT_BUILD_DIR/bake-subtitle-font" "$ROOT/third_party/fonts/DejaVuSerif.ttf" \
    "$ROOT/app/hui/fonts/subtitles-serif.huifont" 56 8 4096 european
"$FONT_BUILD_DIR/bake-subtitle-font" "$ROOT/vendor/ps5-homebrew-ui/third_party/fonts/DejaVuSansMono.ttf" \
    "$ROOT/app/hui/fonts/subtitles-mono.huifont" 56 8 4096 european
src="$ROOT/third_party/fonts"
out="$ROOT/app/hui/fonts"
"$FONT_BUILD_DIR/bake-subtitle-font" "$src/NotoSansThai-Regular.ttf" \
    "$out/international-regular.huifont" 56 8 1024 thai-regular "$src/NotoSansHebrew-Regular.ttf"
"$FONT_BUILD_DIR/bake-subtitle-font" "$src/NotoSansThai-Bold.ttf" \
    "$out/international-bold.huifont" 56 8 1024 thai-bold "$src/NotoSansHebrew-Bold.ttf"
# Keep both East Asian pages within the existing 4096-pixel texture width.
# Shared Han codepoints take the first available form in JP/SC/TC/KR order.
"$FONT_BUILD_DIR/bake-subtitle-font" "$src/NotoSansJP-Subset.ttf" \
    "$out/international-cjk.huifont" 24 3 4096 cjk "$src/NotoSansSC-Subset.ttf" \
    "$src/NotoSansTC-Subset.ttf" "$src/NotoSansKR-Subset.ttf"
"$FONT_BUILD_DIR/bake-subtitle-font" "$src/NotoSansKR-Subset.ttf" \
    "$out/international-hangul.huifont" 24 3 4096 hangul "$src/NotoSansJP-Subset.ttf"
