#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
mkdir -p build/font-tests
vendor=vendor/ps5-homebrew-ui/src
read -r -a bidi_flags <<< "${FRIBIDI_CFLAGS:-$(pkg-config --cflags fribidi 2>/dev/null || true)}"
read -r -a bidi_libs <<< "${FRIBIDI_LIBS:-$(pkg-config --libs fribidi 2>/dev/null || true)}"
if (( ${#bidi_libs[@]} )); then bidi_flags+=(-DHAVE_FRIBIDI); fi
"${HOST_CXX:-c++}" -std=c++20 -O2 -Wall -Wextra -Wpedantic -Wno-unused-function \
    -fsanitize=undefined -fno-sanitize-recover=undefined \
    -Isrc -Ithird_party -I"$vendor" "${bidi_flags[@]}" \
    tests/test_international_fonts.cpp "$vendor/gfx/font.cpp" "$vendor/gfx/draw_list.cpp" \
    "$vendor/gfx/triangulate.cpp" src/{bidi,subtitles,util}.cpp \
    "${bidi_libs[@]}" -o build/font-tests/international-font-tests
build/font-tests/international-font-tests
