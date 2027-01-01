#!/usr/bin/env python3
"""Static regression checks for VLC's fail-closed VPN playback safeguard."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text()


def body(source, signature):
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 1
    for pos in range(opening + 1, len(source)):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
            if not depth:
                return source[opening + 1:pos]
    raise AssertionError(f"unclosed body: {signature}")


def without_comments(source):
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.S)


class VlcVpnSafeguard(unittest.TestCase):
    def test_unconditional_guards_precede_vlc_initialization_and_media_creation(self):
        source = without_comments(read("src/player_vlc.cpp"))
        for signature, first_operation, return_value in (
            ("void run()", "libvlc_new(", ""),
            ("bool start_media(double start)", "libvlc_media_new_", "false"),
        ):
            method = body(source, signature)
            guard = re.search(
                r'if\s*\(\s*vpn::enabled\(\)\s*&&\s*!kVlcVpnRestricted\s*\)\s*\{\s*'
                r'fail\("[^"]+"\);\s*return\s*' + return_value + r'\s*;\s*\}',
                method,
            )
            self.assertIsNotNone(guard, signature)
            self.assertLess(guard.end(), method.index(first_operation))
            # No URL, file, torrent, or tunnel-health exception may precede the guard.
            self.assertNotRegex(method[:guard.start()], r"options|url|local|healthy|proxy")

    def test_restricted_flag_only_comes_from_restricted_registry(self):
        source = read("src/player_vlc.cpp")
        self.assertRegex(source, r"#ifdef STREMIO_VLC_VPN_RESTRICTED\s+constexpr bool kVlcVpnRestricted = true;")
        self.assertRegex(read("CMakeLists.txt"),
                         r"if\(STREMIO_VLC_VPN_RESTRICTED\)\s+target_compile_definitions\(stremio PRIVATE STREMIO_VLC_VPN_RESTRICTED=1\)")

    def test_all_media_creation_and_reopens_use_guarded_start(self):
        source = without_comments(read("src/player_vlc.cpp"))
        start = body(source, "bool start_media(double start)")
        self.assertEqual(source.count("libvlc_media_new_"), start.count("libvlc_media_new_"))
        self.assertGreaterEqual(start.count("libvlc_media_new_"), 3)
        for signature in ("void run()", "bool recover_video_output(", "bool recover_decoder(",
                          "bool reopen_for_seek("):
            self.assertIn("start_media(", body(source, signature), signature)

    def test_static_registry_retains_bridge_and_direct_network_modules(self):
        setup = read("tools/setup-vlc.sh")
        self.assertRegex(setup, r'APP_MODULES="[^"]*\bvlc_entry__stremiohttp\b')
        self.assertRegex(setup, r'APP_MODULES\+="[^"]*\bvlc_entry__ps5http\b')
        registry = read("vendor/vlc-ps5/gen-static-modules.sh")
        self.assertIn('entries=("${app_modules[@]}" "${entries[@]}")', registry)
        plugins = set(re.findall(r"^\s*([a-z0-9_]+)\s*$",
                                 read("vendor/vlc-ps5/plugins.txt"), re.M))
        self.assertTrue({"http", "https", "adaptive", "playlist", "ftp", "udp", "rtp"} <= plugins)

    def test_restricted_profile_registers_bridge_without_direct_network_modules(self):
        plugins = set(re.findall(r"^\s*([a-z0-9_]+)\s*$",
                                 read("vendor/vlc-ps5/plugins-vpn.txt"), re.M))
        self.assertTrue({"adaptive", "playlist", "xml", "avformat"} <= plugins)
        self.assertFalse({"http", "https", "ftp", "udp", "rtp", "gnutls",
                          "directory_demux", "memory_keystore"} & plugins)
        self.assertIn("--disable-network", read("vendor/vlc-ps5/deps/build-deps.sh"))
        setup = read("tools/setup-vlc.sh")
        start = setup.index("if [[ ${STREMIO_VLC_VPN_RESTRICTED")
        end = setup.index("if [[ $TARGET == ps5 ]]; then", start)
        restricted = setup[start:end]
        self.assertIn('STATIC_SUFFIX="$TARGET-vpn"', restricted)
        self.assertIn("plugins-vpn.txt", restricted)
        self.assertRegex(setup, r'if \[\[ \$\{STREMIO_VLC_VPN_RESTRICTED:-1\} != 1 \]\]; then\s+APP_MODULES\+=" vlc_entry__ps5http"')
        cmake = read("cmake/vlc.cmake")
        self.assertIn('set(STREMIO_VLC_PROFILE "${STREMIO_VLC_TARGET}-vpn")', cmake)
        generator = read("vendor/vlc-ps5/gen-static-modules.sh")
        self.assertIn('plugin_list=${VLC_PLUGIN_LIST:-$here/plugins.txt}', generator)
        root_cmake = read("CMakeLists.txt")
        self.assertRegex(root_cmake, r'if\(NOT STREMIO_VLC_VPN_RESTRICTED\)\s+list\(APPEND STREMIO_SOURCES vendor/vlc-ps5/modules/ps5http.c\)')

    def test_bridge_failure_allows_another_access_module_to_be_tried(self):
        bridge = without_comments(read("src/player_vlc_http.cpp"))
        console = without_comments(read("vendor/vlc-ps5/modules/ps5http.c"))
        self.assertRegex(bridge, r'set_capability\("access",\s*500\)')
        self.assertRegex(console, r'set_capability\("access",\s*300\)')
        for module in (bridge, console):
            self.assertRegex(module, r'add_shortcut\("http",\s*"https"\)')
        self.assertRegex(body(bridge, "int open_input("),
                         r"(?s)stremio_vlc_http_open\(.*?\).*?return VLC_EGENERIC;")
        self.assertIn("sceHttpSendRequest(", console)


if __name__ == "__main__":
    unittest.main()
