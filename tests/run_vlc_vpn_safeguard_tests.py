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
    def test_route_checks_precede_vlc_initialization_and_media_creation(self):
        source = without_comments(read("src/player_vlc.cpp"))
        for signature, first_operation, return_value in (
            ("void run()", "libvlc_new(", ""),
            ("bool start_media(double start)", "libvlc_media_new_", "false"),
        ):
            method = body(source, signature)
            guard = re.search(
                r'if \(!input\.routing_allowed\(\)\) \{ fail\(input\.failure\(\)\); '
                r'return\s*' + return_value + r'; \}',
                method,
            )
            self.assertIsNotNone(guard, signature)
            self.assertLess(guard.end(), method.index(first_operation))

    def test_all_media_creation_and_reopens_use_guarded_start(self):
        source = without_comments(read("src/player_vlc.cpp"))
        start = body(source, "bool start_media(double start)")
        self.assertEqual(source.count("libvlc_media_new_"), start.count("libvlc_media_new_"))
        self.assertGreaterEqual(start.count("libvlc_media_new_"), 3)
        for signature in ("void run()", "bool recover_video_output(", "bool recover_decoder(",
                          "bool reopen_for_seek("):
            self.assertIn("start_media(", body(source, signature), signature)

    def test_single_registry_omits_direct_network_modules(self):
        plugins = set(re.findall(r"^\s*([a-z0-9_]+)\s*$",
                                 read("vendor/vlc-ps5/plugins-vpn.txt"), re.M))
        self.assertTrue({"adaptive", "playlist", "xml", "avformat"} <= plugins)
        self.assertFalse({"http", "https", "ps5http", "ftp", "udp", "rtp",
                          "gnutls", "smb", "smb2", "sftp", "upnp"} & plugins)
        self.assertIn("--disable-network", read("vendor/vlc-ps5/deps/build-deps.sh"))
        cmake = read("cmake/vlc.cmake")
        self.assertIn('set(STREMIO_VLC_STATIC "${STREMIO_VLC_ROOT}/static-${STREMIO_VLC_TARGET}-vpn")', cmake)
        generator = read("vendor/vlc-ps5/gen-static-modules.sh")
        self.assertIn('plugin_list=$here/plugins-vpn.txt', generator)
        self.assertRegex(generator, r'entries=\(vlc_entry__stremiohttp vlc_entry__stremiosub\)')
        self.assertNotIn('vlc_entry__ps5http', generator)

    def test_bridge_reports_transport_failure(self):
        bridge = without_comments(read("src/player_vlc_http.cpp"))
        self.assertRegex(bridge, r'add_shortcut\("http",\s*"https"\)')
        self.assertRegex(body(bridge, "int open_input("),
                         r"(?s)stremio_vlc_http_open\(.*?\).*?return VLC_EGENERIC;")


if __name__ == "__main__":
    unittest.main()
