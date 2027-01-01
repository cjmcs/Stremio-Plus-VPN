#!/usr/bin/env python3
import argparse
import os
from pathlib import Path
import shlex
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--wireguard", action="store_true", help="also test native transport through a real WireGuard peer")
parser.add_argument("--provider", action="store_true", help="also test TCP DNAT from a separate network namespace (Linux)")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
output = root / "build" / "tests" / "net-transport"
output.parent.mkdir(parents=True, exist_ok=True)
compiler = shlex.split(os.environ.get("CXX", "c++"))
flags = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "--libs", "libcurl"], text=True))
subprocess.run(
    compiler
    + [
        "-std=c++20",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-pthread",
        "-I" + str(root / "src"),
        str(root / "tests" / "test_net_transport.cpp"),
        str(root / "src" / "net_transport.cpp"),
        *flags,
        "-o",
        str(output),
    ],
    check=True,
)
subprocess.run([str(output)], check=True, timeout=20)
if args.wireguard or args.provider:
    native = output.with_name("native-wireguard")
    subprocess.run(compiler + [
        "-std=c++20", "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations",
        "-Wno-unused-function", "-pthread",
        "-I" + str(root / "src"), "-I" + str(root / "third_party"),
        str(root / "tests/test_wireguard_native.cpp"), str(root / "src/net_transport.cpp"),
        str(root / "src/vpn.cpp"), str(root / "src/vpn_config.cpp"), str(root / "src/http.cpp"), str(root / "src/util.cpp"),
        str(root / "src/torrent/bencode.cpp"), *flags, "-lcrypto", "-o", str(native),
    ], check=True)
    subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestNative(TransportOverWireGuard|TorrentOutgoingOnly)$", "."],
        cwd=root / "native/wireguard_sidecar",
        env=dict(os.environ, STREMIO_NATIVE_WG_TEST=str(native)), check=True, timeout=90,
    )
    if args.provider:
        subprocess.run(
            ["unshare", "--user", "--map-root-user", "--mount", "--net",
             "go", "test", "-count=1", "-run", "^TestProviderForwardedTorrent$", "."],
            cwd=root / "native/wireguard_sidecar",
            env=dict(os.environ, STREMIO_NATIVE_WG_PROVIDER=str(native),
                     STREMIO_PROVIDER_PARENT_NETNS=os.readlink("/proc/self/ns/net")), check=True, timeout=90,
        )
