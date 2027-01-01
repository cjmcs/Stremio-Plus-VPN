#!/usr/bin/env python3
"""Exercise the torrent SOCKS5 handshake and live VPN route changes."""
import argparse
import os
from pathlib import Path
import subprocess


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dht-source", type=Path,
                        help="Directory named dht containing upstream dht.c and dht.h; also tests miniupnpc")
    args = parser.parse_args()
    output = root / "build/tests/torrent-vpn"
    output.parent.mkdir(parents=True, exist_ok=True)
    optional = []
    if args.dht_source:
        dht = args.dht_source.resolve()
        if dht.name != "dht" or not (dht / "dht.c").is_file() or not (dht / "dht.h").is_file():
            parser.error("--dht-source must be a directory named dht containing dht.c and dht.h")
        obj = output.parent / "torrent-vpn-dht.o"
        subprocess.run([
            os.environ.get("CC", "clang-18"), "-std=gnu99", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-ffunction-sections", "-fdata-sections", "-c", str(dht / "dht.c"), "-o", str(obj),
        ], check=True)
        optional = ["-DHAVE_DHT=1", "-DHAVE_UPNP=1", "-I" + str(dht.parent), str(obj),
                    "-Wl,--wrap=upnpDiscover", "-lminiupnpc"]
    subprocess.run([
        os.environ.get("HOST_CXX", "clang++-18"), "-std=c++17", "-O1", "-g",
        "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations", "-Wno-unused-function",
        "-pthread", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-ffunction-sections", "-fdata-sections", "-I" + str(root / "src"),
        "-I" + str(root / "third_party"), str(root / "tests/test_torrent_vpn.cpp"),
        str(root / "src/torrent/bencode.cpp"), str(root / "src/util.cpp"),
        str(root / "src/net_transport.cpp"),
        *optional, "-Wl,--gc-sections", "-lcrypto", "-o", str(output),
    ], check=True)
    subprocess.run([str(output)], check=True, env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"), timeout=15)


if __name__ == "__main__":
    main()
