#!/usr/bin/env python3
"""Run the real torrent engine through the production WireGuard sidecar.

Builds tests/test_torrent_wireguard.cpp against the real engine, transport,
VPN supervisor and HTTP client, plus the LD_PRELOAD egress audit, then runs
native/wireguard_sidecar/torrent_e2e_test.go: provider with port forwarding,
provider without it, and the VPN-off baseline on the same workload. Writes a
VPN-on/off comparison to build/tests/torrent-wireguard/report.json.
"""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dht-source", type=Path, required=True,
                        help="directory named dht containing upstream jech/dht dht.c and dht.h")
    parser.add_argument("--run", default="^TestTorrent(OverWireGuard(Forwarded|OutgoingOnly)|DirectBaseline)$",
                        help="go test -run pattern")
    args = parser.parse_args()
    dht = args.dht_source.resolve()
    if dht.name != "dht" or not (dht / "dht.c").is_file() or not (dht / "dht.h").is_file():
        parser.error("--dht-source must be a directory named dht containing dht.c and dht.h")
    output = root / "build/tests/torrent-wireguard"
    output.mkdir(parents=True, exist_ok=True)
    cc = shlex.split(os.environ.get("CC", "clang-18"))
    cxx = shlex.split(os.environ.get("HOST_CXX", os.environ.get("CXX", "clang++-18")))
    curl = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "--libs", "libcurl"], text=True))
    dht_object = output / "dht.o"
    subprocess.run(cc + ["-std=gnu99", "-O2", "-g", "-c", str(dht / "dht.c"), "-o", str(dht_object)], check=True)
    native = output / "torrent-wireguard"
    subprocess.run(cxx + [
        "-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations",
        "-Wno-unused-function", "-pthread", "-DHAVE_DHT=1", "-I" + str(dht.parent),
        "-I" + str(root / "src"), "-I" + str(root / "third_party"),
        str(root / "tests/test_torrent_wireguard.cpp"), str(root / "src/net_transport.cpp"),
        str(root / "src/vpn.cpp"), str(root / "src/vpn_config.cpp"), str(root / "src/http.cpp"), str(root / "src/util.cpp"),
        str(root / "src/torrent/bencode.cpp"), str(dht_object), *curl, "-lcrypto", "-o", str(native),
    ], check=True)
    audit = output / "egress-audit.so"
    subprocess.run(cc + ["-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                         str(root / "tests/egress_audit.c"), "-ldl", "-o", str(audit)], check=True)
    report = output / "results"
    report.mkdir(exist_ok=True)
    for old in report.glob("*.json"):
        old.unlink()
    subprocess.run(
        ["go", "test", "-count=1", "-v", "-timeout", "15m", "-run", args.run, "."],
        cwd=root / "native/wireguard_sidecar", check=True,
        env=dict(os.environ, STREMIO_TORRENT_WG_TEST=str(native), STREMIO_EGRESS_AUDIT=str(audit),
                 STREMIO_E2E_REPORT=str(report)),
    )
    results = {path.stem: json.loads(path.read_text()) for path in sorted(report.glob("*.json"))}
    (output / "report.json").write_text(json.dumps(results, indent=2) + "\n")
    keys = ["metadata_s", "first_byte_s", "seek_s", "download_mib_s", "upload_mib_s", "cpu_s", "max_rss_kib",
            "peak_peers", "peak_connecting", "udp_loss", "web_seed_bytes", "interruption_detect_s",
            "resume_complete_s"]
    modes = list(results)
    print("\n%-22s" % "metric" + "".join("%14s" % mode for mode in modes))
    for key in keys:
        row = []
        for mode in modes:
            value = results[mode].get(key)
            row.append("%14s" % ("-" if value is None else ("%.3f" % value if isinstance(value, float) else value)))
        print("%-22s" % key + "".join(row))
    print("\nreport:", output / "report.json")


if __name__ == "__main__":
    main()
