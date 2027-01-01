#!/usr/bin/env python3
from pathlib import Path
import json
import os
import shlex
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
output_dir = root / "build" / "tests"
output_dir.mkdir(parents=True, exist_ok=True)
compiler = shlex.split(os.environ.get("CC", "cc"))
executable = output_dir / "test-vpn-socket-guard"
# The same list is passed to the PS5 link by tools/build-native-entry.sh.
wraps = (root / "native" / "vpn_socket_guard.wraps").read_text().split()
for case, flags in (("", ["-DVPN_SOCKET_GUARD_TEST=1"]), ("_descriptors", [])):
    binary = executable.with_name(executable.name + case.replace("_", "-"))
    subprocess.run(
        compiler + [
            "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror", *flags,
            "-I" + str(root / "native"),
            str(root / "native" / "vpn_socket_guard.c"),
            str(root / "tests" / f"test_vpn_socket_guard{case}.c"),
            str(root / "tests" / "vpn_socket_guard_kernel_stub.c"),
            *[f"-Wl,--wrap={symbol}" for symbol in wraps],
            "-o", str(binary),
        ],
        check=True,
    )
    subprocess.run([str(binary)], cwd=root, check=True, timeout=10)

sdk = Path(os.environ.get("PS5_PAYLOAD_SDK", root / ".deps" / "ps5-payload-sdk"))
sdk_compiler = sdk / "bin" / "prospero-clang"
if sdk_compiler.is_file():
    abi_link = output_dir / "vpn-socket-guard-ps5-abi.elf"
    subprocess.run(
        [
            str(sdk_compiler),
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-DPLATFORM_PS5_NATIVE=1",
            "-I" + str(sdk / "target" / "include"),
            "-I" + str(sdk / "target" / "user" / "homebrew" / "include"),
            str(root / "native" / "vpn_socket_guard.c"),
            str(root / "tests" / "test_vpn_socket_guard_abi.c"),
            *[f"-Wl,--wrap={symbol}" for symbol in wraps],
            "-o",
            str(abi_link),
        ],
        check=True,
    )
    print(f"PS5 SDK ABI/wrapper link check passed: {abi_link.relative_to(root)}")
    audit = [sys.executable, str(root / "tools" / "audit-network-imports.py")]
    wrap_list = str(root / "native" / "vpn_socket_guard.wraps")
    subprocess.run(audit + [str(abi_link), "--wraps", wrap_list], check=True, stdout=subprocess.DEVNULL)
    bypass = output_dir / "vpn-network-import-bypass.elf"
    subprocess.run(
        [
            str(sdk_compiler),
            "-std=c11",
            "-lSceNet",
            "-lSceHttp",
            str(root / "tests" / "test_vpn_network_import_bypass.c"),
            "-o",
            str(bypass),
        ],
        check=True,
    )
    for profile, extra in ((["--wraps", wrap_list], "writev"), (["--loader-payload"], "socket")):
        result = subprocess.run(audit + [str(bypass), *profile], capture_output=True, text=True)
        assert result.returncode == 1, result.stdout + result.stderr
        entries = json.loads(result.stdout)["violations"]
        violations = {entry["symbol"] for entry in entries if "symbol" in entry}
        assert {extra, "sceNetSendmsg", "sceHttpInit", "sceNetResolverStartNtoa6"} <= violations, violations
        if extra == "socket":
            assert any(entry.get("library") == "libSceHttp.sprx" for entry in entries), entries
    print("Network import audit passes the guarded link and rejects bypass imports in both profiles")
else:
    print(f"PS5 SDK ABI compile check skipped: {sdk_compiler} is unavailable")
