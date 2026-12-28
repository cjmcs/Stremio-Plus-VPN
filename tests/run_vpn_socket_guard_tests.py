#!/usr/bin/env python3
from pathlib import Path
import os
import shlex
import subprocess

root = Path(__file__).resolve().parents[1]
output_dir = root / "build" / "tests"
output_dir.mkdir(parents=True, exist_ok=True)
compiler = shlex.split(os.environ.get("CC", "cc"))
executable = output_dir / "test-vpn-socket-guard"
wraps = [
    "connect",
    "bind",
    "sendto",
    "sceNetBind",
    "sceNetConnect",
    "sceNetSendto",
    "sceNetResolverStartNtoa",
]
subprocess.run(
    compiler
    + [
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-DVPN_SOCKET_GUARD_TEST=1",
        "-I" + str(root / "native"),
        str(root / "native" / "vpn_socket_guard.c"),
        str(root / "tests" / "test_vpn_socket_guard.c"),
        *[f"-Wl,--wrap={symbol}" for symbol in wraps],
        "-o",
        str(executable),
    ],
    check=True,
)
subprocess.run([str(executable)], cwd=root, check=True)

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
else:
    print(f"PS5 SDK ABI compile check skipped: {sdk_compiler} is unavailable")
