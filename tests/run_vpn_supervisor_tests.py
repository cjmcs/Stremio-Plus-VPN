#!/usr/bin/env python3
from pathlib import Path
import os
import shlex
import subprocess

root = Path(__file__).resolve().parents[1]
output_dir = root / "build" / "tests"
output_dir.mkdir(parents=True, exist_ok=True)
compiler = shlex.split(os.environ.get("CXX", "c++"))
curl_cflags = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "libcurl"], text=True))
curl_libs = shlex.split(subprocess.check_output(["pkg-config", "--libs", "libcurl"], text=True))
for native in (False, True):
    executable = output_dir / ("test-vpn-supervisor-native" if native else "test-vpn-supervisor")
    subprocess.run(
        compiler
        + (["-DPLATFORM_PS5_NATIVE"] if native else [])
        + [
            "-std=c++20",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-I" + str(root / "src"),
            "-I" + str(root / "third_party"),
            *curl_cflags,
            str(root / "tests" / "test_vpn_supervisor.cpp"),
            str(root / "src" / "vpn.cpp"),
            str(root / "src" / "vpn_config.cpp"),
            *curl_libs,
            "-o",
            str(executable),
        ],
        check=True,
    )
    subprocess.run([str(executable)], cwd=root, check=True)
