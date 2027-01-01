#!/usr/bin/env python3
"""Builds and runs the WireGuard configuration import tests against the shared
corpus in tests/fixtures/wireguard (also checked by the sidecar's Go tests)."""
import os
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
output = root / "build" / "tests"
output.mkdir(parents=True, exist_ok=True)
binary = output / "test-vpn-config"
compiler = shlex.split(os.environ.get("HOST_CXX", "c++"))
subprocess.run(compiler + ["-std=c++20", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
                           "-fsanitize=address,undefined", "-I", str(root / "src"),
                           "-I", str(root / "third_party"),
                           str(root / "src" / "vpn_config.cpp"), str(root / "tests" / "test_vpn_config.cpp"),
                           "-o", str(binary)], check=True)
work = Path(tempfile.mkdtemp(prefix="vpn-config-"))
try:
    subprocess.run([str(binary), str(root / "tests" / "fixtures" / "wireguard"), str(work)], check=True)
finally:
    shutil.rmtree(work, ignore_errors=True)
