#!/usr/bin/env python3
"""Verify the PS5 VLC resolver refuses direct network resolution in VPN mode."""
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
build = root / "build/tests/vlc-resolver"
build.mkdir(parents=True, exist_ok=True)
binary = build / "test"
subprocess.run([
    os.environ.get("HOST_CC", "cc"), "-D_DEFAULT_SOURCE", "-std=c11", "-O1", "-g",
    "-Wall", "-Wextra", "-Werror",
    "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-pthread",
    str(root / "vendor/vlc-ps5/compat/vlc_resolver.c"),
    str(root / "tests/test_vlc_resolver.c"), "-o", str(binary),
], check=True, timeout=90)
run = subprocess.run(
    [str(binary)], capture_output=True, text=True, timeout=10,
    env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0", UBSAN_OPTIONS="halt_on_error=1"),
)
print(run.stdout, end="")
if run.returncode:
    print(run.stderr, end="")
run.check_returncode()
report = json.loads(run.stdout)
report["scope"] = "Production vlcps5_getaddrinfo with VPN-state stub; no external DNS requests"
target = build / "result.json"
target.write_text(json.dumps(report, indent=2) + "\n")
print(target)
