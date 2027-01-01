#!/usr/bin/env python3
"""Check selection of fork install packages from stable GitHub release metadata."""
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
build = root / "build" / "tests"
build.mkdir(parents=True, exist_ok=True)
executable = build / "test_release_update"
subprocess.run(
    [os.environ.get("HOST_CXX", "c++"), "-std=c++20", "-I", "src", "-I", "third_party",
     "tests/test_release_update.cpp", "src/release_update.cpp", "-o", str(executable)],
    cwd=root, env={**os.environ, "TMPDIR": str(build)}, check=True,
)
subprocess.run([str(executable)], cwd=root, check=True)
print("Release update tests passed")
