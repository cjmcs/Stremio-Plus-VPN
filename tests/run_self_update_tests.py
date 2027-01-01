#!/usr/bin/env python3
"""Check the in-app installer against real ZIP archives and a fake install."""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import zipfile

root = Path(__file__).resolve().parents[1]
build = root / "build" / "tests"
build.mkdir(parents=True, exist_ok=True)
executable = build / "test_self_update"
subprocess.run(
    [os.environ.get("HOST_CXX", "c++"), "-std=c++20", "-Wall", "-Wextra", "-I", "src",
     "tests/test_self_update.cpp", "src/self_update.cpp", "-lz", "-o", str(executable)],
    cwd=root, env={**os.environ, "TMPDIR": str(build)}, check=True,
)

TITLE = "PPSA74126"
FILES = {
    "eboot.bin": b"new program",
    "sce_module/libc.prx": b"module",
    "sce_sys/param.json": b'{"titleId": "PPSA74126", "contentVersion": "00.700.000"}',
    "sandbox-elevator.elf": b"helper",
    "download-writer.elf": b"writer",
    "wireguard-sidecar.elf": b"sidecar",
    "hui/big.txt": b"z" * 200000,
    # Compresses to a few bytes whose output exceeds one 64 KiB inflate buffer.
    "hui/pending.txt": bytes(range(50)) + b"A" * 65533,
}


def release(path, entries=None, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo(TITLE + "/"), b"")
        for name, data in (entries or FILES).items():
            info = zipfile.ZipInfo(name if name.startswith(("/", "PPSA", "..")) else f"{TITLE}/{name}")
            info.compress_type = zipfile.ZIP_STORED if name == "eboot.bin" else compression
            archive.writestr(info, data)


with tempfile.TemporaryDirectory(dir=build) as temp:
    work = Path(temp)
    release(work / "release.zip")
    release(work / "slip.zip", {f"{TITLE}/../escaped.txt": b"x"})
    release(work / "absolute.zip", {"/tmp/stremio-self-update-escape": b"x"})
    release(work / "other_title.zip", {"PPSA00000/eboot.bin": b"x"})
    release(work / "crc.zip", {"eboot.bin": b"program"}, zipfile.ZIP_STORED)
    data = bytearray((work / "crc.zip").read_bytes())
    central = data.rfind(b"PK\x01\x02")
    data[central + 16] ^= 0xFF
    (work / "crc.zip").write_bytes(bytes(data))
    with zipfile.ZipFile(work / "link.zip", "w") as archive:
        info = zipfile.ZipInfo(f"{TITLE}/eboot.bin")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "/etc/passwd")
    release(work / "encrypted.zip", {"eboot.bin": b"program"}, zipfile.ZIP_STORED)
    data = bytearray((work / "encrypted.zip").read_bytes())
    central = data.rfind(b"PK\x01\x02")
    data[central + 8] |= 1
    (work / "encrypted.zip").write_bytes(bytes(data))

    installed = work / "data" / "homebrew" / TITLE
    (installed / "sce_sys").mkdir(parents=True)
    (installed / "eboot.bin").write_bytes(b"old program")
    (installed / "old-only.txt").write_bytes(b"old")
    (installed / "sce_sys" / "param.json").write_text('{"titleId": "PPSA74126"}')
    (work / "ext1" / "homebrew").mkdir(parents=True)
    (work / "elsewhere").mkdir()
    (work / "elsewhere" / "eboot.bin").write_bytes(b"old program")
    (work / "image" / "homebrew").mkdir(parents=True)
    (work / "image" / "homebrew" / f"{TITLE}.ffpfsc").write_bytes(b"old image")
    (work / "app0").mkdir()
    (work / "app0" / "eboot.bin").write_bytes(b"mounted")
    subprocess.run([str(executable), str(work)], cwd=root, check=True)
    shutil.rmtree(work, ignore_errors=True)
print("Self-update tests passed")
