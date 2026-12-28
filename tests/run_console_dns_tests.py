#!/usr/bin/env python3
"""Exercise the native curl DNS path with a mocked PS5 resolver on the host."""
import json
import os
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
source = (root / "native/console_curl.c").read_text()
# Adapt the console's BSD-specific declarations for Linux; the tested
# getaddrinfo and console_dns implementations otherwise remain unchanged.
replacements = {
    "    in->sin_len = sizeof(*in);\n": "",
    "char *host, size_t host_size,\n                char *service, size_t service_size":
        "char *host, socklen_t host_size,\n                char *service, socklen_t service_size",
    "struct mmsghdr *restrict messages, size_t count, int flags":
        "struct mmsghdr *restrict messages, unsigned int count, int flags",
    "const struct timespec *restrict timeout": "struct timespec *restrict timeout",
    "ssize_t recvmmsg(": "int recvmmsg(",
    "ssize_t sendmmsg(": "int sendmmsg(",
}
for original, replacement in replacements.items():
    assert original in source
    source = source.replace(original, replacement)
asm_start = source.index('__asm__(".text\\n"')
asm_end = source.index('\n\nvoid openlog', asm_start)
source = source[:asm_start] + source[asm_end:]
compiler = os.environ.get("HOST_CC", "clang-18")
flags = [
    "-D_GNU_SOURCE", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
    "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-ffunction-sections",
    "-fdata-sections", "-I", str(root / "native"),
]
with tempfile.TemporaryDirectory(dir="/tmp") as directory:
    folder = Path(directory)
    binary = folder / "console-dns-test"
    objects = [folder / name for name in ("console_curl.o", "console_dns.o", "test_console_dns.o")]
    subprocess.run(
        [compiler, *flags, "-x", "c", "-c", "-", "-o", str(objects[0])],
        input="#define getaddrinfo console_test_getaddrinfo\n"
              "#define freeaddrinfo console_test_freeaddrinfo\n" + source,
        text=True, check=True, timeout=60,
    )
    for path, output in zip(("native/console_dns.c", "tests/test_console_dns.c"), objects[1:]):
        subprocess.run([compiler, *flags, "-c", str(root / path), "-o", str(output)],
                       check=True, timeout=60)
    subprocess.run([compiler, "-fsanitize=address,undefined", "-Wl,--gc-sections",
                    *map(str, objects), "-o", str(binary)], check=True, timeout=60)
    subprocess.run([str(binary)], check=True, timeout=30,
                   env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0",
                            UBSAN_OPTIONS="halt_on_error=1"))
print(json.dumps({"scope": "Native curl getaddrinfo and DNS guard with mocked PS5 resolver",
                  "limits": "Host ABI adaptation; not a PS5 runtime or network boundary test"}))
