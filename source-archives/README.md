# Build dependencies kept in the repository

Everything `./build.sh ps5` downloads is stored here, so a fresh clone builds
without network access. `tools/restore-deps.sh` checks `SHA256SUMS` and puts
each file where the build scripts expect it under `.deps/`.

```sh
bash tools/restore-deps.sh
BUILD_JOBS=4 ./build.sh ps5
```

| Location | Contents |
| --- | --- |
| `*.tar.*` | The 16 media source archives pinned by `vendor/vlc-ps5/sources.sha256`, plus the historical GMP and GnuTLS archives. |
| `toolchain/` | PS5 Payload SDK v0.42, PacBrew ports v0.40.2, the OpenGL SDK 1.0.0 repack and zlib 1.3.2. |
| `git/` | Shallow Git snapshots of the native boilerplate and MkPFS at the pinned revisions. |
| `wheels/` | Python wheels for installing MkPFS (Linux x86_64, CPython 3.12). |
| `go/` | Go 1.27.1 source, its PS5 patch, the sidecar launcher source and the sidecar's Go modules. |

The PacBrew archive is stored as `ps5-payload-dev-v0.40.2.tar.gz.part00` to
`.part03` because GitHub rejects files over 100 MB. The restore script joins
them and checks the result against the pinned SHA-256.

Not included: host packages (compilers, CMake, Meson, Python and the other
packages listed in `BUILDING.md`) and a host Go, which is needed once to build
the patched Go for the WireGuard sidecar. Without a host Go the restore script
skips that step and the build leaves the sidecar out.

Where each file came from is recorded in
[`docs/PS5-VPN-DEPENDENCIES.md`](../docs/PS5-VPN-DEPENDENCIES.md) and
[`docs/DEPENDENCY_SOURCES.md`](../docs/DEPENDENCY_SOURCES.md).
