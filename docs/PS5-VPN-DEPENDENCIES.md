# PS5 VPN build dependency checkpoint

This records the dependency work for the PS5 VPN build so a later agent can
reproduce it. The dependency versions and SHA-256 values are pinned by
[`vendor/vlc-ps5/sources.sha256`](../vendor/vlc-ps5/sources.sha256); that file
and the build scripts remain authoritative.

## Status

An earlier `./build.sh ps5` build completed with `PS5_GO_ROOT` set (the sidecar is now mandatory): all 17 VLC
dependency recipes, static VLC 3.0.24 (106 plugins), the native title, the
`wireguard-sidecar.elf` payload, the build receipt check, and packaging
(`dist/PPSA74126`, `.zip`, `.ffpfsc`). The VPN host tests
(`tests/run_console_dns_tests.py`, `run_http_vpn_tests.py`,
`run_torrent_vpn_tests.py`, `run_vpn_supervisor_tests.py`) and
`go test ./...` in `native/wireguard_sidecar` passed.

That build does not verify subsequent source changes. Nothing has been
verified on a console: sidecar launch through the loader, netstack throughput,
VPN isolation and network traffic observation still need PS5 testing.

Build outputs and caches (`.deps/`, `build/`, `dist/`) are ignored by Git and
are absent from a fresh clone; rebuild them with the steps below. The
dependency inputs themselves are stored in `source-archives/`.

## Source archives

The official hosts for most archives did not resolve in the build sandbox
(`download.videolan.org`, `ffmpeg.org`, `zlib.net`, `ftp.gnu.org`,
`www.gnupg.org`, `download.gnome.org`, `dl.matroska.org`, `www.nasm.us`,
`download.savannah.gnu.org`). Every URL below was downloaded there and matched
the pinned SHA-256. Mirrors are third-party and may disappear; always verify
against the pin. Distribution `orig` tarballs are saved under the upstream
filename. This table records the original dependency checkpoint: GMP and
GnuTLS are retained as historical archives, not used by current VLC builds.

| Cache filename (`.deps/vlc/dl/`) | Verified source |
| --- | --- |
| `vlc-3.0.24.tar.xz` | https://github.com/ItzwilianXD/NinBook-ThirdParty/releases/download/thirdparty-2.0.0/vlc-3.0.24.tar.xz |
| `nasm-2.16.03.tar.xz` | `source-archives/nasm-2.16.03.tar.xz` in this repository |
| `zlib-1.3.1.tar.gz` | https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz |
| `ffmpeg-8.1.2.tar.xz` | https://deb.debian.org/debian/pool/main/f/ffmpeg/ffmpeg_8.1.2.orig.tar.xz |
| `dav1d-1.5.4.tar.xz` | https://archive.ubuntu.com/ubuntu/pool/universe/d/dav1d/dav1d_1.5.4.orig.tar.xz |
| `libebml-1.4.6.tar.xz` | https://raw.githubusercontent.com/keita-t/drive-player-libvlc-lgpl/6877f864982e8f7a584b4f943411835dc74ddc6c/sources/contrib/libebml-1.4.6.tar.xz |
| `libmatroska-1.7.2.tar.xz` | https://deb.debian.org/debian/pool/main/libm/libmatroska/libmatroska_1.7.2.orig.tar.xz |
| `libdvbpsi-1.3.3.tar.bz2` | https://deb.debian.org/debian/pool/main/libd/libdvbpsi/libdvbpsi_1.3.3.orig.tar.bz2 |
| `freetype-2.13.3.tar.xz` | `source-archives/freetype-2.13.3.tar.xz` in this repository |
| `fribidi-1.0.16.tar.xz` | https://github.com/fribidi/fribidi/releases/download/v1.0.16/fribidi-1.0.16.tar.xz (script default) |
| `harfbuzz-10.4.0.tar.xz` | https://github.com/harfbuzz/harfbuzz/releases/download/10.4.0/harfbuzz-10.4.0.tar.xz (script default) |
| `gmp-6.3.0.tar.xz` | https://github.com/bradleysepos/mingw-w64-build-deps/releases/download/archive/gmp-6.3.0.tar.xz |
| `nettle-3.10.2.tar.gz` | https://deb.debian.org/debian/pool/main/n/nettle/nettle_3.10.2.orig.tar.gz |
| `gnutls-3.8.13.tar.xz` | https://archive.ubuntu.com/ubuntu/pool/main/g/gnutls28/gnutls28_3.8.13.orig.tar.xz |
| `libxml2-2.15.3.tar.xz` | https://github.com/mesonbuild/wrapdb/releases/download/libxml2_2.15.3-1/libxml2-2.15.3.tar.xz |
| `libass-0.17.5.tar.xz` | https://github.com/libass/libass/releases/download/0.17.5/libass-0.17.5.tar.xz (script default) |
| `libiconv-1.18.tar.gz` | https://raw.githubusercontent.com/messahelramzi/spack_boostrap/d8dbc2bd04d75a59e021a475bb43ecb2dcafe013/bootstrap_cache/_source-cache/archive/3b/3b08f5f4f9b4eb82f151a7040bfd6fe6c6fb922efe4b1659c66ea933276965e8.tar.gz |
| `utf8cpp-3.2.5.tar.gz` | https://github.com/nemtrif/utfcpp/archive/6f0e7c7865208f2a6b882a7e138584beb1b6b2fd.tar.gz (script default) |

Candidates that did not work: the Debian `gmp_6.3.0+dfsg` and `libxml2 +dfsg`
tarballs are repacked and do not match; Debian and Ubuntu carry libebml 1.4.5
and 1.4.7 but not 1.4.6; `github.com/videolan/dav1d` has no release asset.

## Toolchains

- `tools/setup-toolchain.sh` installs PS5 Payload SDK v0.42, PacBrew v0.40.2,
  the OpenGL SDK and the native boilerplate from GitHub; all were reachable.
  It stops without `ccache`, which is in the `BUILDING.md` package list.
- Patched Go 1.27.1 for the sidecar:
  - Go source: https://codeload.github.com/golang/go/tar.gz/862c888e612ac346c7c4d99c9392bdfd265f33b0
    (the `go1.27.1` tag; archive SHA-256 observed
    `70824105ced563617fc78fa7448626f8fc76cce7414c7a02b859c6c5124dfa6d`, not a
    pin: GitHub generates this archive on demand)
  - PS5 patch: https://raw.githubusercontent.com/holdmysocks/ps5-tailscale/872a4e9e9b25fa2605ed21a0c59161654cd24715/patches/go1.27.1-ps5.patch
    (SHA-256 `f9f7c1415acc2918d8615e6051db7dc4afed859baadcb2c7a1b7cdecae83ddea`)
  - Extract the source, apply the patch with `patch -p1`, then run
    `src/make.bash` with a host Go as `GOROOT_BOOTSTRAP` (Go 1.26 worked).
  - Sidecar Go modules download through `proxy.golang.org`.

## Rebuild

All of the archives above, the toolchain packages, the Git snapshots, the
MkPFS wheels and the Go inputs are stored in
[`source-archives/`](../source-archives/README.md), so no downloads are needed.

1. Install the host packages from [`BUILDING.md`](../BUILDING.md), and a host
   Go (1.26 worked) if the WireGuard sidecar is wanted.
2. Run `bash tools/restore-deps.sh`. It verifies every stored file, fills
   `.deps/`, and builds the patched Go in `.deps/go1.27.1-ps5`, which the
   build then uses as `PS5_GO_ROOT` unless that variable is already set.
3. Run `BUILD_JOBS=4 ./build.sh ps5` from the repository root.

Do not put a WireGuard configuration, keys, or credentials in the repository,
dependency cache, build logs, or this checkpoint. The console configuration
remains local at `/data/Stremio/wg.conf`.
