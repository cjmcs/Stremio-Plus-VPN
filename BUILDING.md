# Building Stremio Plus

## Release 0.7.04

Build this source tree using the native commands below. The application version is
0.7.04, native contentVersion is 00.704.000, and the title remains PPSA74126.
The release identity check preserves historical receipts while keeping this update
above 0.7.03's 00.703.000. The OpenGL fallback uses an independently pinned repack
and verifies the original SDK manifest and every listed file.

Focused checks for this release:

```sh
python3 tests/run_release_identity_tests.py
python3 tests/run_metadata_storage_tests.py
python3 tests/run_ps5vdec_startup_tests.py
python3 tests/run_ps5vdec_dovi_tests.py
python3 tests/run_video_gl_tests.py
python3 tests/run_video_gl_allocation_tests.py
python3 tests/run_hdr_output_tests.py
python3 tests/run_truehd_tests.py
python3 tests/run_truehd_transport_tests.py
python3 tests/run_native_diagnostics_tests.py
python3 tests/run_native_import_shim_tests.py
python3 tests/run_vlc_input_diagnostic_tests.py
python3 tests/run_diag_server_tests.py
```

The TrueHD byte comparison uses an independent host FFmpeg muxer. Transport tests
mock VLC/Sony boundaries; HDR tests use real host EGL with mocked native mode calls.
They do not establish sustained PS5 performance, HDMI signaling or Atmos recognition.
Retain the matching native pie.elf, source archive and build receipt for console tests.

## Historical release 0.5.20

This release adds an explicit beginning/resume choice before every playback
request, including online and downloaded next episodes. Sampled video input
planes use rectangle textures to avoid the pinned PS5 driver's per-pixel CPU
tiling. It also includes the Home loading, device-session, presentation and
right-stick volume changes developed after 0.5.18. See [CHANGELOG.md](CHANGELOG.md)
for the changes since the previous public release.

The build verification record is
[`docs/LOCAL_0_5_20_VALIDATION.md`](docs/LOCAL_0_5_20_VALIDATION.md).
Earlier checks remain in
[`docs/LOCAL_0_5_19_VALIDATION.md`](docs/LOCAL_0_5_19_VALIDATION.md), with
Italian console-test instructions in [`docs/PROVA_PS5_IT.md`](docs/PROVA_PS5_IT.md).
These dated records retain the context and results of their original checks.

After completing the desktop and patched host-VLC builds described below,
run the focused checks for this version:

```sh
python3 tests/run_video_gl_tests.py
python3 tests/run_video_gl_allocation_tests.py
python3 tests/run_ps5vdec_startup_tests.py
python3 tests/run-diagnostics-tests.py
python3 tests/run_playback_choice_tests.py build/desktop
python3 tests/run_download_app_tests.py build/desktop
python3 tests/run_next_episode_tests.py build/desktop
python3 tests/run_home_startup_tests.py build/desktop
python3 tests/run_home_ui_tests.py build/desktop
python3 tests/run_interaction_tests.py build/desktop
python3 tests/run_account_tests.py build/desktop
python3 tests/run_playback_volume_tests.py
python3 tests/run_vp9_output_tests.py
python3 tests/run_playback_volume_app_tests.py build/desktop
python3 tests/run_playback_volume_app_tests.py build/host-vlc
python3 tests/run_player_geometry_tests.py build/host-vlc
python3 tests/run_player_memory_tests.py build/host-vlc
python3 tests/run_player_cadence_tests.py build/host-vlc
python3 tests/run_vp9_output_tests.py --ffmpeg-prefix .deps/vlc-host/prefix-host
```

The account and interaction runners use the desktop FFmpeg target. Volume
and startup runners inherit the selected target's build definitions and can
also link the host-VLC target. The cadence runner requires the patched static
host-VLC build. These are local tests with controlled boundaries, not a PS5
hardware validation or a live Stremio logout experiment.

The optional geometry diagnostic `--include-known-crop` reproduces a
pre-existing nonzero H.264 SPS crop limitation and intentionally returns
failure while it remains. Its evidence is recorded separately from the five
regular cases; do not count that diagnostic as a passed pixel test.

## Build environment

The project has a native PS5 target and a Linux development target. Run the
commands below from the repository root. Linux or WSL with Ubuntu 24.04 is
the reference build environment.

## Source delivery

Use the [0.5.20 source tag](https://github.com/LoZazaMastro/Stremio-Plus/tree/0.5.20)
or extract the corresponding source archive, then run the commands below from
the repository root. The
[0.5.18 tag](https://github.com/LoZazaMastro/Stremio-Plus/tree/0.5.18)
remains available for reproducing the previous public release.

The repository contains the application source and assets, the modified
EVO Player components, vendored UI source, all 25 numbered VLC patches,
dependency recipes and build scripts. Media dependency archive URLs are in
[`vendor/vlc-ps5/sources.json`](vendor/vlc-ps5/sources.json), with exact
checksums in [`vendor/vlc-ps5/sources.sha256`](vendor/vlc-ps5/sources.sha256).
[`tools/setup-vlc.sh`](tools/setup-vlc.sh) downloads those sources into
`.deps/vlc/dl/`, verifies them and applies the retained patches.
[`tools/setup-toolchain.sh`](tools/setup-toolchain.sh) pins the native SDK
and graphics dependencies. See **Dependency versions** below for their
versions and source locations. The separately supplied dependency bundles
contain the available verified archives and offline Git snapshots; their
README describes cache restoration and their checksum inventory. They do
not contain the host operating system's compiler/development packages.

For a build using the supplied dependency cache, extract both
`Stremio-Plus-0.5.19-dependencies-core.zip` and
`Stremio-Plus-0.5.19-dependencies-pacbrew.zip` beside `Stremio-Plus/`.
They share one `Stremio-Plus-0.5.19-dependencies/` directory. After installing
the prerequisites below, run from the source root:

```sh
python3.12 ../Stremio-Plus-0.5.19-dependencies/restore-cache.py "$PWD"
BUILD_JOBS=4 ./build.sh ps5
```

The 0.5.20 update uses exactly the same dependency revisions,
source archives and native media libraries as the supplied 0.5.19 bundles;
those bundle names are intentional. The new application and its matching
symbols must come from the 0.5.20 build.

The helper validates every input before writing the cache and installs the
pinned packaging tool from the included wheels. Those wheels target Linux
x86_64 and CPython 3.12. It rejects conflicting cached files instead of
overwriting them. It does not compile the application or install the host
operating system's development packages.

The [dependency source index](docs/DEPENDENCY_SOURCES.md) records exact
source revisions and retrieval links for the native SDK, PacBrew libraries,
SDL, LLVM runtimes and OpenGL components. The repository also includes the
dependency archives used by the native build in `source-archives/`;
`tools/restore-deps.sh` copies them into the build cache, and the normal
checksum checks still apply.

## Prerequisites

Install the host compiler, development libraries, and packaging tools:

```sh
sudo apt-get update
sudo apt-get install build-essential clang-18 lld-18 llvm-18 libclang-rt-18-dev ccache \
  cmake ninja-build meson pkg-config git curl wget zip unzip python3-venv \
  autoconf automake libtool gettext autopoint bison flex patch xz-utils \
  libsdl2-dev libfreetype-dev libcurl4-openssl-dev libssl-dev zlib1g-dev \
  libavformat-dev libavcodec-dev libavutil-dev libswscale-dev libswresample-dev \
  libwebp-dev libfribidi-dev libegl-dev libgl-dev libgl1-mesa-dri ffmpeg
```

Native dependencies are downloaded into `.deps/`. The setup script verifies
their checksums and revisions before using them. It uses the public homebrew
SDK; a proprietary Sony SDK is not required.

## Native PS5 build

```sh
bash tools/restore-deps.sh
BUILD_JOBS=4 ./build.sh deps
BUILD_JOBS=4 ./build.sh ps5
```

`tools/restore-deps.sh` fills `.deps/` from the archives stored in
[`source-archives/`](source-archives/README.md), so the build needs no
downloads. It also builds the patched Go for the WireGuard sidecar when a
host Go is installed. Skipping it makes the setup scripts download the
dependencies instead.

The `./build.sh deps` command prepares the toolchain and builds the pinned
static VLC engine and its media dependencies. The `./build.sh ps5` command
compiles the app, links the native executable, validates imports and
metadata, signs the executable, and packages the title. Subsequent builds
reuse verified dependencies. Adjust `BUILD_JOBS` for your machine's
available memory.
The title contains two playback engines: VLC (the default) and the
experimental built-in FFmpeg/SDL player. Users choose one in **Settings →
Playback → Video player**; the choice applies to the next video. Only the
selected engine is constructed, and switching releases the other engine's
decoders and audio output first. The built-in player uses the same pinned
FFmpeg archives, torrent and HTTP routing, and GPU renderer. It supports 4K
HDR10 and HLG, compatible Dolby Vision base layers, and AV1 software decoding
through dav1d. It outputs PCM; Dolby Vision Profile 5 and audio passthrough
remain VLC-only.
On the console it borrows VLC's compute queue and decoder memory answers,
made before the filesystem grant, for PS5 hardware decoding of H.264 and HEVC.

The default PS5 build uses the controlled VLC registry in both VPN modes.
It omits VLC's direct HTTP(S), FTP, UDP/RTP and PS5 HTTP access modules.
Progressive HTTP(S) and VLC's supported HLS/DASH inputs use the `stremiohttp`
bridge. Native torrent and growing-file playback still use media callbacks;
completed local files do not need a healthy tunnel. Unsupported network
protocols cannot fall back to VLC's legacy access modules. The build checks
the linked VLC entry points against the generated registry.

A remote playback session that loses its route stops with an error; reopen
it once the VPN is ready.
See the [networking inventory and console validation procedure](native/wireguard_sidecar/README.md#application-networking-and-playback)
for the distinction between host coverage and firmware 13.60 verification.

The video renderer and encoded-audio output include adaptations from
[EVO Player PS5](https://github.com/sainsaji/EVO-PLAYER-PS5), with attribution
and retained license notices in `THIRD_PARTY.md`. These changes use the same
pinned media dependencies. The native link also wraps `sceVideoOutOpen` and
`sceVideoOutClose` so display-refresh selection observes the output owned by
the OpenGL renderer; it does not open another VideoOut port. The Sony Media
Remote input adapter and encoded-audio output are compiled only for the
appropriate platform paths.

| Output | Purpose |
| --- | --- |
| `dist/PPSA74126.ffpfsc` | Native image for a compatible homebrew loader |
| `dist/PPSA74126.zip` | The same application as a folder archive |
| `dist/PPSA74126/` | Uncompressed application directory |
| `build/native/pie.elf` | Matching ELF with source line information for debugging |

The title ID is `PPSA74126`; the displayed app name is **Stremio Plus**.
Version information comes from `CMakeLists.txt` and `app/sce_sys/param.json`,
and the build rejects inconsistent metadata. A build receipt records the
source and packaged file identities. Packaging checks that receipt before
creating the image.

The metadata gate also requires `downloadDataSize` to remain `0`. Appdata and
selected video folders grow on demand; increasing the private-volume field
would reserve storage at installation and is rejected before signing.

To keep a clean build separate from an existing one:

```sh
BUILD_DIR="$PWD/build/clean" OUT_DIR="$PWD/dist-clean" BUILD_JOBS=4 ./build.sh ps5
```

Build scripts prepare local files only. Load the resulting image using your
console's homebrew environment. When deploying the loose application folder,
preserve executable permission on `eboot.bin` and `sce_module/libc.prx`.
Keep `pie.elf` from the same build if you need to investigate a crash.

The native build also compiles and packages `sandbox-elevator.elf` and
`download-writer.elf` with the public Payload SDK. Keep both beside
`eboot.bin`; torrent downloads start the writer through the console's local
ELF loader on port `9021`. These payloads are separate from the native
application executable and are validated for the loader's ELF framing.

The WireGuard sidecar is a required part of the package. `./build.sh ps5`
builds `wireguard-sidecar.elf` with the patched Go 1.27.1 toolchain
(`tools/toolchain-env.sh` sets `PS5_GO_ROOT` to `.deps/go1.27.1-ps5` once
`tools/restore-deps.sh` has built it) and fails if the toolchain is missing;
packaging fails if the sidecar, `download-writer.elf` or
`sandbox-elevator.elf` is absent. No Go installation is needed on the
console: the app starts and stops the sidecar itself. The Go runtime is not
linked into the title. The build also creates the standalone
`wireguard-diagnostic.elf` in the native build directory; that payload is not
packaged. Never include a WireGuard configuration in the package; users import
theirs from **Settings > VPN** (see [docs/VPN.md](docs/VPN.md)).

The native link wraps the socket entry points listed in
`native/vpn_socket_guard.wraps` (libc/libkernel `connect`, `bind`, `sendto`,
`sendmsg`, `send`, `listen`, `accept`, `write`, `writev`, `pwrite`, `pwritev`
and available underscore aliases, plus the matching `sceNet*` calls and
`sceNetResolverStartNtoa`). After linking,
`tools/audit-network-imports.py` checks every dynamic import of `pie.elf` and
fails the build if a network-originating import is not wrapped or if the
title imports `sceHttp*`, `sceSsl*`, `sceNpWebApi*` or an unreviewed `sceNet*`
function. The title report is `build/native/network-imports.json`. The two
storage helpers and the sidecar's C launcher also get
`build/native/<payload>-network-imports.json` reports and must not import
network I/O or new shared libraries. This does not inspect the embedded Go
runtime's syscalls or Sony module internals. The build compares the linked
VLC modules to the controlled registry and rejects direct network modules.
See the [sidecar guide](native/wireguard_sidecar/README.md) and
[docs/VPN-HARDWARE-VALIDATION.md](docs/VPN-HARDWARE-VALIDATION.md) for the
firmware 13.60 console validation procedure.

For the PS5 VPN/VLC dependency checkpoint, including verified source mirrors
for archives whose official hosts are unreachable and the patched Go setup, see
[`docs/PS5-VPN-DEPENDENCIES.md`](docs/PS5-VPN-DEPENDENCIES.md).

## Linux development build

```sh
CMAKE_GENERATOR="Unix Makefiles" BUILD_JOBS=4 ./build.sh desktop
./build/desktop/stremio --base "$PWD/app" --data "$PWD/build/desktop-data"
```

The default desktop target uses SDL2, OpenGL and the host FFmpeg backend. It
runs the same application screens, queue and account logic, making it useful
for development and integration testing. Native builds use libVLC; their
decoder and callback behavior must also be tested with the VLC configuration.
Native display selection, the PS5 hardware video decoder, and controller
light-bar behavior still need testing on the console.

### Test the VLC backend on Linux

Build the same patched VLC core and media dependencies for the host, then
select that prefix for the application build:

```sh
mkdir -p .deps/vlc-host/dl
cp source-archives/nasm-2.16.03.tar.xz source-archives/freetype-2.13.3.tar.xz .deps/vlc-host/dl/
STREMIO_VLC_TARGET=host STREMIO_VLC_ROOT="$PWD/.deps/vlc-host" BUILD_JOBS=4 \
  bash tools/setup-vlc.sh
cmake -S . -B build/host-vlc -G 'Unix Makefiles' \
  -DSTREMIO_USE_LIBVLC=ON -DSTREMIO_VLC_ROOT="$PWD/.deps/vlc-host"
cmake --build build/host-vlc --parallel 4
python3 tests/run_player_tests.py build/host-vlc
python3 tests/run_player_memory_tests.py build/host-vlc
python3 tests/run_player_decoder_recovery_tests.py build/host-vlc
python3 tests/run_player_audio_lifecycle_tests.py build/host-vlc
python3 tests/run_vlc_output_tests.py
python3 tests/run_playback_wireguard_tests.py   # VLC playback through the WireGuard sidecar
```

Host and PS5 VLC builds use the same controlled plugin list. The
`static-host-vpn` and `static-ps5-vpn` directories are build caches, not runtime
VPN settings. VLC uses the app's HTTP(S) bridge in direct and VPN modes; its
own TLS stack is not built. HLS AES-128 still uses Nettle (VLC patch 0029).
The setup builds NASM from its pinned source archive. These tests exercise
libVLC demuxing, decoding, media callbacks, and application output with local
fixtures. The PS5 hardware decoder and display modules remain console tests.

## Dependency versions

Versions are pinned for reproducible builds. The repository does not silently
track the newest upstream release.

| Component | Version or revision |
| --- | --- |
| [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk) | `v0.42` |
| [PacBrew ports](https://github.com/ps5-payload-dev/pacbrew-repo) | `v0.40.2` |
| [LLVM](https://llvm.org/) C++ runtimes from the PS5 SDK | `18.1.8` |
| LLVM compiler-rt builtins used by the native build | `18.1.3`, Ubuntu package `1:18.1.3-1` |
| [ps5-opengl](https://github.com/blackbearreloaded/ps5-opengl) | `v1.0.0` |
| [ps5-homebrew-ui](https://github.com/blackbearreloaded/ps5-homebrew-ui) | `4bd942579dd981b3df9c740438489ca6a614ddc0` |
| [VLC PS5](https://github.com/ZiZc3/VLC) | Supplied port `0.4` with selected `v0.6.0` video-output/VP9 backports; exact source identities in `vendor/vlc-ps5/NOTICE.md` |
| [VideoLAN VLC](https://www.videolan.org/vlc/) | `3.0.24` |
| [FFmpeg](https://ffmpeg.org/) for the native VLC engine | `8.1.2` |
| [dav1d](https://code.videolan.org/videolan/dav1d) | `1.5.4` |
| [ps5-native-app-boilerplate](https://github.com/blackbearreloaded/ps5-native-app-boilerplate) | `f98de734b68b0b980d38ff03a330066afd6ae16d` |
| [zlib](https://github.com/madler/zlib), for the host converter | `1.3.2` |
| [MkPFS](https://github.com/PSBrew/MkPFS) | `6cb8313dfe0c988ac52617794553f343243d3a56` |

The UI sources are vendored. The remaining native dependencies are fetched
by `tools/setup-toolchain.sh` and the pinned boilerplate's packaging setup.
Archive hashes and the OpenGL SDK manifest are checked during setup.
If the original `blackbearreloaded` endpoints are unavailable, setup tries
the existing MyLuxy OpenGL asset mirror and drakmor boilerplate fork. The
OpenGL archive hash and boilerplate commit remain unchanged; the full SDK
manifest and runtime checksum still have to pass. See
[dependency source provenance](docs/DEPENDENCY_SOURCES.md#verified-dependency-mirrors-23-october-2026)
for the exact URLs, source archive identities and checks performed locally.
The VLC engine is built by `tools/setup-vlc.sh`, using the retained recipes
and patches in `vendor/vlc-ps5/`. That directory's `sources.json` and
`sources.sha256` pin its media dependency archives. Downloads are
stored in `.deps/vlc/dl`. To build with previously downloaded sources, place
the exact pinned archives there before running setup; they pass the same
checksum checks. Changes to the dependency recipes invalidate their build
fingerprint.

To use an existing compatible toolchain, set `PS5_PAYLOAD_SDK`,
`PS5_OPENGL_PREFIX`, and `BOILERPLATE_DIR`. The same revision and file checks
apply. `BUILD_DIR`, `OUT_DIR`, and `BUILD_JOBS` control the build location,
output location, and parallelism.

## Tests

Focused checks compile their own test binaries; the player and application
integration checks use the completed desktop build:

```sh
python3 tests/run_download_manager_tests.py
python3 tests/run_download_move_failures_tests.py
python3 tests/run_download_io_tests.py
python3 tests/run_download_writer_posix_at_tests.py
python3 tests/run_download_writer_integration_tests.py
python3 tests/run_metadata_storage_tests.py
python3 tests/run_ps5_storage_tests.py
python3 tests/run_download_directory_tests.py
python3 tests/run_native_fcntl_tests.py
python3 tests/run_console_dns_tests.py
python3 tests/run_native_startup_tests.py
python3 tests/run_native_diagnostics_tests.py
python3 tests/run_native_heap_tests.py
python3 tests/run_native_video_memory_tests.py
python3 tests/run_torrent_memory_tests.py
python3 tests/run_ps5vdec_startup_tests.py
python3 tests/run_torrent_download_integration_tests.py
python3 tests/run_growing_file_tests.py
python3 tests/run_download_bookmark_tests.py
python3 tests/run_torrent_recovery_tests.py
python3 tests/run_torrent_request_handoff_tests.py
python3 tests/run_torrent_receive_batch_tests.py
python3 tests/run_player_tests.py build/desktop
python3 tests/run_player_startup_tests.py build/desktop
python3 tests/run_player_resume_tests.py build/desktop
python3 tests/run_download_app_tests.py build/desktop
python3 tests/run_next_episode_tests.py build/desktop
python3 tests/run_preferences_tests.py build/desktop
python3 tests/run_preferences_tests.py build/desktop --console-policy
python3 tests/run_media_controls_tests.py
python3 tests/run_ps5_audio_tests.py
python3 tests/run_video_gl_tests.py
python3 tests/run_video_gl_allocation_tests.py
python3 tests/run_texture_cache_tests.py
```

VPN checks (run from the repository root with `GOTOOLCHAIN=local`; the
WireGuard runners start a real userspace WireGuard peer, the production
sidecar and an `LD_PRELOAD` egress audit that fails on any direct socket):

```sh
python3 tests/run_vpn_socket_guard_tests.py      # kill switch + link-time import audit
python3 tests/run_vpn_config_tests.py            # import/validation corpus (ASan/UBSan)
python3 tests/run_vpn_supervisor_tests.py        # states, retry, reload, reachability
python3 tests/run_http_vpn_tests.py
python3 tests/run_console_dns_tests.py
python3 tests/run_diag_server_tests.py
(cd native/wireguard_sidecar && go test -race ./...)
python3 tests/run_net_transport_tests.py --wireguard
python3 tests/run_torrent_wireguard_tests.py --dht-source DIR/dht   # upstream jech/dht sources
python3 tests/run_playback_wireguard_tests.py     # needs the host VLC build
```

The host integration runners expect CMake's Unix Makefiles generator. They
create synthetic media with FFmpeg and use temporary files and controlled
local servers. More focused tests for account sync, add-on handling, artwork,
UI behavior, and diagnostics are available under `tests/`.

The playback startup and resume runners require the libVLC desktop build
described above. The resume fixture delays HTTP input for more than six
seconds and observes decoded video colors and PCM frequencies to verify the
actual media position. Native decoder startup checks compile the production
C allocation path with simulated PS5 calls; they cover allocation ownership
and error recovery, without claiming to exercise console hardware decoding.
Fatal-diagnostic checks run aborts and signals in separate processes and
reject allocator, stdio, and mutex use while recording the fatal event.
The native picture-memory runner checks mapping ownership, size limits,
failure cleanup and concurrent use with real host mappings. The player-memory
runner decodes real 4K Main10 HEVC through the production native arena and
bounded shared direct-memory allocator, with simulated PS5 memory syscalls
and separate application and graphics memory pressure. It validates decoded
planes, actual allocation failures and retained-frame ownership. The decoder
recovery runner injects critical FFmpeg returns into real libVLC playback and
verifies one resume at the last presented position followed by an explicit
error if failure repeats. OpenGL presentation is checked separately by the
player runner.

These checks validate behavior on the build host. Playback compatibility,
download throughput, and filesystem behavior also require testing on the
intended PS5 and homebrew environment.

Media-control checks use simulated Sony input and display calls to verify
remote-button handling, supported refresh modes, output readback and rollback.
The native-audio check uses real host VLC objects and mocked HDMI imports to
exercise receiver negotiation, encoded carriers, PCM restoration and output
failure recovery under AddressSanitizer and UndefinedBehaviorSanitizer.
Its deferred-consumption sink checks submitted-buffer lifetime and output
draining; it models the native contract without reproducing console firmware.
The player audio-lifecycle runner checks that a failed native shutdown blocks
later PCM opens, including a failure reported while the player is stopping.
The OpenGL allocation runner injects exhausted allocations and incomplete
framebuffers into real host GL to verify cleanup and reopening. Texture-cache
checks cover playback budget changes and rejection of stale decoding work.
They complement the native compile and import checks. HDMI audio passthrough,
120 Hz output and controller behavior still require a PS5 connected to the
intended television or receiver.

See [Torrent engine](docs/torrent-engine.md) for the scheduling and storage
model, diagnostic counters, and repeatable TCP performance comparisons.

## Assets

Launcher artwork and baked font atlases are included, so a normal build does
not need image conversion or font baking.

To rebuild the home-screen background from `app/sce_sys/pic0-source.png`,
install `Pillow` and `ispc_texcomp==1.0.1` in a Python virtual environment,
then run:

```sh
python3 tools/make-background.py app/sce_sys/pic0-source.png app/sce_sys/pic0.dds
```

The converter produces a 3840×2160 BC7 DDS from 16:9 artwork. Rebuild the
subtitle font atlases with:

```sh
bash tools/bake-subtitle-font.sh
```

Source fonts and their licenses are included. Component and asset attribution
is recorded in [THIRD_PARTY.md](THIRD_PARTY.md).

The 0.6.00 release retains the exact console-tested R4 install ZIP and matching source archive. The attached source archive matches the raw build-receipt hashes; repository text uses normal Git line endings. See validation/release-0.6.00.json for artifact identity.
