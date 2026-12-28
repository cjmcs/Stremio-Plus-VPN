# PS5 VPN build dependency checkpoint

This records the dependency work completed during the PS5 VPN build so a later
agent can locate the sources and resume the build. The
dependency versions and SHA-256 values below are pinned by
[`vendor/vlc-ps5/sources.sha256`](../vendor/vlc-ps5/sources.sha256); that file
and the build scripts remain authoritative.

## Previously verified in the build session

| Dependency | Pinned SHA-256 | Checkpoint |
| --- | --- | --- |
| VLC 3.0.24 | `e7cab503d1d7d5849b89d2cf0e1ee60d0ef6d012407791b644b9cfc0cc225fdf` | Archive checksum verified; source extracted. Obtained from a GitHub mirror after the official VideoLAN host was unreachable. |
| NASM 2.16.03 | `1412a1c760bbd05db026b6c0d1657affd6631cd0a63cddb6f73cc6d4aa616148` | Build tool completed successfully for the VLC dependency build. |
| zlib 1.3.1 | `9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23` | Archive checksum verified; PS5 static dependency build completed. The official zlib host was unreachable; a GitHub release source was used. |
| FFmpeg 8.1.2 | `464beb5e7bf0c311e68b45ae2f04e9cc2af88851abb4082231742a74d97b524c` | Archive checksum verified; PS5 static dependency build completed. A GitHub mirror was used after the official host was unreachable. |
| FreeType 2.13.3 | `0550350666d427c74daeb85d5ac7bb353acba5f76956395995311a9c6f063289` | A checksum-matching archive is retained in `source-archives/`; the build had not reached this dependency. |
| dav1d 1.5.4 | `686616b7c69eb88d44459391ab25cac13b6647a3b288835c5784e71c1514a5c5` | **Not downloaded or built.** The official VideoLAN host and attempted alternate mirror could not resolve. A guessed GitHub release URL returned 404. This is where dependency setup stopped. |

## Source URLs

These are historical outcomes, not a guarantee of current availability.
Always verify downloaded archives against the pinned hashes above.

| Dependency | URL | Historical status |
| --- | --- | --- |
| VLC 3.0.24 | https://github.com/ItzwilianXD/NinBook-ThirdParty/releases/download/thirdparty-2.0.0/vlc-3.0.24.tar.xz | Downloaded and checksum-verified in the prior session. |
| VLC 3.0.24 | https://download.videolan.org/pub/videolan/vlc/3.0.24/vlc-3.0.24.tar.xz | Script's official source; host did not resolve in that session. |
| zlib 1.3.1 | https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz | Downloaded and checksum-verified in the prior session. |
| zlib 1.3.1 | https://zlib.net/fossils/zlib-1.3.1.tar.gz | Script's official source; host did not resolve in that session. |
| FFmpeg 8.1.2 | https://ffmpeg.org/releases/ffmpeg-8.1.2.tar.xz | Script's official source; host did not resolve in that session. The exact successful GitHub mirror URL could not be recovered from the available history. |
| FFmpeg 8.1.2 | https://github.com/xenos1337/AirPlayServer/releases/download/v1.2.5/ffmpeg-8.1.2.tar.xz | Found in a prior source search with the pinned hash; download and checksum verification from this URL are not confirmed. |
| NASM 2.16.03 | https://www.nasm.us/pub/nasm/releasebuilds/2.16.03/nasm-2.16.03.tar.xz | Script's official source; the retained archive matches the pinned hash, but its original download URL was not recovered. |
| FreeType 2.13.3 | https://download.savannah.gnu.org/releases/freetype/freetype-2.13.3.tar.xz | Script's official source; the retained archive matches the pinned hash, but its original download URL was not recovered. |
| dav1d 1.5.4 | https://download.videolan.org/pub/videolan/dav1d/1.5.4/dav1d-1.5.4.tar.xz | Script's official source; host did not resolve. |
| dav1d 1.5.4 | https://ftp.osuosl.org/pub/videolan/dav1d/1.5.4/dav1d-1.5.4.tar.xz | Attempted alternate; host did not resolve. |
| dav1d 1.5.4 | https://github.com/videolan/dav1d/releases/download/1.5.4/dav1d-1.5.4.tar.xz | Attempted guessed release URL returned 404; not a verified source. |

No checksum-matching dav1d archive has been obtained yet. The rest of the
pinned dependency URLs are in `vendor/vlc-ps5/deps/build-deps.sh`.

## Toolchains and outputs previously built

- PS5 Payload SDK v0.42 and PacBrew v0.40.2 were installed for the session.
  Their script sources and SHA-256 pins are:
  - https://github.com/ps5-payload-dev/sdk/releases/download/v0.42/ps5-payload-sdk.zip —
    `8cfbc7cd5811e719eb4f0c47eea668d3dc7b40bc8ab11c4a5031d40c23ec02da`
  - https://github.com/ps5-payload-dev/pacbrew-repo/releases/download/v0.40.2/ps5-payload-dev.tar.gz —
    `a85f65de418a8e6a898c6c3e3c870d50fff7618a200e4dd59ea9692af6ecec4d`
- The patched Go 1.27.1 PS5 toolchain was built, and the separate
  `wireguard-sidecar.elf` was built with it. The prior session fetched
  [Go source at commit `862c888e612ac346c7c4d99c9392bdfd265f33b0`](https://codeload.github.com/golang/go/tar.gz/862c888e612ac346c7c4d99c9392bdfd265f33b0)
  after checking the `go1.27.1` tag against that commit, and the
  [PS5 patch at ps5-tailscale revision `872a4e9e9b25fa2605ed21a0c59161654cd24715`](https://raw.githubusercontent.com/holdmysocks/ps5-tailscale/872a4e9e9b25fa2605ed21a0c59161654cd24715/patches/go1.27.1-ps5.patch).
- VLC's PS5 FFmpeg dependency build succeeded. The remaining VLC dependency
  recipe did not finish, so the integrated VLC build and title packaging were
  not completed.

These were session outputs, not repository files. In the current workspace,
`.deps/vlc/`, `.deps/ps5-payload-sdk/`, `.deps/go1.27.1-ps5/`, and
`build/wireguard-sidecar/wireguard-sidecar.elf` are absent, and
`PS5_PAYLOAD_SDK` / `PS5_GO_ROOT` are unset. Reinstall/rebuild or restore the
artifacts before relying on them. The Go root may be placed elsewhere; set
`PS5_GO_ROOT` to its actual location.

## Resume

1. Prepare the SDK and patched Go root, then export `PS5_PAYLOAD_SDK` and
   `PS5_GO_ROOT`.
2. Put any recovered source archives under
   `<repository>/.deps/vlc/dl/`. For dav1d, use the filename
   `dav1d-1.5.4.tar.xz` and verify it against the checksum in
   `vendor/vlc-ps5/sources.sha256` before continuing. The build script also
   checks every cached archive and refuses a checksum mismatch.
3. Run `tools/setup-vlc.sh` from the repository root. Its work/cache root
   defaults to `.deps/vlc`; `STREMIO_VLC_ROOT` can override it. Dependency
   source URLs and recipes are in `vendor/vlc-ps5/deps/build-deps.sh`.
4. After VLC setup succeeds, continue with the integrated PS5 title build and
   the import/startup audits described in [`BUILDING.md`](../BUILDING.md).

Do not put a WireGuard configuration, keys, or credentials in the repository,
dependency cache, build logs, or this checkpoint. The console configuration
remains local at `/data/Stremio/wg.conf`.
