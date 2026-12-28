# PS5 VPN build dependency checkpoint

This records the dependency work completed during the PS5 VPN build so a later
agent can resume without repeating successful downloads and builds. The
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
| dav1d 1.5.4 | `686616b7c69eb88d44459391ab25cac13b6647a3b288835c5784e71c1514a5c5` | **Not downloaded or built.** The official VideoLAN host and attempted alternate mirror could not resolve. A guessed GitHub release URL returned 404. This is where dependency setup stopped. |

The exact successful mirror URLs were not retained in the build notes. Do not
infer archive authenticity from a mirror name: accept a downloaded archive
only after it passes the pinned SHA-256 check. In particular, no
checksum-matching dav1d archive has been obtained yet.

## Toolchains and outputs previously built

- PS5 Payload SDK v0.42 and PacBrew v0.40.2 were installed for the session.
- The patched Go 1.27.1 PS5 toolchain was built, and the separate
  `wireguard-sidecar.elf` was built with it.
- VLC's PS5 FFmpeg dependency build succeeded. The remaining VLC dependency
  recipe did not finish, so the integrated VLC build and title packaging were
  not completed.

These were session outputs, not repository files. In the current workspace,
`.deps/vlc/`, `.deps/ps5-payload-sdk/`, `.deps/ps5-go-root/`, and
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
