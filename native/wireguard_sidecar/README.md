# Native WireGuard sidecar

The PS5 app launches `wireguard-sidecar.elf` through local elfldr (port 9021).
It uses one WireGuard userspace IP stack; application traffic never uses the
sidecar's host resolver. Its physical traffic is encrypted WireGuard UDP to
the numeric peer endpoint.

## Configuration and startup

1. Put your standard `.conf` file on a USB drive (root folder) or in
   `/data/Stremio/import/`, open **Settings > VPN > WireGuard configuration >
   Import**, pick it, then enable **WireGuard VPN** and restart the app. The
   app validates the file and stores it atomically as `/data/Stremio/wg.conf`
   with mode `0600`; keys are never shown or logged. See
   [docs/VPN.md](../../docs/VPN.md).
2. Use one `[Interface]` and one `[Peer]`. The parser supports `PrivateKey`,
   `Address`, `DNS`, `MTU`, `PublicKey`, `PresharedKey`, `Endpoint`,
   `AllowedIPs` and `PersistentKeepalive`. It requires an IPv4 address and
   numeric IPv4 DNS server, and complete `AllowedIPs` coverage for IPv4 and
   for IPv6 if configured. This can be a default route (`0.0.0.0/0` or `::/0`)
   or a set of prefixes with no gaps, such as `0.0.0.0/1, 128.0.0.0/1`.
   Application destinations are IPv4 only. Endpoint hostnames and scripts
   are rejected. Obtain a numeric endpoint separately before importing.
3. If the provider forwards TCP, set **VPN public TCP port** to the advertised
   provider port. If the provider translates it, set **VPN tunnel TCP port**
   to the destination port on your WireGuard address. For UDP, set **VPN
   tunnel UDP port** to the destination of the provider's UDP mapping; the
   public UDP port lives in the provider's configuration and is not advertised
   by Stremio. Settings from older versions use the same port for both
   listeners. For outgoing-only use, set the public TCP port and tunnel UDP
   port to zero. Restart after changes. No UPnP is used in VPN mode.

Four numbers are distinct and need not match: the provider's **public
forwarded port** (the only one Stremio advertises), your **WireGuard
address**, the **tunnel-side TCP/UDP listener ports** on that address that
the provider's mapping targets, and the loopback **IPC endpoints** below.
Trackers (HTTP and UDP announces), the DHT (`announce_peer`) and the BEP 10
extension handshake (`p`) advertise the public port only while the
tunnel-side TCP handoff is ready and the VPN is healthy; otherwise they send
port 0 or only search. No address (`ip=`, `yourip`) is published. This does
not verify public reachability.

Torrent networking in VPN mode: TCP peers (outgoing through `CONNECT`,
incoming through the tunnel listener with the remote address and port kept),
HTTP/HTTPS and UDP tracker announce and scrape, DHT bootstrap (names resolved
through tunnel DNS), queries, responses and incoming queries on one stable
tunnel-side UDP port, magnet metadata from peers, peer exchange, HTTP web
seeds (`ws=` in magnets, `webseed:` sources), uploads and downloads. uTP,
local peer discovery, UPnP and NAT-PMP/PCP are not used in VPN mode, and
nothing falls back to a direct path. On tunnel loss the engine drops
protected connections, the listener, DHT and UDP associations and stops
announcing, keeping verified pieces, partial files and the queue; when the
tunnel returns it reconnects, reannounces and resumes through the new route.
The engine serves only verified pieces that are still in its rolling cache,
not evicted pieces or arbitrary files on the console.

Port mappings are static settings today. A provider integration that
allocates or renews ports calls `vpn::set_port_mapping(public, tcp, udp)`
(`src/vpn.h`): it invalidates every route for the old mapping, rewrites the
sidecar settings and restarts the sidecar, and nothing is announced until a
sidecar reporting the new mapping is healthy. Outgoing-only use needs no
provider API.

Do not share configurations, private keys, or the generated
`/data/Stremio/wg-sidecar.conf`. The latter contains a local authentication
token for the loopback API (`127.0.0.1:9023`) and SOCKS5 listener
(`127.0.0.1:9022`). The API requires a bearer token for `/health`, `/stats`,
`/resolve` and `/stop`. The SOCKS5 listener uses RFC 1929 authentication,
`CONNECT` for TCP, `BIND` for incoming TCP and `UDP ASSOCIATE` for UDP.
The native UDP client binds its local datagram port before association and
registers that port over the authenticated control connection.

The supervisor requires the expected service, version, protocol and listener,
a fresh handshake (within 180 seconds), and a recent tunneled DNS reply
(within 90 seconds). A change of tunnel or sidecar instance invalidates old
routes. Mode changes require a restart; losing readiness does not select
direct networking.

## Build and evidence

See [BUILDING.md](../../BUILDING.md) for host prerequisites and archived
inputs. The pinned sidecar inputs are patched Go 1.27.1 (source and patch in
`source-archives/go/`), WireGuard Go `b3bc704ef0ee` (exact version and
checksums in `go.mod` and `go.sum`), PS5 Payload SDK 0.42, LLVM 18 tooling and
the `holdmysocks/ps5-tailscale` launcher at `872a4e9e` (checksum and local
patch in `build-ps5.sh`). The project reuses the launcher and its Go port,
not Tailscale. This toolchain choice is not a firmware compatibility claim.

| Validation level | How to identify it |
| --- | --- |
| Host-tested | `go test -race ./...` here, `python3 tests/run_net_transport_tests.py --wireguard` and `python3 tests/run_torrent_wireguard_tests.py --dht-source DIR/dht` from the repository root. The integration tests use an actual WireGuard peer. |
| Cross-compiled | The patched Go compiler emits the FreeBSD/amd64 PIE. This alone does not verify the PS5 ELF or runtime. |
| PS5 build-verified | `BUILD_JOBS=4 ./build.sh ps5` links both launcher payloads with the SDK, audits the app's network imports and packages the sidecar (the build fails without it). |
| PS5 hardware-tested | Complete the console procedure below and record the firmware, build SHA, result, and packet-capture observations. |

`bash tools/restore-deps.sh` restores pinned inputs and bootstraps Go.
The native build produces `wireguard-sidecar.elf` and
`wireguard-diagnostic.elf` under its build directory; only the production
sidecar ships in the app. To build only the diagnostic after restoring the
toolchain:

```sh
source tools/toolchain-env.sh
MODE=diagnostic OUTPUT="$PWD/build/wireguard-diagnostic.elf" \
  bash native/wireguard_sidecar/build-ps5.sh
```

## Controlled firmware 13.60 test

On a test machine, with `$SERVER_IPV4` set to its numeric LAN address and
UDP 51820 reachable from the console:

```sh
cd native/wireguard_sidecar
go build -mod=readonly -o ../../build/wg-test-server ./cmd/wg-test-server
umask 077
../../build/wg-test-server -init "$PWD/test-state" -endpoint "$SERVER_IPV4"
../../build/wg-test-server -state "$PWD/test-state/server.state"
```

1. Quit Stremio. Copy `test-state/ps5/{wg.conf,target.conf}` into
   `/data/Stremio/wg-diagnostic/` on the console; keep them private.
2. Send `wireguard-diagnostic.elf` to the console's supported elfldr on
   TCP 9021. Wait for `/data/Stremio/wg-diagnostic/report.json`. The report
   covers handshake, DNS, TCP and UDP in both directions, concurrent
   connections, throughput, memory, interruption/recovery, and shutdown.
   A report containing a failed step is not a hardware pass.
3. For the packaged app, switch to a controlled WireGuard peer with internet
   egress and a forwarded port. Exercise a legal test torrent (TCP peer,
   HTTP and UDP tracker announce and scrape, DHT, a magnet with a `ws=` web
   seed), HTTPS catalog and media, and downloads. From a machine outside
   the VPN, connect a BitTorrent client to the provider's public IP and
   forwarded port; confirm it downloads from the console and that the app
   sees that machine's public address. Repeat with a provider or
   configuration without port forwarding (outgoing-only). Confirm
   traffic with captures at both endpoints; verify remote peer addresses and
   ports and record whether the provider actually forwards TCP and UDP.
4. Interrupt the endpoint during those transfers. Verify the app blocks,
   no direct DNS or application TCP/UDP escapes, and recovery opens new
   connections only through WireGuard. Confirm VPN-off and offline behavior
   separately and verify unrelated console applications remain unaffected.

The controlled diagnostic server is a test fixture, not a production
dependency. Use freely distributable media. Socket wrappers and the
controlled VLC registry are defense in depth, not proof of title-wide
isolation. Release builds always link the controlled VLC registry. The full
release procedure is [docs/VPN-HARDWARE-VALIDATION.md](../../docs/VPN-HARDWARE-VALIDATION.md).

## Application networking and playback

| Traffic | Implementation | Host regression evidence |
| --- | --- | --- |
| Account login, device link, sync, catalogues, search, metadata, add-on installation, streams and debrid add-on results | `stremio.cpp`: `fetch_json`, `http_get`, `http_post_json`; all use `HttpRouting` | `run_http_vpn_tests.py` exercises the shared route; `run_app_addon_tests.py` and `run_addon_protocol_tests.py` cover add-on behavior, not live accounts |
| Artwork, thumbnails, QR images and external subtitles | `artcache.cpp` and `app_watch.cpp` use `http_get`; downloaded subtitles are parsed locally and never handed to VLC as URLs | `run_playback_wireguard_tests.py` (external subtitle through the tunnel), `run_http_vpn_tests.py`; `run_download_artwork_tests.py` covers artwork behavior |
| Progressive, HLS and DASH playback (segments, init segments, alternate audio, WebVTT subtitle renditions, AES-128 keys, redirects, live refresh) | VLC `stremiohttp` -> `NetStream` -> `HttpRouting`; adaptive children use VLC stream access, with no independent VLC HTTP connection factory; non-HTTP(S) children are refused | `run_playback_wireguard_tests.py` (real Player/VLC, production sidecar, userspace provider, egress audit); `run_vlc_input_diagnostic_tests.py` (bridge policy); `run_http_vpn_tests.py` (libcurl over SOCKS) |
| HTTP and supported HLS downloads | `download_transfer.cpp`: shared HTTP routing and controlled media reads | `run_download_transfer_tests.py`, `run_http_vpn_tests.py` |
| Torrent peers, trackers, web seeds, DHT and DNS | `torrent/engine.cpp`, `net_transport.cpp` and sidecar netstack; VLC reads native `TorrentStream`/`GrowingFileStream` callbacks | `run_torrent_wireguard_tests.py`, `run_torrent_download_integration_tests.py` |
| Diagnostics, writer and VPN control | LAN diagnostic serving is disabled in VPN mode; writer and authenticated sidecar control are local IPC | `run_diag_server_tests.py`, `run_download_writer_integration_tests.py`, `run_vpn_supervisor_tests.py` |

There is no automatic application updater or separate debrid client. Remote
addresses returned by add-ons enter the corresponding HTTP or torrent path.
The sidecar alone owns the external WireGuard socket.

On a firmware 13.60 console, run the packaged title against controlled HTTPS
and torrent fixtures whose traffic can be observed at both the console
gateway and the VPN egress:

1. With VPN off and on, use a test account to sign in and browse, search,
   load artwork, add an add-on, discover streams and fetch subtitles.
2. Play a progressive HTTPS file, seek outside the read-ahead window to
   verify a Range request, and play a growing download and a native torrent.
   With the endpoint blocked, play a completed local download.
3. Play HLS and DASH fixtures with separate audio and subtitle tracks,
   redirected manifests, nested relative URLs and byte-range segments.
   Exercise manifest refresh and HLS AES-128 keys. Confirm all secondary
   requests traverse the same tunnel and that file, loopback and unsupported
   schemes supplied by remote playlists are rejected. This does not extend
   VLC's codec, DRM or adaptive-format support.
4. During each remote playback type, cut the tunnel, stop the sidecar, fail
   tunnel DNS and exhaust proxy capacity. Verify bounded failure, no direct
   DNS or media sockets, and successful reopen only after the VPN is ready.
5. Use known-good 4K HEVC/HDR10 and supported Dolby/DTS passthrough fixtures.
   Check console video output and receiver format, not just a playback event.

No firmware 13.60 playback or title-wide network isolation result is implied
by the host tests or by a successful PS5 package build.

## Playback end-to-end test (host)

`tests/run_playback_wireguard_tests.py` links `tests/test_playback_wireguard.cpp`
into the host application built with the controlled host VLC registry
(BUILDING.md, "Test the VLC backend on Linux") and runs
`playback_e2e_test.go`. The media origins (`media.test`, `cdn.test`,
`keys.test`, `audio.test`) exist only inside the provider's userspace
netstack and are reached by name through tunnel DNS, with TLS verified
against a test CA. The player runs under the LD_PRELOAD egress audit, which
refuses and fails the test on any non-loopback socket or system DNS lookup.

It covers: HTTPS Range seeking with add-on headers; HLS with a redirected
entry, cross-origin audio rendition, AES-128 key, WebVTT subtitle segments
and seeking; DASH with a redirected manifest, absolute-BaseURL audio, init
and media segments, WebVTT subtitle segments and seeking; live HLS and DASH
that only continue through playlist/manifest refreshes; external subtitles;
refusal of loopback redirects and `file:`, loopback and RTP playlist
entries; add-on credentials never sent cross-origin. Failure injection:
sidecar killed (error, remote opens blocked, completed local file still
plays), provider tunnel down during live HLS (bounded "Timed out waiting
for the media server." error), tunnel DNS SERVFAIL ("tunnel DNS failed"),
SOCKS capacity exhausted ("VPN connection is busy"), each followed by a
successful reopen once the VPN is healthy. Results are written to
`build/tests/playback-wireguard/results/`.

This is host evidence. 4K HEVC, HDR10, Dolby Vision, passthrough and PS5
hardware decoding are not exercised by it (see the console procedure above).

## Torrent end-to-end test (host)

`python3 tests/run_torrent_wireguard_tests.py --dht-source DIR/dht` (upstream
[jech/dht](https://github.com/jech/dht) `dht.c` and `dht.h`, the library the
PS5 build links) builds `tests/test_torrent_wireguard.cpp` against the real
engine, transport, VPN supervisor and HTTP client and runs
`torrent_e2e_test.go`. A controlled provider (a userspace WireGuard peer)
hosts the whole swarm inside the tunnel: an HTTP tracker with scrape, a UDP
tracker, eight DHT nodes answering the bootstrap names, four seeders (each
found only through one of HTTP tracker, UDP tracker, DHT and PEX) that
serve metadata and pieces, and a web seed. The provider owns a public
address (`198.18.0.7`). Its gateway accepts connections on a loopback
"public" endpoint outside the tunnel and re-originates them from that
address, keeping the source port, to the client's tunnel-side ports, as
provider DNAT does. The scenarios:

- **forwarded**: magnet to metadata, playback with a seek, full download;
  an external peer connects through the public port and downloads 2 MiB
  from the engine, which must see it as `198.18.0.7` with its port; an
  external DHT ping through the public UDP port; the tunnel is cut during
  a throttled transfer (the engine must drop its connections and listener,
  stop advertising and contact nothing) and restored (the transfer resumes
  and earlier pieces are still cached); the provider mapping then changes,
  the old tunnel-side listener must be gone, and an external peer reaches
  the engine on the new public port.
- **outgoing**: no forwarding; nothing listens in the tunnel, announces
  carry port 0, the DHT only searches, and everything else still works.
- **direct**: the same workload with the VPN off, as the baseline.

Every swarm service must only ever see the client's tunnel address. The
native process runs under `tests/egress_audit.c` (LD_PRELOAD), which
refuses and records any non-loopback connect or send and any system DNS
lookup; any record fails the test. Results (throughput, time to first byte,
seek, CPU, memory, peers, UDP loss, interruption detection and resume) go to
`build/tests/torrent-wireguard/report.json`. They are loopback host numbers
comparing VPN-on with VPN-off on one machine, not console or provider
measurements; RSS includes the harness's own read buffers.

The kernel variant below is optional. It cannot run where the host forbids
TUN or veth egress (for example sandboxes with an eBPF egress firewall),
which is why the userspace gateway exists.

For the native torrent ingress regression on Linux, run
`python3 tests/run_net_transport_tests.py --provider` from the repository root.
It needs user/network namespaces, `/dev/net/tun`, `ip`, `nft`, and permission
to send through the TUN inside the namespace. The fixture gives the torrent
peer a separate network namespace outside WireGuard, forwards TCP
`198.18.0.1:51413` to `10.99.0.2:51414` with DNAT, and checks the peer's
source address and uploaded bytes. These are isolated test addresses, not
evidence of reachability through a commercial provider or on PS5 hardware.
