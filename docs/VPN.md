# WireGuard VPN

Stremio Plus can send its own network traffic through a WireGuard tunnel that
runs on the PS5, inside the app. No PC, proxy or VPN router is needed and
other PS5 applications are not affected: only Stremio Plus uses the tunnel.

> **Release status: pending hardware validation.** The VPN is tested on Linux
> hosts against real WireGuard peers and the PS5 package builds, but the
> firmware 13.60 packet-capture procedure in
> [VPN-HARDWARE-VALIDATION.md](VPN-HARDWARE-VALIDATION.md) has not been
> completed yet. Treat the VPN as application-level protection with the
> limitations listed below, not as a guaranteed leak-proof boundary.

## Setting it up

1. Get a standard WireGuard `.conf` file from your VPN provider (see
   [supported configurations](#supported-configurations)).
2. Copy it to the root folder of a USB drive connected to the PS5, or to
   `/data/Stremio/import/`.
3. In Stremio Plus open **Settings > VPN > WireGuard configuration >
   Import or replace…** and choose the file. The app checks it and stores a
   private copy (`/data/Stremio/wg.conf`, mode `0600`, replaced atomically).
   You can then delete the copy on the USB drive.
4. Turn on **WireGuard VPN** and restart the app.

Turning the VPN on or off always needs an app restart; the app never switches
between protected and direct networking while it is running.

The same menu has **Check configuration** (validates the stored file) and
**Remove configuration**. Private and preshared keys are never displayed,
logged or written anywhere else.

## Connection states

**Settings > VPN > VPN connection** shows one of:

| State | Meaning |
| --- | --- |
| VPN disabled | Direct networking, as in previous versions. |
| Connecting | The sidecar is starting and no protected connection exists yet. Network features wait. |
| Connected | The sidecar answered its authenticated health check, the WireGuard handshake is recent (under 180 s) and tunnel DNS answered recently (under 90 s). A running process alone is never shown as connected. |
| Reconnecting | A connection was lost; the app is re-establishing it. Network features wait. |
| Blocked — no protected connection | The tunnel cannot be established (endpoint unreachable, sidecar crash, failed checks). Nothing uses the direct network. |
| Invalid configuration | The stored file is missing or invalid. Import a valid file. |

The row also shows download/upload totals, active connections and the
incoming TCP/UDP status. **Retry connection** restarts the attempt
immediately. **Verify public IP** asks `api.ipify.org` (fallback
`one.one.one.one`) through the tunnel and shows the address those services see.
With **Playback statistics** enabled, the overlay also shows the public
addresses that outside hosts report during streaming (never computed
locally). They are checked once per connection, not during local playback:

- **VPN public IP (HTTP)** (or **Public IP (HTTP)** with the VPN disabled):
  the same services as **Verify public IP**, over the app's HTTP path.
- **Torrent UDP (STUN)**, built-in torrents only: a STUN Binding request to
  `stun.cloudflare.com:3478` (fallback `stun.l.google.com:19302`) sent
  through the same UDP transport as the DHT and UDP trackers.
- **Torrent TCP (seen by peers)**, built-in torrents only: the address
  remote peers report in their BEP 10 `yourip` field, as
  `[agreeing/reporting peers]`, counting each peer address and port once.
  Peers that do not send it are not counted.

A torrent address that differs from the HTTP address is shown in red with
**DIFFERS FROM HTTP!**. These checks show which public address each path
uses; they do not prove isolation or incoming reachability.

While the VPN is enabled and not connected:

- sign-in, library sync, catalogues, add-ons, artwork and subtitles are not
  fetched; the app waits until the tunnel is ready before starting them;
- downloads stay queued ("Waiting for the VPN connection.") and keep their
  partial data;
- torrents drop their peers, DHT and tracker sessions, keep verified pieces
  and resume when the tunnel returns;
- remote playback stops with an error; reopen it when connected;
- completed downloads and other local files still play offline.

### Test VPN speed

When the VPN is connected, select **Settings → VPN → Test VPN speed** to
measure HTTP latency, jitter, and estimated download and upload speeds. It uses
[Cloudflare's public measurement endpoints](https://speed.cloudflare.com/);
there is no server or account to configure. Cloudflare sees the VPN exit IP,
but the app calculates the results locally and does not send them.

Each run transfers up to 12 MiB of test payload plus protocol overhead. Select
**Cancel VPN speed test** to stop it. A VPN reconnect also stops the test, and
it never retries over the direct connection. Results describe the connection
to Cloudflare, not to every add-on or streaming host. Pause other large
transfers for a more useful comparison between VPN servers.

### If add-ons, catalogs, or the library time out

Check **VPN connection** first. If it stays on **Connecting**, **Reconnecting**,
or **Blocked**, try **Retry connection**. If it still doesn't connect, import a
fresh profile from another server at your provider. The profile needs a
numeric IPv4 DNS server reachable through the tunnel. If it lists multiple
resolvers, put the working provider DNS server first.

If the VPN says **Connected**, run **Verify public IP**. Connected only confirms
a recent handshake and a DNS answer; the IP check also exercises HTTPS through
the tunnel. If it fails, try another VPN server before changing app or add-on
settings. If it succeeds, use **Refresh add-ons and catalogs**. If only specific
services still fail, try another VPN exit: those destinations may be unreachable
from the current exit even though the IP check works. Never share the WireGuard
profile or add-on URLs that contain tokens.

## Torrent ports

Outgoing torrent connections, trackers and DHT work with any provider. For
incoming peers the provider must forward a port to your WireGuard address:

- **VPN public TCP port**: the port the provider exposes publicly; this is the
  only port Stremio advertises to trackers, DHT and peers.
- **VPN tunnel TCP port** / **VPN tunnel UDP port**: the destination ports on
  your WireGuard address that the provider's mapping targets (often the same
  number as the public port).
- Set the public TCP port and tunnel UDP port to 0 for outgoing-only use.

Incoming status shows **Not forwarded**, **Unverified** (listener ready, no
unsolicited inbound traffic seen yet) or **Verified** (the sidecar has accepted
at least one unsolicited inbound TCP connection / UDP datagram from a source
that the app had not contacted). A local listener alone is never reported as
reachable. UPnP, NAT-PMP, local peer discovery and uTP are not used in VPN
mode.

## Supported configurations

- One `[Interface]` and one `[Peer]`.
- Keys: `PrivateKey`, `Address`, `DNS`, `MTU`, `PublicKey`, `PresharedKey`,
  `Endpoint`, `AllowedIPs`, `PersistentKeepalive`.
- An IPv4 `Address` and a numeric IPv4 `DNS` server are required.
- `Endpoint` must be a numeric IP address and port; resolve provider hostnames
  before importing (the app does not do a direct DNS lookup for it).
- `AllowedIPs` must cover all of IPv4 (`0.0.0.0/0` or gap-free prefixes such
  as `0.0.0.0/1, 128.0.0.0/1`). If IPv6 addresses or DNS are present,
  `AllowedIPs` must also cover all of IPv6.
- Any other key is rejected, including `PostUp`/`PreDown` scripts, `Table`,
  `SaveConfig`, `FwMark` and `ListenPort`. Files must be under 64 KiB.

**IPv6:** Stremio's application traffic uses IPv4 inside the tunnel. IPv6
destinations are refused in VPN mode (they are never sent directly). Application
lookups and the tunnel health check ask only for IPv4 records (A), even with a
dual-stack profile, so unanswered IPv6 queries (AAAA) cannot delay them.

## Network coverage

Both VPN modes use the same VLC registry. HTTP(S) uses the application's
media bridge, routed directly only when VPN is explicitly disabled. Local
playback does not use this bridge to fetch remote resources.

| Traffic | Path in VPN mode |
| --- | --- |
| Account, sync, catalogues, search, metadata, add-ons, stream lists | libcurl via the sidecar SOCKS5 (`socks5h`, names resolved in the tunnel) |
| Artwork, thumbnails, QR codes, external subtitles | same HTTP path |
| Progressive HTTP(S), HLS, DASH (including nested playlists, keys, redirects, subtitle renditions) | VLC `stremiohttp` bridge → same HTTP path; VLC's own network modules are not linked |
| HTTP and HLS downloads | same HTTP path, gated on tunnel readiness |
| Torrent TCP peers, HTTP/UDP trackers, DHT, web seeds | native engine via SOCKS5 `CONNECT`/`BIND`/`UDP ASSOCIATE`; DNS in the tunnel |
| Incoming torrent TCP/UDP | tunnel-side listeners in the sidecar, handed to the app over loopback |
| DNS | tunnel DNS only; the console resolver is blocked in VPN mode |
| LAN diagnostics server | disabled in VPN mode |
| Sidecar control, download writer, ELF loader | loopback IPC on fixed ports (9021, 9022, 9023) |
| WireGuard UDP to the configured endpoint | the only physical-network traffic; sent by the sidecar |

### How it is enforced

1. **One routing policy.** All HTTP, media and torrent code uses the shared
   transport (`src/http.cpp`, `src/net_transport.cpp`); there is no other
   network client in the app. Remote redirects to loopback are refused.
2. **Socket guard (defence in depth).** In VPN mode the native link wraps
   `connect`, `bind`, `sendto`, `sendmsg`, `send`, `listen`, `accept` (and
   the libkernel underscore aliases), `sceNetConnect`, `sceNetBind`,
   `sceNetSendto`, `sceNetSend`, `sceNetListen`, `sceNetAccept` and
   `sceNetResolverStartNtoa`. It allows only 127.0.0.1 ports 9021–9023,
   UDP relay ports issued by the sidecar, and `AF_UNIX`; everything else
   (other loopback ports, LAN, IPv6, the console resolver) is refused.
   Sends and `write`/`writev`/`pwrite`/`pwritev` (including available
   underscore aliases) check connected socket peers even for inherited,
   duplicated or preconnected descriptors. Non-socket writes keep their
   normal behavior.
3. **Link-time import audit.** The build rejects any unwrapped socket import,
   any Sony HTTP/SSL/WebAPI import and any unreviewed `sceNet*` import in
   the title. The storage helpers and WireGuard C launcher must not import
   socket creation or network I/O functions, or use unreviewed libraries.
4. **Fail-closed lifecycle.** Network work starts only after the tunnel is
   healthy. A tunnel or sidecar change invalidates every connection generation;
   nothing falls back to direct networking, and only an explicit user choice
   (turn off VPN + restart) enables direct networking again.

## Limitations

- **No OS-level per-process firewall.** No supported, verifiable
  process-scoped outbound restriction was found for firmware 13.60, and the
  project makes no kernel or global routing changes. Enforcement is at the
  application level: the wrappers affect code linked into the app, and the
  import audit rejects known network entry points that are not guarded.
  It does not intercept calls made inside Sony modules (including libc's
  internal I/O), the loader, or system calls in the sidecar's embedded
  Go image. The title audit records its linked firmware libraries in
  `needed_libraries`. The app explicitly loads the input-method and hardware
  video-decoder modules; their firmware internals cannot be verified on the
  build host. The storage helpers use the loader-provided stream and do not
  create external connections. The guard inspects each descriptor and peer
  at the call site; it cannot make that check atomic with the write if another
  thread concurrently closes and reuses the same descriptor number.
- Trusted local IPC uses loopback ports 9021–9023 and `AF_UNIX`.
- The public-IP check proves only that HTTP goes through the tunnel; it does
  not prove application-wide isolation.
- Hardware packet-capture validation, performance measurements on the console
  and the 2-hour stability run are pending (see
  [VPN-HARDWARE-VALIDATION.md](VPN-HARDWARE-VALIDATION.md)).

## Automated host results

These are Linux host tests, not PS5 performance claims. On the local
synthetic torrent swarm, `tests/run_torrent_wireguard_tests.py` measured
27.354 MiB/s download and 15.789 MiB/s upload in forwarded mode, and
36.273 MiB/s download in outgoing-only mode; the direct baseline was
28.896 MiB/s download and 5.648 MiB/s upload. The host VLC playback test
passed progressive HTTPS, HLS and DASH (including redirects, nested
segments, keys and subtitles) with 179 requests observed through the tunnel.
Its simulated interruption tests also observed bounded failure on sidecar
termination, tunnel loss, DNS failure and proxy-capacity exhaustion. These
short, synthetic host results do not measure sustained 100 Mbps on console
hardware, 4K HEVC playback or two-hour stability.
