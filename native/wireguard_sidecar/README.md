# Native WireGuard sidecar

The PS5 app launches `wireguard-sidecar.elf` through local elfldr (port 9021).
It uses one WireGuard userspace IP stack; application traffic never uses the
sidecar's host resolver. Its physical traffic is encrypted WireGuard UDP to
the numeric peer endpoint.

## Configuration and startup

1. Copy your standard configuration to `/data/Stremio/wg.conf` with mode
   `0600`, then enable **WireGuard VPN** and restart the app.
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
| PS5 build-verified | `BUILD_JOBS=4 ./build.sh ps5` links both launcher payloads with the SDK and builds the packaged app. |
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
restricted VLC profile are defense in depth, not proof of title-wide
isolation: shared modules, platform services and other unchecked paths
require console traffic observation. Unrestricted VLC playback remains
blocked in VPN mode. No firmware 13.60 hardware results are implied by
a passing host diagnostic.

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
