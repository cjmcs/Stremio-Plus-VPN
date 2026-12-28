# WireGuard sidecar

This standalone Go process reads `/data/Stremio/wg.conf` on startup, creates
an in-memory userspace WireGuard tunnel, and exposes a loopback-only health
API and SOCKS5 proxy. The title does not upload or transmit the WireGuard
configuration to the sidecar. The config file stays on the console and is
never written or included in logs by this process.

The config parser is a private copy of the parser in
`native/wireguard_probe/config.go`: the probe is a separate `main` package and
cannot be imported. It accepts one `[Interface]` and one `[Peer]`, numeric
`DNS`, and requires the normal address, key, endpoint, and `AllowedIPs`
settings. Only `AllowedIPs` with the IPv4 default route `0.0.0.0/0` are
accepted for proxy use; split-tunnel configs are rejected with
`split-tunnel configs unsupported`. An IPv4 interface address and IPv4 DNS
server are also required. The config must be a regular file, not a symlink,
have no group/world permissions (for example, mode `0600`), and be no larger
than 64 KiB. Input and key buffers are cleared when possible, but Go and
WireGuard may keep copies; guaranteed secure erasure is not possible.

The sidecar sends encrypted WireGuard packets to the configured peer outside
the tunnel. Its pinned WireGuard bind accepts a numeric IP endpoint, not a
hostname; configure a numeric IPv4 endpoint to avoid a bootstrap DNS lookup.
The sidecar's configured DNS servers are used inside the tunnel for proxied
destination names.

## API and proxy

Defaults are:

- Health and stop API: `http://127.0.0.1:9023`
- SOCKS5: `socks5h://127.0.0.1:9022`
- Config: `/data/Stremio/wg.conf`

Only `GET /health` and `POST /stop` are provided. There is deliberately no
configuration-upload endpoint. Health returns exactly three fields:
`tunnel` is `"up"` only when the device is configured and its last handshake
is no more than 180 seconds old; otherwise it is `"down"`. `handshake_age_s`
is the age in whole seconds rounded up (`-1` means no completed handshake
yet), and `connections` counts active SOCKS5 TCP control connections. Before
configuration, for example, it returns
`{"tunnel":"down","handshake_age_s":-1,"connections":0}`. `POST /stop`
responds `204` and gracefully closes the proxy, tunnel, and process.
`SIGINT` and `SIGTERM` do the same.

The sidecar exits nonzero before opening its API if the local config cannot be
opened securely, is invalid, or cannot start the WireGuard device.

The SOCKS5 endpoint supports IPv4 TCP `CONNECT` and IPv4 UDP `ASSOCIATE`.
Destination hostnames are resolved with the configured DNS through the tunnel.
UDP associations are tied to their TCP control connection, restricted to a
loopback client, and bounded to 16 live destination flows with five-second
response timeouts. UDP trackers use this path when VPN mode is active. IPv6
destinations remain unsupported. DHT, incoming peers, UPnP, and other UDP
network paths are not currently routed through the sidecar and remain disabled
in VPN mode. TCP streams close after two minutes without activity. The proxy is
limited to 64 simultaneous clients and must remain loopback-only.

To avoid a health-check bootstrap deadlock, the sidecar immediately performs
a bounded five-second `example.com` DNS lookup through the configured tunnel
after startup. It retries every ten seconds while the peer has no handshake
or its last handshake is at least 120 seconds old, ahead of the 180-second
health threshold. DNS results and configuration
values are not logged. The health API reports age derived from actual
WireGuard handshake timestamps, not merely success of the lookup.
Generic `wireguard-sidecar: stage=...` markers aid startup/shutdown diagnosis;
listener addresses, config values, and keys are not logged. Device shutdown is
bounded to five seconds.
A recent handshake alone does not establish that every application network
path is protected; playback must remain disabled until the title's isolation
and its native build have been verified.
The title's console curl resolver rejects hostname lookups while VPN mode is
effective, but this is not an outbound network boundary. Other DNS and socket
APIs, native services such as `sceHttp`, operations already in flight, shared
modules, and separate payloads are not covered by this check. Linker wrappers
alone cannot intercept calls made inside shared modules or direct syscalls.
Remote redirects cannot select the title's direct loopback exception, but
other destinations still go through the tunnel and can reach services
accessible there. Redirect filtering is not a general SSRF boundary.

### Isolation audit status

No complete outbound deny mechanism has been established for the PS5 title.
The title routes its HTTP transfers and outgoing torrent TCP peers through
the proxy in VPN mode, routes outgoing UDP tracker announces through SOCKS5
UDP ASSOCIATE, and disables the torrent listener, DHT, and UPnP. DHT remains
off because its vendored send and bootstrap resolution paths have not been
adapted to the sidecar. The loader, download writer and filesystem elevation
clients use direct local connections. The optional diagnostics server listens
on all IPv4 interfaces and is disabled in VPN mode.

These controls cover instrumented application paths, not every native or
shared-module network operation.

VLC's compiled plugin list also contains network access and adaptive media
modules, and the PS5 HTTP module uses platform networking. Its compatibility
archive includes a resolver capable of direct UDP DNS; whether that object is
selected in a particular native link must be verified from the built binary.
The custom HTTP plugin's priority and the curl DNS guard do not contain all
of these paths. VPN-mode VLC playback remains blocked until all nested inputs
and fallback paths are contained and a native build and console traffic
observation verify the result.

The VPN preference takes effect on restart. Routing-generation checks stop
instrumented transfers when tunnel health changes, but do not prove that
untracked sockets or operations in shared modules have stopped. The sidecar's
encrypted packets to the numeric WireGuard peer necessarily travel outside
the tunnel. IPv6 remains unsupported. SOCKS5 UDP is implemented for the
outgoing torrent tracker path, but DHT and other UDP application paths remain
disabled until their own tunnel routing is complete.

### Backlog: broader sidecar coverage

The following are required extensions of the WireGuard solution, not currently
supported VPN-mode features:

- Adapt the vendored DHT send/receive and bootstrap-resolution paths to the
  tunnel-backed UDP transport. DHT must remain disabled until all those paths
  are routed and fail-closed.
- Design incoming torrent-peer support around the sidecar's tunnel and
  reachable endpoint/port-forward requirements; current SOCKS5 TCP and UDP
  associations are outbound-only and do not provide an inbound listener.
- Route VLC playback and every nested network input through the sidecar without
  direct DNS or socket fallbacks. VLC playback remains blocked in VPN mode.
- Invalidate active connections and reject new traffic when tunnel health or
  routing generation changes.
- Improve VPN status reporting with handshake age, proxy readiness and useful
  failure reasons; add coverage for recovery after sidecar restarts.
- Add focused host tests for each transport, then verify the native build and
  traffic paths on PS5 before claiming complete VPN coverage.

Repository Issues are disabled, so this backlog is recorded here until an
issue tracker is available.

## Host checks

From this directory:

```sh
go test ./...
go vet ./...
go build -o wireguard-sidecar .
```

These checks validate host behavior only; they do not establish PS5 runtime
compatibility, successful provider connectivity, or console network behavior.

## PS5 build and launch

`build-ps5.sh` produces `wireguard-sidecar.elf` using the PS5 Payload SDK and
patched Go toolchain. Set `PS5_PAYLOAD_SDK` and `PS5_GO_ROOT`; the launcher
sources are fetched at a pinned revision and SHA-256 verified. Build output and
launcher sources stay under the repository's `build/wireguard-sidecar`
directory.

The native app may stream this ELF to the local loader on port 9021. The loaded
process remains resident to serve health/proxy requests and reads
`/data/Stremio/wg.conf` itself at startup. Place the config on the console
before launch. The sidecar does not supervise itself or rewrite the config.
On-device loader behavior, firmware compatibility, graceful loader teardown,
WireGuard provider handshake, and torrent behavior require console validation.
