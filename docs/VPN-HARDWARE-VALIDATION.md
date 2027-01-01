# VPN hardware validation (jailbroken PS5, firmware 13.60)

This is the release procedure for the WireGuard VPN. It must be completed on
a real console before the VPN is described as hardware-validated. Host test
results never substitute for it. Record results in the template at the end
and attach the capture files.

**Status: pending.** No console run has been recorded.

## Equipment (validation only, not needed by users)

- Jailbroken PS5 on firmware 13.60 with a working elfldr on TCP 9021.
- An observation point on the console's physical link: a test router running
  `tcpdump`, a managed switch with a mirror port, or an inline Linux bridge.
- A controlled WireGuard server with internet egress and one forwarded TCP and
  UDP port (a VPS running `wg-quick` with DNAT, or a provider that forwards
  ports). A second configuration without port forwarding.
- A controlled test host **outside** the VPN with a distinctive public IP,
  running: an HTTPS media server (progressive MKV/MP4, HLS with AES-128 and
  subtitle rendition, DASH), an `.srt` subtitle, a small add-on manifest whose
  stream URLs point at it, an HTTP and a UDP BitTorrent tracker, a seeding
  BitTorrent client with a legal test torrent, and a DHT node. Use a
  distinctive hostname, e.g. `vpn-test.example.net`, resolved by a DNS server
  you control so that queries can be seen.
- Build artifacts from the same commit: `dist/PPSA74126.ffpfsc` (or the
  folder), `build/native/pie.elf`, `build/native/network-imports.json`.

Set these variables for the commands below:

```sh
PS5=192.168.1.50            # console LAN address
WG_ENDPOINT=203.0.113.10    # VPN server public IP
WG_PORT=51820
HOME_IP=198.51.100.7        # home public IP (must never reach test services)
VPN_IP=203.0.113.10         # VPN egress public IP
IF=eth1                     # capture interface on the observation point
```

## 1. Capture rule

On the observation point, capture everything to and from the console:

```sh
tcpdump -i "$IF" -w ps5-$(date +%s).pcap host "$PS5"
```

During protected operation, **every** packet sourced by the console that
belongs to Stremio Plus must be UDP to `$WG_ENDPOINT:$WG_PORT`. Afterwards
list anything else:

```sh
tshark -r ps5-*.pcap -Y "ip.src==$PS5 && !(udp && ip.dst==$WG_ENDPOINT && udp.dstport==$WG_PORT)" \
  -T fields -e frame.time_relative -e ip.dst -e _ws.col.Protocol -e _ws.col.Info
```

PS5 system traffic (PSN, time, telemetry) will appear; attribute each remaining
flow. Any flow to the test host, the test DNS name, the trackers, the seeder,
DHT nodes, Stremio API hosts (`api.strem.io`, `*.strem.io`, `*.strem.fun`),
add-on hosts, artwork CDNs or `api.ipify.org` is a **leak and fails the
release**. To separate system traffic, take a 5-minute baseline capture with
Stremio Plus closed and compare destinations.

On the test host, log client addresses (web server access log, tracker log,
seeding client peer list, DNS query log). Every request must come from
`$VPN_IP`, never `$HOME_IP`.

## 2. Functional and leak scenarios

Run each with VPN enabled unless stated. Keep the capture running.

| # | Scenario | Pass criteria |
| --- | --- | --- |
| 1 | Install package, import config from USB, enable VPN, restart | Settings shows Connecting then Connected; only WireGuard UDP from the console |
| 2 | Application startup (cold) | No Stremio/DNS traffic before Connected; login/catalogue requests only after |
| 3 | Account login and library sync | Works; only WireGuard on the wire |
| 4 | Catalogue browsing, search, artwork | Works; artwork CDNs absent from capture |
| 5 | Add-on install and stream list from the test add-on | Test host logs `$VPN_IP` |
| 6 | DNS resolution of the distinctive name | Seen only at tunnel DNS; none at the LAN DNS/router |
| 7 | Direct HTTPS progressive stream, seek outside read-ahead | Plays; Range requests from `$VPN_IP` |
| 8 | HLS (AES-128, separate audio, WebVTT) and DASH | All manifests, keys, segments from `$VPN_IP` |
| 9 | External subtitle retrieval | Subtitle request from `$VPN_IP` |
| 10 | Torrent streaming, outgoing peers, HTTP + UDP tracker, DHT | Tracker and seeder see `$VPN_IP`; no UDP/TCP to them from console |
| 11 | Incoming peer: from an outside client connect to `$VPN_IP:<forwarded>` | Connection succeeds; Settings incoming TCP shows Verified; UDP (DHT query to forwarded port) shows Verified |
| 12 | Uploads to the outside peer, downloads | Both directions through the tunnel |
| 13 | Provider without port forwarding | Torrents still download; incoming shows Not forwarded |
| 14 | Verify public IP | Shows `$VPN_IP` |
| 15 | Kill the sidecar (`kill` via a debug payload, or stop the WireGuard server) during playback and a torrent | State Reconnecting/Blocked; playback stops with an error; torrent suspends; **no direct packets**; downloads stay queued |
| 16 | VPN server interruption (block UDP on the server) 60 s, then restore | Same as 15; after restore: Connected, transfers resume, tracker re-announce from `$VPN_IP` |
| 17 | Replace configuration while running, then Retry | Old connections close; new ones use the new tunnel only |
| 18 | Invalid config imported / config removed | Invalid configuration; no networking |
| 19 | Offline playback of a completed download with WireGuard server down | Plays |
| 20 | Application shutdown | Sidecar stops (no more WireGuard packets after exit) |
| 21 | VPN disabled + restart (regression) | Everything works directly, as in 0.6.00 |
| 22 | Other apps (e.g. a browser or game) during scenario 10 | Unaffected; their traffic is not in the tunnel |

## 3. Performance (same network, VPN on and off)

Report measured values only. Target: ≥100 Mbps sustained tunnel throughput
where the console, endpoint and network allow it.

| Metric | Method |
| --- | --- |
| TCP throughput | Download a 2 GB file over HTTPS from the test host; report MB/s from the download screen and the web server log |
| UDP throughput | DHT/UDP tracker load is small; record `/stats` UDP counters over a torrent session, and server-side `iperf3 -u` to the WireGuard peer for the path baseline |
| Torrent download/upload | Legal 4 GB torrent from the seeder, and seeding back to the outside client |
| Peer capacity | Torrent with ≥50 seeders (local swarm); record peak peers |
| Memory / CPU | Diagnostics log memory lines and console performance overlay where available |
| Time to first frame, buffering, seek latency | Stopwatch from the Play press / seek to picture, 5 repetitions |
| 4K HEVC | 2160p HEVC Main10 ≥60 Mbps file from the test host, 30 min; record dropped/buffer events |
| Reconnection time | Time from WireGuard server restore to Connected |

## 4. Stability (≥ 2 hours)

Loop for at least two hours: play 10 minutes of the 4K file, seek ten times,
start a torrent download and a HTTP download, interrupt the WireGuard server
for 30 s every 20 minutes. Record crashes, final memory compared with the
first loop, CPU, and whether every transfer completes. Capture must remain
leak-free throughout.

## 5. Result template

```
Commit:                 <git sha>
Package SHA-256:        <sha256sum dist/PPSA74126.ffpfsc>
Console / firmware:     PS5 <model>, 13.60, loader <name/version>
VPN endpoint/provider:  <provider, port forwarding yes/no>
Date / tester:

Scenario 1..22:         PASS/FAIL each, with notes
Unattributed packets:   <list or "none">
Test host saw HOME_IP:  yes/no
Performance (VPN off / on): TCP __/__ Mbps, torrent ↓ __/__ ↑ __/__,
  first frame __/__ s, seek __/__ s, reconnection __ s, 4K HEVC drops __/__
Stability:              duration __, crashes __, memory start/end __/__
Captures attached:      <files>
```

A failed scenario, an unattributed Stremio flow, or a test service seeing the
home IP means the release is not validated.
