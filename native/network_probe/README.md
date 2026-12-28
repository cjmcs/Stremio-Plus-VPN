# PS5 network capability probe

This one-shot diagnostic payload reports basic PS5 network capabilities without
changing network settings, creating a tunnel, or modifying routes. It checks
socket families, common TUN device paths without opening them, interface
addresses, and whether the route table can be read.

Build from the repository root after preparing the Payload SDK:

```sh
make -C native/network_probe \
  PS5_PAYLOAD_SDK="$PWD/.deps/ps5-payload-sdk"
```

The output is `build/network-probe/network-probe.elf`. Import and run that file
with Payload Manager. Once started, open
`http://<PS5-IP>:8085` in Safari on the same local network. The report is
plain text and contains platform/network details; share it only if you are
comfortable disclosing those details. The payload serves one report request
and exits after responding. If the page is never requested, stop the probe
from Payload Manager's process list.

Port 8085 listens on all PS5 IPv4 interfaces while the probe waits for its
report request. Do not expose it beyond a trusted local network.

These observations are a feasibility check, not a WireGuard test. A usable
userspace tunnel still needs an implementation whose packet stack works on
the PS5 and integration of all Stremio Plus HTTP, playback, DNS and torrent
TCP/UDP traffic. The report alone cannot establish those behaviors.
