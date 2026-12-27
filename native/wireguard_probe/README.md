# Experimental userspace WireGuard connectivity probe

This Go prototype is separate from `native/network_probe`, the already-built C
capability reporter. It configures one WireGuard peer in WireGuard's in-memory
userspace network stack, waits for a peer handshake, resolves a DNS name using
the configured DNS server through the tunnel, and attempts a TCP connection to
`1.1.1.1:443` through that same stack. It does not create a system tunnel
device, install routes, or route Stremio Plus traffic.

The program reads a local `wg-quick`-style config file through one file
descriptor, rejects symlinks and non-regular files, and limits the read to
64 KiB. The default path is
`/data/StremioPlus/wg-probe.conf`; on a host, pass a different path using
`-config`. Only one `[Peer]` section is supported. `Address`, numeric `DNS`,
`PrivateKey`, `PublicKey`, `Endpoint`, and `AllowedIPs` are required.
`PresharedKey`, `PersistentKeepalive`, and `MTU` are optional. Unsupported
settings are rejected. The config is read into process memory and is not written by the program; the
original file remains where the user placed it. The raw input buffer, parsed
key arrays and UAPI byte buffer are cleared when possible, but Go and the
WireGuard library may keep copies in memory until garbage collection or device
shutdown; secure erasure cannot be guaranteed. Never put a real config in
source control, send it in chat, or include it in diagnostic output.

## Host checks

From this directory, run:

```sh
go test ./...
go vet ./...
go build -o /tmp/wireguard-probe .
```

These commands validate only the parser and host compilation. They do not
establish PS5 runtime compatibility, a working provider handshake, or
console networking behavior.

## PS5 status

This source is **not yet a Payload Manager-loadable PS5 ELF**. Building a
FreeBSD/amd64 Go binary with the ordinary Go toolchain is not sufficient for
the PS5. A target build needs a PS5-compatible patched Go runtime and a
launcher that loads its PIE image; neither is part of this repository yet.
The PS5 Tailscale project is a reference for that separate toolchain and
launcher work, not a prebuilt generic WireGuard payload.

The peer endpoint hostname must be resolved before WireGuard can contact the
peer, so that initial lookup uses the platform resolver outside the tunnel.
The configured DNS test and numeric TCP test run through the in-memory
WireGuard stack. This prototype does not provide an iPhone config-upload
service; the config must be placed on the target device through a trusted
local file-transfer method before the test can run.
