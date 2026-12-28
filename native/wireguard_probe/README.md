# Experimental userspace WireGuard connectivity probe

This Go prototype is separate from `native/network_probe`, the already-built C
capability reporter. It configures one WireGuard peer in WireGuard's in-memory
userspace network stack, drives a peer handshake by resolving a DNS name using
the configured DNS server through the tunnel, and attempts a TCP connection to
`1.1.1.1:443` through that same stack. It does not create a system tunnel
device, install routes, or route Stremio Plus traffic.

The program reads a local `wg-quick`-style config file through one file
descriptor, rejects symlinks and non-regular files, and limits the read to
64 KiB. The default path is
`/data/Stremio/wg-probe.conf`; on a host, pass a different path using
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

`build-ps5.sh` builds `wireguard-probe.elf` for Payload Manager when supplied
with the PS5 Payload SDK and the patched Go 1.27.1 runtime. Set
`PS5_PAYLOAD_SDK` to the SDK directory and `PS5_GO_ROOT` to the patched Go root,
then run this script. It uses the launcher sources from the pinned
[PS5 Tailscale revision](https://github.com/holdmysocks/ps5-tailscale/tree/872a4e9e9b25fa2605ed21a0c59161654cd24715);
the Go runtime patch and build steps are documented in that project's
[build guide](https://github.com/holdmysocks/ps5-tailscale/blob/872a4e9e9b25fa2605ed21a0c59161654cd24715/docs/BUILDING.md).
The committed ELF is a test payload, not Stremio integration. It has not been
validated on a PS5, and a successful build does not establish firmware 13.60
compatibility.

## Running the PS5 test

Transfer `wireguard-probe.elf` and the config to the PS5 using a trusted local
method. Before launching, place the config at
`/data/Stremio/wg-probe.conf`; keep the file private because it contains
your WireGuard private key. Start the ELF from Payload Manager. The test
attempts a configured-DNS lookup and a TCP connection through the userspace
tunnel, then exits; it does not route Stremio or torrent traffic. Remove the
config from the console after testing. This payload has no iPhone upload page.
Launcher output and the probe's stdout and stderr are appended to
`/data/Stremio/wireguard-probe.log`. If the log cannot be opened, the probe
does not start. The `wireguard-probe: stage=...` markers identify the last
completed or started probe stage and do not include config values or keys.
The log is not automatically rotated.

After the checks the probe closes its WireGuard device, allowing up to five
seconds for cleanup. If cleanup times out, it reports failure and exits,
leaving final resource cleanup to the operating system. PS5 shutdown behavior
still requires on-console verification.

The peer endpoint hostname must be resolved before WireGuard can contact the
peer, so that initial lookup uses the platform resolver outside the tunnel.
The configured DNS test and numeric TCP test run through the in-memory
WireGuard stack. This prototype does not provide an iPhone config-upload
service; the config must be placed on the target device through a trusted
local file-transfer method before the test can run.
