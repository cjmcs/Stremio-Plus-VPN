# Usenet transport

This directory contains the NNTP transport, NZB reader, and yEnc decoder
adapted from Sp9nky v1.6.3 (GPL-3.0; see the root license). Both playback
backends can open a direct video from an addon stream that supplies an HTTPS
`nzbUrl` and a `servers` array of `nntps://` providers.

Capture an `HttpRouting` snapshot before starting a release, and pass it to
every `Connection` for that release. The transport requires a healthy VPN and
uses the application's authenticated SOCKS5 transport with remote DNS. It never
opens a direct connection or switches routes. `nntps://` uses implicit TLS
with certificate and hostname verification; `nntp://` deliberately uses
plaintext inside the tunnel, which does not protect the connection beyond
the VPN exit. There is no TLS downgrade.

The caller should provide a cancellation callback and use each connection
from a single worker. Connection errors omit provider credentials, URLs, and
raw server responses.

`fetch_nzb` accepts HTTPS only, refuses redirects, and bounds decompressed
XML to 8 MiB. The parser never fetches a DTD, expands custom entities, or
allocates by an untrusted segment number. The decoder bounds the article,
verifies yEnc CRC32 or per-part CRC32, and validates the decoded span. CRC32
detects corruption; it is not proof of source authenticity.

Playback selects one directly posted Matroska/WebM, AVI, or MPEG-TS video.
It identifies the container by its header and selects the corresponding
demuxer instead of probing for playlists. It verifies the first and last
articles before opening and keeps at most one additional decoded article per
reader. Interior articles must have the same decoded length as the first.
Each article must match its expected offset, part number, file identity,
declared size and CRC. The indexer's `encoded_bytes` is not used for seeks.
The players receive a seekable callback, not the indexer or provider URL.

Downloads, archive extraction, and PAR repair are not included. The upstream
release/archive reader sizes vectors from
segment numbers, sums unbounded sizes, accepts damaged parts, applies addon
regular expressions to filenames, and has no release-wide archive work
budget. A full port also needs checked archive offsets, aggregate limits on
connections and cache, and explicit overload/cancellation behavior.

Run `python3 tests/run_usenet_vpn_tests.py` with libcurl, libavformat and
libavutil development files to test transport and seekable reads against
local authenticated SOCKS, NNTP, and HTTPS fixtures. No provider or external
service is required.
