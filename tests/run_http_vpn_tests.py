#!/usr/bin/env python3
"""Exercise real curl routing against a loopback SOCKS5 test peer."""
import os
import http.server
from pathlib import Path
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading

root = Path(__file__).resolve().parents[1]
targets = []
requests = []
local_requests = []
reused_requests = []
speed_attempts = []
speed_requests = []


def receive(sock, size):
    result = b""
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise EOFError
        result += part
    return result


class Proxy(socketserver.BaseRequestHandler):
    def read_request(self):
        request = b""
        while b"\r\n\r\n" not in request:
            request += receive(self.request, 1)
        length = 0
        for line in request.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        return request + receive(self.request, length)

    def handle(self):
        try:
            version, methods = receive(self.request, 2)
            assert version == 5
            assert 2 in receive(self.request, methods)
            self.request.sendall(b"\x05\x02")
            version, length = receive(self.request, 2)
            assert version == 1 and receive(self.request, length) == b"stremio"
            fixture = receive(self.request, receive(self.request, 1)[0])
            assert fixture == b"fixture" or fixture.startswith(b"speed-")
            self.request.sendall(b"\x01\x00")
            version, command, _, kind = receive(self.request, 4)
            assert (version, command, kind) == (5, 1, 3)
            host = receive(self.request, receive(self.request, 1)[0])
            port = int.from_bytes(receive(self.request, 2), "big")
            targets.append(host)
            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            if host == b"speed.cloudflare.com":
                assert port == 443
                speed_attempts.append(fixture)
                with self.server.tls.wrap_socket(self.request, server_side=True) as self.request:
                    request = self.read_request()
                    head, _, payload = request.partition(b"\r\n\r\n")
                    method, path, _ = head.split(b"\r\n", 1)[0].split(b" ")
                    speed_requests.append((fixture, method, path))
                    assert b"authorization:" not in head.lower()
                    # Cloudflare responses can end with a short token; the client must tolerate it.
                    token = b'{"token":"fixture"}'
                    body = token
                    if method == b"POST":
                        assert fixture == b"fixture" and path == b"/__up"
                        assert len(payload) == 4 * 1024 * 1024
                    else:
                        assert method == b"GET" and path in (b"/__down?bytes=0", b"/__down?bytes=8388608")
                        if fixture == b"speed-redirect":
                            self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://other-speed.invalid/\r\n"
                                                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                            return
                        if fixture in (b"speed-abort", b"speed-cancel"):
                            threading.Event().wait(2)
                        if path.endswith(b"=8388608"):
                            if fixture == b"speed-large":
                                oversized = 8 * 1024 * 1024 + 64 * 1024 + 1
                                self.request.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {oversized}\r\n".encode()
                                                     + b"Connection: close\r\n\r\n")
                                return
                            body = b"x" if fixture == b"speed-short" else b"\xa5" * (8 * 1024 * 1024) + token
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                                         + f"Content-Length: {len(body)}\r\n\r\n".encode())
                    if body:
                        self.request.sendall(body)
                return
            if host in (b"tls.invalid", b"wrong-tls.invalid"):
                with self.server.tls.wrap_socket(self.request, server_side=True) as self.request:
                    request = self.read_request()
                    requests.append((host, request))
                    if b"Range: bytes=25165824-" in request:
                        self.request.sendall(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\n"
                                             b"Content-Range: bytes 25165824-25165825/25165826\r\n\r\nok")
                    else:
                        self.request.sendall(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 25165826\r\n"
                                             b"Content-Range: bytes 0-25165825/25165826\r\n\r\nhi")
                        threading.Event().wait(1)
                return
            request = self.read_request()
            requests.append((host, request))
            if b"POST /pairing " in request:
                assert request.endswith(b'{"device_code":"loopback-demo"}')
                self.request.sendall(b"HTTP/1.1 307 Temporary Redirect\r\n"
                                     b"Location: http://credentials.invalid/redirected\r\nContent-Length: 0\r\n\r\n")
            elif b"GET /pool-one " in request:
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                self.request.settimeout(2)
                reused_requests.append(self.read_request())
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            elif b"GET /audio.wav " in request:
                body = (b"RIFF" + struct.pack("<I", 38) + b"WAVEfmt "
                        + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 16000, 2, 16)
                        + b"data" + struct.pack("<I", 2) + b"\x00\x00")
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\n"
                                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            elif b"GET /hls.m3u8 " in request:
                body = (b"#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\nsegment.ts\n"
                        b"#EXT-X-ENDLIST\n")
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\n"
                                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            elif b"GET /hls-redirect.m3u8 " in request:
                body = (b"#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\nredirect-segment.ts\n"
                        b"#EXT-X-ENDLIST\n")
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\n"
                                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            elif b"GET /hls-direct.m3u8 " in request:
                body = (f"#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\n"
                        f"http://127.0.0.1:{self.server.local_port}/direct-bypass.ts\n"
                        "#EXT-X-ENDLIST\n").encode()
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl\r\n"
                                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            elif b"GET /dash.mpd " in request:
                body = (b'<?xml version="1.0"?>\n'
                        b'<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" '
                        b'profiles="urn:mpeg:dash:profile:isoff-on-demand:2011" type="static" '
                        b'mediaPresentationDuration="PT1S" minBufferTime="PT1S">'
                        b'<Period><AdaptationSet mimeType="video/mp4">'
                        b'<Representation id="v" bandwidth="100000">'
                        b'<BaseURL>segment.mp4</BaseURL>'
                        b'</Representation></AdaptationSet></Period></MPD>')
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dash+xml\r\n"
                                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            elif b"GET /redirect-segment.ts " in request:
                self.request.sendall((f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:"
                                      f"{self.server.local_port}/direct-bypass.ts\r\nContent-Length: 0\r\n\r\n").encode())
            elif b"GET /segment.ts " in request or b"GET /segment.mp4 " in request:
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                                     b"Content-Length: 2\r\n\r\nok")
            elif b"GET /redirect-local " in request:
                self.request.sendall(("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:"
                                      + str(self.server.local_port) + "/test\r\nContent-Length: 0\r\n\r\n").encode())
            elif b"GET /redirect " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: ftp://nonexistent.invalid/file\r\nContent-Length: 0\r\n\r\n")
            elif b"GET /relative " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: /test\r\nContent-Length: 4\r\n\r\njunk")
            elif b"GET /fixed-origin " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://other.invalid/fixed-origin-final\r\nContent-Length: 0\r\n\r\n")
            elif b"GET /media-redirect " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: /media/master.m3u8\r\n"
                                     b"Set-Cookie: media_session=fixture; Path=/media/\r\nContent-Length: 0\r\n\r\n")
            elif b"GET /media/master.m3u8 " in request:
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apple.mpegurl; charset=utf-8\r\n"
                                     b"Content-Length: 2\r\n\r\nok")
            elif b"GET /cross " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://other.invalid/cross-final\r\nContent-Length: 0\r\n\r\n")
            elif b"GET /no-location " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nETag: \"tag\"\r\nContent-Length: 11\r\n\r\nexplanation")
            elif b"GET /delay-redirect " in request:
                threading.Event().wait(2)
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: /test\r\nContent-Length: 0\r\n\r\n")
            elif b"POST /post302 " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: /post302-final\r\nContent-Length: 0\r\n\r\n")
            elif b"POST /post307 " in request:
                self.request.sendall(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /post307-final\r\nContent-Length: 0\r\n\r\n")
            elif b"GET /loop " in request:
                self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif b"GET /slow " in request:
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
                threading.Event().wait(2)
            else:
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except (EOFError, ConnectionError, TimeoutError, ssl.SSLError):
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Local(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        local_requests.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://nonexistent.invalid/test")
            self.end_headers()
        elif self.path == "/redirect-loopback":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/test")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"local")


with tempfile.TemporaryDirectory(prefix="http-vpn-test-", dir=root) as folder:
    binary = Path(folder) / "test"
    cert, key = Path(folder) / "test-cert.pem", Path(folder) / "test-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1", "-newkey", "rsa:2048",
                    "-subj", "/CN=tls.invalid", "-addext", "subjectAltName=DNS:tls.invalid,DNS:speed.cloudflare.com",
                    "-out", str(cert), "-keyout", str(key)], check=True, capture_output=True)
    flags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "libcurl", "libavformat", "libavutil"], text=True).split()
    avformat_version = subprocess.check_output(["pkg-config", "--modversion", "libavformat"], text=True).strip()
    subprocess.run([os.environ.get("HOST_CXX", "c++"), "-std=c++17", "-pthread", "-I", str(root / "src"), "-I", str(root / "third_party"),
                    str(root / "tests/test_http_vpn.cpp"), str(root / "src/http.cpp"), str(root / "src/net_transport.cpp"), str(root / "src/netstream.cpp"),
                    str(root / "src/util.cpp"), str(root / "src/vpn_speed_test.cpp"), "-o", str(binary), *flags], check=True)
    with Server(("127.0.0.1", 0), Proxy) as server, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Local) as local:
        server.local_port = local.server_port
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(cert, key)
        thread = threading.Thread(target=server.serve_forever)
        local_thread = threading.Thread(target=local.serve_forever)
        thread.start()
        local_thread.start()
        try:
            subprocess.run([str(binary), str(server.server_address[1]), str(local.server_port), str(cert)],
                           check=True, timeout=20)
        finally:
            server.shutdown()
            local.shutdown()
            thread.join()
            local_thread.join()
    assert b"evil.127.0.0.1" in targets and b"other.invalid" in targets, targets
    cross = next(req.lower() for host, req in requests if host == b"other.invalid")
    assert b"authorization:" not in cross and b"cookie:" not in cross and b"x-api-key:" not in cross
    assert b"range: bytes=0-1" in cross
    assert any(b"GET /test " in req and b"Authorization: secret" in req and
               b"Cookie: session=secret" in req for _, req in requests)
    nested_same = next(req.lower() for _, req in requests if b"GET /nested-same " in req)
    nested_cross = next(req.lower() for _, req in requests if b"GET /nested-cross " in req)
    assert b"x-api-key: secret" in nested_same and b"authorization: secret" in nested_same
    assert b"x-api-key:" not in nested_cross and b"authorization:" not in nested_cross and b"cookie:" not in nested_cross
    for path in (b"/media/master.m3u8", b"/media/segment-same.ts"):
        req = next(req.lower() for host, req in requests if host == b"nonexistent.invalid" and b"GET " + path + b" " in req)
        assert b"cookie: media_session=fixture" in req
    assert all(b"media_session=" not in req for host, req in requests if host == b"other.invalid")
    assert len(reused_requests) == 1 and b"GET /pool-two " in reused_requests[0]
    assert any(host == b"tls.invalid" and b"Range: bytes=25165824-" in req for host, req in requests)
    assert not any(host == b"wrong-tls.invalid" for host, _ in requests)
    speed_normal = [(method, path) for fixture, method, path in speed_requests if fixture == b"fixture"]
    assert speed_normal == [(b"GET", b"/__down?bytes=0")] * 6 + [
        (b"GET", b"/__down?bytes=8388608"), (b"POST", b"/__up"),
    ]
    assert speed_attempts.count(b"speed-abort") <= 1
    assert speed_attempts.count(b"speed-cancel") <= 1
    assert b"speed-no-request" not in speed_attempts
    assert b"other-speed.invalid" not in targets
    assert any(b"GET /test " in req and b"Range: bytes=0-" in req for _, req in requests)
    authenticated_same = [req for _, req in requests if b"GET /test " in req and b"Authorization: Basic" in req]
    assert authenticated_same, "URL credentials should survive a same-origin redirect"
    assert b"credentials.invalid" not in targets, "secret-bearing JSON POST followed a redirect"
    assert all(b"Authorization: Basic" not in req for host, req in requests if host == b"other.invalid")
    assert any(b"GET /post302-final " in req for _, req in requests)
    assert any(b"POST /post307-final " in req and req.endswith(b'{"v":1}') for _, req in requests)
    paths = [request.split(b"\r\n", 1)[0].split(b" ")[1] for _, request in requests]
    assert b"/fixed-origin" in paths and b"/fixed-origin-final" not in paths
    expected = [b"/hls.m3u8", b"/segment.ts", b"/hls-redirect.m3u8",
                b"/redirect-segment.ts", b"/hls-direct.m3u8"]
    if int(avformat_version.split(".")[0]) >= 62:
        expected += [b"/dash.mpd", b"/segment.mp4"]
    for path in expected:
        assert path in paths, (path, paths)
    assert "/direct-bypass.ts" not in local_requests, local_requests
    loop_count = sum(b"GET /loop " in req for _, req in requests)
    assert loop_count == 9, loop_count
print("HTTP VPN routing tests passed")
