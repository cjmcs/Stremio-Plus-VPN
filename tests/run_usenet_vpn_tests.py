#!/usr/bin/env python3
"""Test CONNECT_ONLY NNTP and verified TLS using only a loopback SOCKS fixture."""
import gzip
import os
from pathlib import Path
import socketserver
import ssl
import subprocess
import tempfile
import threading
import zlib


def receive(sock, size):
    data = b""
    while len(data) < size:
        block = sock.recv(size - len(data))
        if not block:
            raise EOFError
        data += block
    return data


def line(sock):
    data = b""
    while not data.endswith(b"\r\n"):
        data += receive(sock, 1)
    return data


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(8)
        host = None
        try:
            assert receive(sock, 1) == b"\x05"
            assert 2 in receive(sock, receive(sock, 1)[0])
            sock.sendall(b"\x05\x02")
            assert receive(sock, 1) == b"\x01"
            assert receive(sock, receive(sock, 1)[0]) == b"stremio"
            assert receive(sock, receive(sock, 1)[0]) == b"fixture"
            sock.sendall(b"\x01\x00")
            assert receive(sock, 4) == b"\x05\x01\x00\x03"
            host = receive(sock, receive(sock, 1)[0])
            port = int.from_bytes(receive(sock, 2), "big")
            self.server.targets.append((host, port))
            sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            if host in (b"tls.invalid", b"wrong-tls.invalid", b"api.torbox.app"):
                with self.server.tls.wrap_socket(sock, server_side=True) as tls:
                    if host == b"wrong-tls.invalid":
                        assert tls.recv(1) == b"", "untrusted certificate reached the NNTP data plane"
                    elif host == b"api.torbox.app" and port == 443:
                        self.torbox_session(tls)
                    elif port == 8443:
                        self.nzb_session(tls)
                    elif port == 6563:
                        self.media_session(tls)
                    else:
                        self.tls_session(tls)
            else:
                assert host == b"raw.invalid"
                self.raw_session(sock)
        except ssl.SSLError as error:
            if host != b"wrong-tls.invalid":
                self.server.failures.append(error)
        except Exception as error:
            self.server.failures.append(error)

    def tls_session(self, sock):
        sock.sendall(b"200 fixture\r\n")
        assert line(sock) == b"AUTHINFO USER user@fixture\r\n"
        sock.sendall(b"381 password required\r\n")
        assert line(sock) == b"AUTHINFO PASS p:a/%&\r\n"
        sock.sendall(b"281 signed in\r\n")
        assert line(sock) == b"STAT <missing@fixture>\r\n"
        sock.sendall(b"430 not found\r\n")
        assert line(sock) == b"BODY <article@fixture>\r\n"
        sock.sendall(b"222 0 <article@fixture>\r\n..fixture\r\narticle line\r\n.")
        sock.sendall(b"\r\n")
        assert sock.recv(1) == b"", "malformed Message-ID reached the wire"

    def raw_session(self, sock):
        sock.sendall(b"201 ready\r\n")
        assert line(sock) == b"BODY <empty@fixture>\r\n"
        sock.sendall(b"222 0 <empty@fixture>\r\n.\r\n")
        assert line(sock) == b"BODY <wait@fixture>\r\n"
        assert sock.recv(1) == b"", "changed route did not close the old connection"

    def media_session(self, sock):
        sock.sendall(b"200 fixture\r\n")
        try:
            while True:
                command = line(sock)
                index = int(command[len(b"BODY <part"):].split(b"@")[0])
                assert command == f"BODY <part{index}@fixture>\r\n".encode()
                parts = [b"\x1a\x45\xdf\xa3", b"abcd", b"ef"]
                data = parts[index - 1]
                wire = bytes((byte + 42) % 256 for byte in data)
                sock.sendall(b"222 fixture\r\n"
                             + f"=ybegin part={index} total=3 line=128 size=10 name=clip.mkv\r\n".encode()
                             + f"=ypart begin={4 * (index - 1) + 1} end={4 * (index - 1) + len(data)}\r\n".encode()
                             + wire + b"\r\n"
                             + f"=yend size={len(data)} part={index} pcrc32={zlib.crc32(data):08x}\r\n.\r\n".encode())
        except EOFError:
            pass

    def torbox_session(self, sock):
        request = line(sock)
        headers = {}
        while True:
            header = line(sock)
            if header == b"\r\n":
                break
            name, value = header.split(b":", 1)
            headers[name.lower()] = value.strip()
        body = receive(sock, int(headers.get(b"content-length", b"0")))
        if request.startswith(b"GET /v1/api/user/auth/device/start?app=Stremio%20Plus "):
            status = b"200 OK"
            response = (b'{"success":true,"data":{"device_code":"DEVICE_FIXTURE",'
                        b'"code":"WXYZ-1234","verification_url":"https://torbox.app/link",'
                        b'"interval":1}}')
        else:
            assert request == b"POST /v1/api/user/auth/device/token HTTP/1.1\r\n"
            assert body == b'{"device_code":"DEVICE_FIXTURE"}'
            self.server.torbox_redeems += 1
            if self.server.torbox_redeems == 1:
                status, response = b"409 Conflict", b'{"success":false,"error":"pending"}'
            else:
                status, response = b"200 OK", b'{"success":true,"data":{"access_token":"TORBOX_FIXTURE_KEY"}}'
        sock.sendall(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\nContent-Length: "
                     + str(len(response)).encode() + b"\r\nContent-Type: application/json\r\n\r\n" + response)

    def nzb_session(self, sock):
        first = line(sock).split()
        assert first[0] == b"GET"
        while line(sock) != b"\r\n":
            pass
        if first[1] == b"/redirect":
            sock.sendall(b"HTTP/1.1 302 Found\r\nLocation: /nzb\r\nContent-Length: 0\r\n\r\n")
            return
        encoding = b""
        if first[1] == b"/nzb":
            body = (b"<nzb><file subject='fixture.mkv'><segments><segment bytes='42' number='1'>"
                    b"fixture@proxy</segment></segments></file></nzb>")
        elif first[1] == b"/media":
            body = (b"<nzb><file subject='&quot;clip.mkv&quot;'><segments>" +
                    b"".join(f"<segment bytes='42' number='{i}'>part{i}@fixture</segment>".encode()
                             for i in range(1, 4)) + b"</segments></file></nzb>")
        else:
            assert first[1] == b"/oversized"
            body = gzip.compress(b" " * ((8 << 20) + 1))
            encoding = b"Content-Encoding: gzip\r\n"
        sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n" + encoding
                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)


root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="usenet-vpn-test-", dir=root) as folder:
    folder = Path(folder)
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-days", "1", "-newkey", "rsa:2048",
                    "-subj", "/CN=tls.invalid", "-addext", "subjectAltName=DNS:tls.invalid,DNS:api.torbox.app",
                    "-out", str(cert), "-keyout", str(key)], check=True, capture_output=True)
    flags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "libcurl", "libcrypto"], text=True).split()
    media_flags = subprocess.check_output(
        ["pkg-config", "--cflags", "--libs", "libavformat", "libavutil"], text=True).split()
    binary = folder / "test"
    subprocess.run([os.environ.get("HOST_CXX", "c++"), "-std=c++17", "-pthread", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-function", "-Wno-missing-field-initializers",
                    "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                    "-Isrc", "-Ithird_party", "tests/test_usenet_vpn.cpp", "src/usenet/nntp.cpp",
                    "src/usenet/nzb.cpp", "src/usenet/yenc.cpp", "src/usenet/media.cpp", "src/torrent/engine.cpp",
                    "src/http.cpp", "src/net_transport.cpp", "src/util.cpp", "-o", str(binary), *flags, *media_flags],
                   cwd=root, check=True)
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy) as server:
        server.targets, server.failures, server.torbox_redeems = [], [], 0
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(cert, key)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            try:
                subprocess.run([str(binary), str(server.server_address[1]), str(cert)], check=True, timeout=12)
            except subprocess.CalledProcessError:
                print("Loopback fixture failures:", server.failures)
                raise
        finally:
            server.shutdown()
            thread.join()
    assert not server.failures, server.failures
    assert server.targets == ([(b"api.torbox.app", 443)] * 3 +
                              [(b"tls.invalid", 8443)] * 3 +
                              [(b"tls.invalid", 8443), (b"wrong-tls.invalid", 5563),
                               (b"tls.invalid", 6563), (b"tls.invalid", 6563)] +
                              [(b"tls.invalid", 5563), (b"wrong-tls.invalid", 5563), (b"raw.invalid", 119)])
print("Usenet VPN transport and media tests passed")
