package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/wgtest"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func TestProviderForwardedTorrent(t *testing.T) {
	binary := os.Getenv("STREMIO_NATIVE_WG_PROVIDER")
	if binary == "" {
		t.Skip("run tests/run_net_transport_tests.py --provider")
	}
	// All interface, routing and NAT changes belong to the runner's namespaces.
	current, err := os.Readlink("/proc/self/ns/net")
	initial := os.Getenv("STREMIO_PROVIDER_PARENT_NETNS")
	if err != nil || initial == "" || current == initial {
		t.Fatal("provider test requires an isolated network namespace")
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
	}
	run("ip", "link", "set", "lo", "up")
	run("ip", "netns", "add", "stremio-peer")
	t.Cleanup(func() { run("ip", "netns", "del", "stremio-peer") })
	run("ip", "link", "add", "outer", "type", "veth", "peer", "name", "eth0", "netns", "stremio-peer")
	run("ip", "addr", "add", "198.18.0.1/30", "dev", "outer")
	run("ip", "link", "set", "outer", "up")
	run("ip", "-n", "stremio-peer", "addr", "add", "198.18.0.2/30", "dev", "eth0")
	run("ip", "-n", "stremio-peer", "link", "set", "eth0", "up")
	run("sysctl", "-qw", "net.ipv4.ip_forward=1")

	link, err := tun.CreateTUN("stremio-wg", 1420)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(link, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer server.Close()
	run("ip", "addr", "add", "10.99.0.1/24", "dev", "stremio-wg")
	run("ip", "link", "set", "stremio-wg", "up")
	run("ip", "route", "add", "10.99.0.2/32", "dev", "stremio-wg")
	run("nft", "add", "table", "ip", "provider")
	run("nft", "add", "chain", "ip", "provider", "incoming", "{ type nat hook prerouting priority dstnat; }")
	run("nft", "add", "chain", "ip", "provider", "outgoing", "{ type nat hook postrouting priority srcnat; }")
	run("nft", "add", "rule", "ip", "provider", "incoming", "iifname", "outer", "ip", "daddr", "198.18.0.1",
		"tcp", "dport", "51413", "dnat", "to", "10.99.0.2:51414")

	clientKey, err := wgtest.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := wgtest.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	hexKey := func(s string) string {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal("invalid generated key")
		}
		defer clear(raw)
		return hex.EncodeToString(raw)
	}
	if err := server.IpcSet("private_key=" + hexKey(serverKey.Private) + "\nlisten_port=51820\npublic_key=" +
		hexKey(clientKey.Public) + "\nallowed_ip=10.99.0.2/32\n"); err != nil {
		t.Fatal("could not configure test gateway")
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	services, err := wgtest.StartServices(wgtest.HostNetwork{}, netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.99.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer services.Close()
	config := []byte("[Interface]\nPrivateKey=" + clientKey.Private + "\nAddress=10.99.0.2/32\nDNS=10.99.0.1\n" +
		"[Peer]\nPublicKey=" + serverKey.Public + "\nEndpoint=127.0.0.1:51820\nAllowedIPs=0.0.0.0/0\n")
	defer clear(config)
	active := &tunnel{}
	if err := active.replace(config); err != nil {
		t.Fatal(err)
	}
	defer active.clear()
	directory := t.TempDir()
	settingsData := []byte("token=" + testToken + "\nforwarded_port=51413\ntunnel_tcp_port=51414\ntunnel_udp_port=51415\n")
	if err := os.WriteFile(filepath.Join(directory, "wg-sidecar.conf"), settingsData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "wg.conf"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := parseSidecarSettings(settingsData)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := startSidecar(active, settings, defaultAPIAddress, defaultProxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.shutdown()
	for deadline := time.Now().Add(10 * time.Second); ; {
		status := active.status()
		if status.HandshakeAgeS >= 0 && status.DataplaneAgeS >= 0 {
			break
		}
		if time.Now().After(deadline) {
			stats, _ := exec.Command("ip", "-s", "link", "show", "stremio-wg").CombinedOutput()
			socket, probeErr := net.Dial("udp4", "10.99.0.2:7")
			if probeErr == nil {
				_, probeErr = socket.Write([]byte("diagnostic"))
				socket.Close()
			}
			t.Fatalf("gateway never became ready: %+v\n%s\nprobe error: %v", status, stats, probeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	native := exec.CommandContext(ctx, binary, directory)
	var nativeLog strings.Builder
	native.Stdout, native.Stderr = &nativeLog, &nativeLog
	if err := native.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := native.Wait(); err != nil {
			t.Errorf("native torrent: %v\n%s", err, nativeLog.String())
		}
	}()
	peer := exec.CommandContext(ctx, "ip", "netns", "exec", "stremio-peer", "python3", "-", directory)
	peer.Stdin = strings.NewReader(`
import pathlib, socket, struct, sys, time
directory = pathlib.Path(sys.argv[1])
deadline = time.monotonic() + 15
while not (directory / "ready").exists():
    assert time.monotonic() < deadline, "torrent listener did not become ready"
    time.sleep(0.02)
with socket.socket() as s:
    s.settimeout(5)
    s.bind(("198.18.0.2", 53001))
    s.connect(("198.18.0.1", 51413))
    f = s.makefile("rb")
    handshake = b"\x13BitTorrent protocol" + bytes(8) + b"H" * 20
    s.sendall(handshake + b"P" * 20)
    assert f.read(68)[:48] == handshake[:20] + b"\0\0\0\0\0\x10\0\0" + b"H" * 20
    assert f.read(6) == b"\0\0\0\x02\x05\x80"
    s.sendall(b"\0\0\0\x01\x02")
    assert f.read(5) == b"\0\0\0\x01\x01"
    s.sendall(struct.pack("!IBIII", 13, 6, 0, 2, 4))
    assert f.read(17) == struct.pack("!IBII", 13, 7, 0, 2) + b"rifi"
    (directory / "done").touch()
    f.read(1)
`)
	if out, err := peer.CombinedOutput(); err != nil {
		cancel()
		t.Fatalf("external torrent peer: %v\n%s", err, out)
	}
}
