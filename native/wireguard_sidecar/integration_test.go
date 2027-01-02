package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/wgtest"
)

func freeLoopbackAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	return address
}

func startTestPeer(t *testing.T) (*wgtest.Server, []byte) {
	t.Helper()
	serverKey, err := wgtest.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := wgtest.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	preshared, err := wgtest.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgtest.Start(wgtest.Options{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), ServerIP: netip.MustParseAddr("10.99.0.1"),
		ClientIP: netip.MustParseAddr("10.99.0.2"), ServerKey: serverKey, ClientKey: clientKey,
		Preshared: preshared.Private,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server, []byte(server.ClientConfig(netip.MustParseAddr("127.0.0.1")))
}

// TestDiagnosticsOverRealWireGuard runs the production sidecar against a real
// WireGuard peer: handshake, encryption and both directions of TCP, UDP and
// DNS cross an actual tunnel, not a mocked proxy.
func TestDiagnosticsOverRealWireGuard(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	_, config := startTestPeer(t)
	report := runDiagnostics(context.Background(), diagnosticOptions{
		config: config, server: netip.MustParseAddr("10.99.0.1"), forwardedPort: 51413,
		throughputMB: 16, concurrency: 24,
		apiAddress: freeLoopbackAddress(t), proxyAddress: freeLoopbackAddress(t),
	})
	for _, result := range report.Results {
		t.Logf("%-55s ok=%-5v %6d ms %s %.1f %s", result.Name, result.OK, result.DurationMS, result.Detail, result.Value, result.Unit)
	}
	if !report.Passed || len(report.Results) < 14 {
		t.Fatalf("diagnostics failed (%d results)", len(report.Results))
	}
	t.Logf("heap %.1f MiB, sys %.1f MiB, peak sys %.1f MiB", report.HeapInuseMB, report.SysMB, report.PeakSysMB)
}

func TestIPv4TunnelTrafficWithSilentAAAADNS(t *testing.T) {
	server, config := startTestPeer(t)
	server.DropAAAA()
	config = bytes.Replace(config, []byte("Address = 10.99.0.2/32"), []byte("Address = 10.99.0.2/32, fd00::2/128"), 1)
	config = bytes.Replace(config, []byte("AllowedIPs = 0.0.0.0/0"), []byte("AllowedIPs = 0.0.0.0/0, ::/0"), 1)
	defer clear(config)
	active := &tunnel{}
	if err := active.replace(config); err != nil {
		t.Fatal(err)
	}
	defer active.clear()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	upstream, err := active.dial(ctx, net.JoinHostPort("catalog.example", strconv.Itoa(wgtest.PortEcho)))
	if err != nil {
		t.Fatalf("IPv4 dial with working A records: %v", err)
	}
	upstream.Close()
	if _, err := active.resolveIPv4(ctx, "tracker.example"); err != nil {
		t.Fatalf("IPv4 resolve with working A records: %v", err)
	}
	if err := defaultProbe(ctx, active.network()); err != nil {
		t.Fatalf("IPv4 health probe with working A records: %v", err)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("IPv4 tunnel traffic waited for unanswered AAAA records: %v", err)
	}
}

func TestTunnelDNSFallsBackWithinDeadline(t *testing.T) {
	_, config := startTestPeer(t)
	defer clear(config)
	originalDNS := []byte("DNS = 10.99.0.1")
	if !bytes.Contains(config, originalDNS) {
		t.Fatal("unexpected test peer DNS configuration")
	}
	withBackup := bytes.Replace(config, originalDNS, []byte("DNS = 10.99.0.98, 10.99.0.99, 10.99.0.1"), 1)
	defer clear(withBackup)

	active := &tunnel{}
	if err := active.replace(withBackup); err != nil {
		t.Fatal(err)
	}
	defer active.clear()

	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	if err := defaultProbe(ctx, active.network()); err != nil {
		t.Fatalf("tunnel health probe did not reach the backup DNS server within its deadline: %v", err)
	}

	instance, err := startSidecar(active, testSettings(t), freeLoopbackAddress(t), freeLoopbackAddress(t))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.shutdown()
	client := socksClient{proxy: instance.api.proxyListen, token: testToken}
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancelDial()
	upstream, err := client.connectHost(dialCtx, "catalog.example", wgtest.PortEcho)
	if err != nil {
		t.Fatalf("SOCKS connect did not reach the catalog host through backup DNS: %v", err)
	}
	upstream.Close()
}

func TestUDPAssociationRejectsUnforwardedBindPort(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	_, config := startTestPeer(t)
	active := &tunnel{}
	if err := active.replace(config); err != nil {
		t.Fatal(err)
	}
	settings := testSettings(t)
	settings.forwardedPort = 40000
	instance, err := startSidecar(active, settings, freeLoopbackAddress(t), freeLoopbackAddress(t))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.shutdown()
	client := socksClient{proxy: instance.api.proxyListen, token: testToken}
	if _, err := client.associate(context.Background(), netip.MustParseAddrPort("0.0.0.0:40001")); err == nil {
		t.Fatal("UDP association bound a port that is not the forwarded port")
	}
	association, err := client.associate(context.Background(), netip.MustParseAddrPort("0.0.0.0:40000"))
	if err != nil {
		t.Fatal(err)
	}
	// Only one association may own the forwarded port.
	if _, err := client.associate(context.Background(), netip.MustParseAddrPort("0.0.0.0:40000")); err == nil {
		t.Fatal("forwarded UDP port bound twice")
	}
	association.Close()
}

func TestSidecarRefusesStartWithoutValidInputs(t *testing.T) {
	if _, err := startSidecar(&tunnel{}, testSettings(t), "0.0.0.0:0", "127.0.0.1:0"); err == nil ||
		!strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback API accepted: %v", err)
	}
	if _, err := loadSettings(t.TempDir() + "/missing"); err == nil {
		t.Fatal("missing settings accepted")
	}
}

func TestNativeTransportOverWireGuard(t *testing.T) {
	runNativeWireGuard(t, true)
}

func TestNativeTorrentOutgoingOnly(t *testing.T) {
	runNativeWireGuard(t, false)
}

func runNativeWireGuard(t *testing.T, forwarding bool) {
	t.Helper()
	binary := os.Getenv("STREMIO_NATIVE_WG_TEST")
	if binary == "" || testing.Short() {
		t.Skip("run tests/run_net_transport_tests.py --wireguard")
	}
	server, config := startTestPeer(t)
	splitRoutes := bytes.Replace(config, []byte("AllowedIPs = 0.0.0.0/0"),
		[]byte("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1"), 1)
	clear(config)
	defer clear(splitRoutes)
	active := &tunnel{}
	if err := active.replace(splitRoutes); err != nil {
		t.Fatal(err)
	}
	defer active.clear()
	directory := t.TempDir()
	settingsData := []byte("token=" + testToken + "\nforwarded_port=0\n")
	if forwarding {
		settingsData = []byte("token=" + testToken + "\nforwarded_port=51413\ntunnel_tcp_port=51414\ntunnel_udp_port=51415\n")
	}
	if err := os.WriteFile(filepath.Join(directory, "wg-sidecar.conf"), settingsData, 0o600); err != nil {
		t.Fatal(err)
	}
	// The supervisor validates the installed configuration before it trusts a sidecar.
	if err := os.WriteFile(filepath.Join(directory, "wg.conf"), splitRoutes, 0o600); err != nil {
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
	const torrentPort = 51417
	seeder, err := server.ListenTCP(torrentPort)
	if err != nil {
		t.Fatal(err)
	}
	defer seeder.Close()
	seederResult := make(chan error, 1)
	go func() {
		connection, err := seeder.Accept()
		if err == nil {
			defer connection.Close()
			err = serveNativeTorrent(connection)
			if err == nil {
				err = os.WriteFile(filepath.Join(directory, "torrent-uploaded"), nil, 0o600)
			}
		}
		seederResult <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, directory)
	command.Env = append(os.Environ(), "STREMIO_TEST_SEEDER_PORT="+strconv.Itoa(torrentPort))
	if !forwarding {
		command.Env = append(command.Env, "STREMIO_TEST_OUTGOING_ONLY=1")
	}
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("native transport: %v\n%s", err, out)
	}
	if err := <-seederResult; err != nil {
		t.Fatalf("torrent peer: %v", err)
	}
}

func serveNativeTorrent(connection net.Conn) error {
	connection.SetDeadline(time.Now().Add(15 * time.Second))
	handshake := make([]byte, 68)
	if _, err := io.ReadFull(connection, handshake); err != nil {
		return err
	}
	if string(handshake[:20]) != "\x13BitTorrent protocol" {
		return errors.New("invalid torrent handshake")
	}
	clear(handshake[20:28])
	copy(handshake[48:], bytes.Repeat([]byte{'P'}, 20))
	handshake = append(handshake, "\x00\x00\x00\x02\x05\x80\x00\x00\x00\x01\x01"...)
	if _, err := connection.Write(handshake); err != nil {
		return err
	}
	block := bytes.Repeat([]byte{'V'}, 16<<10)
	read := func() ([]byte, error) {
		var size [4]byte
		if _, err := io.ReadFull(connection, size[:]); err != nil {
			return nil, err
		}
		length := binary.BigEndian.Uint32(size[:])
		if length > uint32(len(block)+9) {
			return nil, errors.New("torrent message exceeds fixture limit")
		}
		payload := make([]byte, length)
		_, err := io.ReadFull(connection, payload)
		return payload, err
	}
	for {
		message, err := read()
		if err != nil {
			return err
		}
		if len(message) != 13 || message[0] != 6 {
			continue
		}
		length := binary.BigEndian.Uint32(message[9:])
		if !bytes.Equal(message[1:9], make([]byte, 8)) || length != uint32(len(block)) {
			return errors.New("unexpected torrent piece request")
		}
		response := binary.BigEndian.AppendUint32(nil, length+9)
		response = append(response, 7)
		response = append(response, message[1:9]...)
		response = append(response, block...)
		if _, err := connection.Write(response); err != nil {
			return err
		}
		break
	}
	for {
		message, err := read()
		if err != nil {
			return err
		}
		if len(message) == 5 && message[0] == 4 {
			break // the downloader verified the piece
		}
	}
	if _, err := connection.Write([]byte("\x00\x00\x00\x01\x02")); err != nil {
		return err
	}
	for {
		message, err := read()
		if err != nil {
			return err
		}
		if len(message) == 1 && message[0] == 1 {
			break
		}
	}
	request := binary.BigEndian.AppendUint32(nil, 13)
	request = append(request, 6)
	request = append(request, make([]byte, 8)...)
	request = binary.BigEndian.AppendUint32(request, uint32(len(block)))
	if _, err := connection.Write(request); err != nil {
		return err
	}
	for {
		message, err := read()
		if err != nil {
			return err
		}
		if len(message) == len(block)+9 && message[0] == 7 && bytes.Equal(message[1:9], make([]byte, 8)) &&
			bytes.Equal(message[9:], block) {
			return nil
		}
	}
}
