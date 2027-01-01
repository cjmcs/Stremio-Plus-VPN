package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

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
