package main

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func syntheticConfig(allowedIPs string) []byte {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return []byte(fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n[Peer]\nPublicKey = %s\nEndpoint = vpn.example.invalid:51820\nAllowedIPs = %s\n",
		key, key, allowedIPs,
	))
}

func TestParseConfigAndDefaultRoute(t *testing.T) {
	config, err := parseConfig(syntheticConfig("0.0.0.0/0, ::/0"))
	if err != nil {
		t.Fatalf("parseConfig() error: %v", err)
	}
	defer config.clearSecrets()
	if !routesProxyTraffic(config) {
		t.Fatal("expected IPv4 default route to enable proxy traffic")
	}
	if config.mtu != 1420 || len(config.dns) != 1 {
		t.Fatalf("unexpected parsed config defaults: MTU %d, DNS entries %d", config.mtu, len(config.dns))
	}
}

func TestParseConfigRejectsUnsupportedSettingWithoutEchoingInput(t *testing.T) {
	input := strings.Replace(string(syntheticConfig("0.0.0.0/0")), "[Peer]", "UnknownSecretSetting = not-a-secret\n[Peer]", 1)
	_, err := parseConfig([]byte(input))
	if err == nil {
		t.Fatal("expected unsupported setting to be rejected")
	}
	if strings.Contains(err.Error(), "not-a-secret") {
		t.Fatalf("parser error exposed input: %v", err)
	}
}

func TestRoutesRequireDefaultRoute(t *testing.T) {
	config, err := parseConfig(syntheticConfig("10.0.0.0/8"))
	if err != nil {
		t.Fatalf("parseConfig() error: %v", err)
	}
	defer config.clearSecrets()
	if routesProxyTraffic(config) {
		t.Fatal("expected a limited route not to enable proxy traffic")
	}
}

func TestIPv6DefaultRouteIsRejected(t *testing.T) {
	config, err := parseConfig(syntheticConfig("::/0"))
	if err != nil {
		t.Fatalf("parseConfig() error: %v", err)
	}
	defer config.clearSecrets()
	if routesProxyTraffic(config) {
		t.Fatal("expected IPv6-only default route to be rejected")
	}
}

func TestSplitTunnelHasExactError(t *testing.T) {
	err := (&tunnel{}).replace(syntheticConfig("10.0.0.0/8"))
	if err == nil || err.Error() != "split-tunnel configs unsupported" {
		t.Fatalf("replace error = %v, want exact split-tunnel rejection", err)
	}
}

func TestTunnelRequiresIPv4AddressAndDNS(t *testing.T) {
	input := strings.ReplaceAll(string(syntheticConfig("0.0.0.0/0")),
		"Address = 10.0.0.2/32\nDNS = 10.0.0.1",
		"Address = fd00::2/128\nDNS = fd00::1")
	err := (&tunnel{}).replace([]byte(input))
	if err == nil || err.Error() != "IPv4 address and DNS required" {
		t.Fatalf("replace error = %v, want IPv4 address and DNS rejection", err)
	}
}

func TestCloseWithTimeout(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	err := closeWithTimeout(func() {
		close(started)
		<-release
		close(done)
	}, 10*time.Millisecond)
	<-started
	if err == nil {
		t.Fatal("expected close timeout")
	}
	close(release)
	<-done
}

func TestHandshakeFreshnessThreshold(t *testing.T) {
	now := time.Now()
	if !needsHandshakeProbe(time.Time{}, now) {
		t.Fatal("missing handshake must trigger tunneled traffic")
	}
	if needsHandshakeProbe(now.Add(-handshakeProbeAge+time.Second), now) {
		t.Fatal("recent handshake should not trigger a probe")
	}
	if !needsHandshakeProbe(now.Add(-handshakeProbeAge), now) {
		t.Fatal("idle tunnel should be probed before the freshness threshold")
	}
	if !needsHandshakeProbe(now.Add(-handshakeFreshness-time.Second), now) {
		t.Fatal("stale handshake must trigger tunneled traffic")
	}
	if got := handshakeAgeSeconds(now.Add(-180*time.Second-time.Millisecond), now); got != 181 {
		t.Fatalf("handshake age = %d, want ceiling of elapsed seconds", got)
	}
}
