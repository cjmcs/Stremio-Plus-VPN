package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func syntheticConfig(allowedIPs string) []byte {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return []byte(fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.7:51820\nAllowedIPs = %s\n",
		key, key, allowedIPs,
	))
}

func TestParseConfigAndDefaultRoute(t *testing.T) {
	config, err := parseConfig(syntheticConfig("0.0.0.0/0, ::/0"))
	if err != nil {
		t.Fatalf("parseConfig() error: %v", err)
	}
	defer config.clearSecrets()
	if err := validateRouting(config); err != nil {
		t.Fatalf("full routes rejected: %v", err)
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

func TestAllowedIPsMustCoverEntireAddressFamily(t *testing.T) {
	for _, tc := range []struct {
		name, allowedIPs string
		valid            bool
	}{
		{"complete split IPv4", "0.0.0.0/1, 128.0.0.0/1", true},
		{"complete mixed lengths", "192.0.0.0/2, 10.0.0.0/1, 128.0.0.0/2", true},
		{"gap despite duplicates and overlap", "0.0.0.0/1, 10.0.0.0/1, 64.0.0.0/2, 128.0.0.0/2", false},
		{"IPv6 only", "::/0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := parseConfig(syntheticConfig(tc.allowedIPs))
			if err != nil {
				t.Fatal(err)
			}
			defer config.clearSecrets()
			if err := validateRouting(config); (err == nil) != tc.valid {
				t.Fatalf("validateRouting() = %v, want valid=%t", err, tc.valid)
			}
		})
	}
}

func TestSplitTunnelHasExactError(t *testing.T) {
	err := (&tunnel{}).replace(syntheticConfig("10.0.0.0/8"))
	if err == nil || err.Error() != "split-tunnel configs unsupported" {
		t.Fatalf("replace error = %v, want exact split-tunnel rejection", err)
	}
}

func TestHostnameEndpointIsRejected(t *testing.T) {
	input := strings.Replace(string(syntheticConfig("0.0.0.0/0")), "198.51.100.7:51820", "vpn.example.com:51820", 1)
	_, err := parseConfig([]byte(input))
	if err == nil || !strings.Contains(err.Error(), "numeric IP") {
		t.Fatalf("hostname endpoint error = %v", err)
	}
	for _, endpoint := range []string{"0.0.0.0:51820", "198.51.100.7:0", "224.0.0.1:51820"} {
		input = strings.Replace(string(syntheticConfig("0.0.0.0/0")), "198.51.100.7:51820", endpoint, 1)
		if _, err := parseConfig([]byte(input)); err == nil {
			t.Fatalf("endpoint %s accepted", endpoint)
		}
	}
}

func TestHostScriptsAreRejected(t *testing.T) {
	for _, setting := range []string{"PostUp = iptables -F", "PreDown = x", "FwMark = 1"} {
		input := strings.Replace(string(syntheticConfig("0.0.0.0/0")), "[Peer]", setting+"\n[Peer]", 1)
		if _, err := parseConfig([]byte(input)); err == nil {
			t.Fatalf("%s accepted", setting)
		}
	}
}

func TestIPv6RoutingMustBeComplete(t *testing.T) {
	dual := strings.Replace(string(syntheticConfig("0.0.0.0/0")), "Address = 10.0.0.2/32", "Address = 10.0.0.2/32, fd00::2/128", 1)
	config, err := parseConfig([]byte(dual))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRouting(config); err == nil || !strings.Contains(err.Error(), "full IPv6") {
		t.Fatalf("IPv6 address without IPv6 default route: %v", err)
	}
	config.clearSecrets()
	full := strings.Replace(dual, "AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0, ::/1, 8000::/1", 1)
	if config, err = parseConfig([]byte(full)); err != nil {
		t.Fatal(err)
	}
	if err := validateRouting(config); err != nil {
		t.Fatalf("full dual-stack routing rejected: %v", err)
	}
	config.clearSecrets()
	dns6 := strings.Replace(string(syntheticConfig("0.0.0.0/0")), "DNS = 10.0.0.1", "DNS = 10.0.0.1, fd00::1", 1)
	if config, err = parseConfig([]byte(dns6)); err != nil {
		t.Fatal(err)
	}
	if err := validateRouting(config); err == nil {
		t.Fatal("IPv6 DNS without IPv6 routing accepted")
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

// TestSharedConfigCorpus keeps the sidecar and the app's import check
// (src/vpn_config.cpp, tests/run_vpn_config_tests.py) in agreement.
func TestSharedConfigCorpus(t *testing.T) {
	directory := filepath.Join("..", "..", "tests", "fixtures", "wireguard")
	manifest, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		File  string `json:"file"`
		Valid bool   `json:"valid"`
	}
	if err := json.Unmarshal(manifest, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("manifest: %v", err)
	}
	for _, entry := range cases {
		input, err := os.ReadFile(filepath.Join(directory, entry.File))
		if err != nil {
			t.Fatal(err)
		}
		config, err := parseConfig(input)
		if err == nil {
			err = validateRouting(config)
		}
		if (err == nil) != entry.Valid {
			t.Errorf("%s: sidecar accepted=%v, corpus expects %v (%v)", entry.File, err == nil, entry.Valid, err)
		}
	}
}
