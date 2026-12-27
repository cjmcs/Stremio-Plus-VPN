package main

import (
	"strings"
	"testing"
)

const testConfig = `[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Address = 10.1.0.2/16
DNS = 192.0.2.53, 203.0.113.53

[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
Endpoint = vpn.example.invalid:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`

func TestParseConfig(t *testing.T) {
	config, err := parseConfig([]byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}
	if config.private == ([32]byte{}) || config.peer.publicKey == ([32]byte{}) {
		t.Fatal("expected decoded keys")
	}
	if len(config.addresses) != 1 || config.addresses[0].String() != "10.1.0.2/16" {
		t.Fatalf("unexpected addresses: %v", config.addresses)
	}
	if len(config.dns) != 2 || config.dns[0].String() != "192.0.2.53" {
		t.Fatalf("unexpected DNS servers: %v", config.dns)
	}
	if config.peer.endpoint != "vpn.example.invalid:51820" ||
		config.peer.keepalive != 25 || len(config.peer.allowedIPs) != 1 {
		t.Fatalf("unexpected peer config: %+v", config.peer)
	}
}

func TestParseConfigRejectsUnsupportedAndInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		edit func(string) string
	}{
		{"missing-key", func(s string) string {
			return strings.Replace(s, "PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n", "", 1)
		}},
		{"short-key", func(s string) string {
			return strings.Replace(s, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "AQ==", 1)
		}},
		{"hostname-dns", func(s string) string { return strings.Replace(s, "192.0.2.53, 203.0.113.53", "dns.example", 1) }},
		{"unknown-field", func(s string) string { return strings.Replace(s, "DNS =", "SearchDomain =", 1) }},
		{"bad-endpoint", func(s string) string { return strings.Replace(s, "vpn.example.invalid:51820", "invalid", 1) }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseConfig([]byte(test.edit(testConfig))); err == nil {
				t.Fatal("expected invalid config to be rejected")
			}
		})
	}
}

func TestErrorDoesNotIncludeConfigValues(t *testing.T) {
	_, err := parseConfig([]byte("[Interface]\nPrivateKey = secret-value\n"))
	if err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("configuration value leaked through error: %v", err)
	}
}
