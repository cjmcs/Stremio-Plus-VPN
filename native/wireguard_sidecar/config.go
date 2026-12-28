package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// The existing probe is a main package, so its parser cannot be imported.
// These parser types and helpers mirror wireguard_probe/config.go without
// requiring a modification to that standalone executable.
type peerConfig struct {
	publicKey    [32]byte
	presharedKey [32]byte
	endpoint     string
	allowedIPs   []netip.Prefix
	keepalive    int
}

type tunnelConfig struct {
	addresses  []netip.Prefix
	dns        []netip.Addr
	mtu        int
	private    [32]byte
	peer       peerConfig
	privateSet bool
	publicSet  bool
	pskSet     bool
}

func parseConfig(input []byte) (result tunnelConfig, err error) {
	var config tunnelConfig
	defer func() {
		if err != nil {
			config.clearSecrets()
		}
	}()
	config.mtu = 1420
	section := ""
	peerSeen := false
	interfaceSeen := false
	scanner := bufio.NewScanner(bytes.NewReader(input))
	scanner.Buffer(make([]byte, 1024), 64*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section != "interface" && section != "peer" {
				return tunnelConfig{}, fmt.Errorf("line %d: unsupported section", lineNumber)
			}
			if section == "peer" {
				if peerSeen {
					return tunnelConfig{}, fmt.Errorf("line %d: exactly one Peer section is supported", lineNumber)
				}
				peerSeen = true
			} else {
				if interfaceSeen {
					return tunnelConfig{}, fmt.Errorf("line %d: exactly one Interface section is supported", lineNumber)
				}
				interfaceSeen = true
			}
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found || section == "" {
			return tunnelConfig{}, fmt.Errorf("line %d: malformed setting", lineNumber)
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		if value == "" {
			return tunnelConfig{}, fmt.Errorf("line %d: empty setting", lineNumber)
		}
		var settingErr error
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				config.private, settingErr = encodeKey(value)
				config.privateSet = settingErr == nil
			case "address":
				config.addresses, settingErr = parsePrefixes(value)
			case "dns":
				config.dns, settingErr = parseDNS(value)
			case "mtu":
				config.mtu, settingErr = strconv.Atoi(value)
				if settingErr == nil && (config.mtu < 576 || config.mtu > 9000) {
					settingErr = fmt.Errorf("MTU outside supported range")
				}
			case "listenport", "table", "saveconfig":
			default:
				return tunnelConfig{}, fmt.Errorf("line %d: unsupported Interface setting", lineNumber)
			}
		case "peer":
			switch key {
			case "publickey":
				config.peer.publicKey, settingErr = encodeKey(value)
				config.publicSet = settingErr == nil
			case "presharedkey":
				config.peer.presharedKey, settingErr = encodeKey(value)
				config.pskSet = settingErr == nil
			case "endpoint":
				var host, port string
				host, port, settingErr = net.SplitHostPort(value)
				if settingErr == nil {
					portNumber, portErr := strconv.Atoi(port)
					if host == "" || strings.ContainsAny(host, " \t\r\n") ||
						portErr != nil || portNumber < 1 || portNumber > 65535 {
						settingErr = fmt.Errorf("invalid endpoint")
					}
				}
				if settingErr == nil {
					config.peer.endpoint = value
				}
			case "allowedips":
				config.peer.allowedIPs, settingErr = parsePrefixes(value)
			case "persistentkeepalive":
				config.peer.keepalive, settingErr = strconv.Atoi(value)
				if settingErr == nil && (config.peer.keepalive < 0 || config.peer.keepalive > 65535) {
					settingErr = fmt.Errorf("keepalive outside supported range")
				}
			default:
				return tunnelConfig{}, fmt.Errorf("line %d: unsupported Peer setting", lineNumber)
			}
		}
		if settingErr != nil {
			return tunnelConfig{}, fmt.Errorf("line %d: invalid setting", lineNumber)
		}
	}
	if scanner.Err() != nil {
		return tunnelConfig{}, fmt.Errorf("configuration exceeds input limit")
	}
	if !config.privateSet || len(config.addresses) == 0 || !config.publicSet ||
		config.peer.endpoint == "" || len(config.peer.allowedIPs) == 0 {
		return tunnelConfig{}, fmt.Errorf("configuration is missing required Interface or Peer settings")
	}
	if len(config.dns) == 0 {
		return tunnelConfig{}, fmt.Errorf("configuration must include at least one numeric DNS server")
	}
	return config, nil
}

func encodeKey(value string) ([32]byte, error) {
	var key [32]byte
	decoded, err := base64.StdEncoding.Decode(key[:], []byte(value))
	if err != nil || decoded != len(key) {
		return [32]byte{}, fmt.Errorf("invalid key")
	}
	return key, nil
}

func parsePrefixes(value string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, field := range strings.Split(value, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(field))
		if err != nil {
			return nil, fmt.Errorf("invalid prefix")
		}
		prefixes = append(prefixes, prefix)
		if len(prefixes) > 64 {
			return nil, fmt.Errorf("too many prefixes")
		}
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("empty prefix list")
	}
	return prefixes, nil
}

func parseDNS(value string) ([]netip.Addr, error) {
	var addresses []netip.Addr
	for _, field := range strings.Split(value, ",") {
		address, err := netip.ParseAddr(strings.TrimSpace(field))
		if err != nil {
			return nil, fmt.Errorf("DNS entry must be an IP address")
		}
		addresses = append(addresses, address)
		if len(addresses) > 4 {
			return nil, fmt.Errorf("too many DNS servers")
		}
	}
	return addresses, nil
}

func (config *tunnelConfig) uapi() []byte {
	var out bytes.Buffer
	out.WriteString("private_key=")
	writeKey(&out, config.private)
	out.WriteString("\nreplace_peers=true\npublic_key=")
	writeKey(&out, config.peer.publicKey)
	out.WriteString("\n")
	if config.pskSet {
		out.WriteString("preshared_key=")
		writeKey(&out, config.peer.presharedKey)
		out.WriteString("\n")
	}
	out.WriteString("endpoint=")
	out.WriteString(config.peer.endpoint)
	out.WriteString("\nreplace_allowed_ips=true\n")
	for _, prefix := range config.peer.allowedIPs {
		out.WriteString("allowed_ip=")
		out.WriteString(prefix.String())
		out.WriteString("\n")
	}
	if config.peer.keepalive > 0 {
		out.WriteString("persistent_keepalive_interval=")
		out.WriteString(strconv.Itoa(config.peer.keepalive))
		out.WriteString("\n")
	}
	return out.Bytes()
}

func writeKey(out *bytes.Buffer, key [32]byte) {
	var encoded [64]byte
	hex.Encode(encoded[:], key[:])
	_, _ = out.Write(encoded[:])
	clear(encoded[:])
}

func (config *tunnelConfig) clearSecrets() {
	clear(config.private[:])
	clear(config.peer.presharedKey[:])
}
