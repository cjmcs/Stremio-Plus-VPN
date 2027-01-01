package main

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

const (
	sidecarService         = "stremio-wireguard-sidecar"
	sidecarVersion         = "2.0.0"
	sidecarProtocol        = 2
	socksUsername          = "stremio"
	defaultSettingsPath    = "/data/Stremio/wg-sidecar.conf"
	defaultMaxConnections  = 512
	defaultMaxAssociations = 64
	defaultMaxInbound      = 128
	minimumTokenBytes      = 16
)

// sidecarSettings is written by the app, never by the user. It carries the
// shared secret for the loopback endpoints and the resource limits.
type sidecarSettings struct {
	token           []byte
	forwardedPort   uint16
	tunnelTCPPort   *uint16
	tunnelUDPPort   *uint16
	maxConnections  int
	maxAssociations int
	maxInbound      int
}

func defaultSidecarSettings() sidecarSettings {
	return sidecarSettings{
		maxConnections:  defaultMaxConnections,
		maxAssociations: defaultMaxAssociations,
		maxInbound:      defaultMaxInbound,
	}
}

func parseSidecarSettings(input []byte) (sidecarSettings, error) {
	settings := defaultSidecarSettings()
	scanner := bufio.NewScanner(bytes.NewReader(input))
	scanner.Buffer(make([]byte, 256), 4096)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			return sidecarSettings{}, errors.New("malformed sidecar setting")
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "token":
			token, err := hex.DecodeString(value)
			if err != nil || len(token) < minimumTokenBytes || len(token) > 64 {
				return sidecarSettings{}, errors.New("sidecar token must be 32 to 128 hex digits")
			}
			settings.token = token
		case "forwarded_port", "tunnel_tcp_port", "tunnel_udp_port":
			port, err := strconv.Atoi(value)
			if err != nil || port < 0 || port > 65535 {
				return sidecarSettings{}, errors.New("invalid forwarded port")
			}
			value := uint16(port)
			switch key {
			case "forwarded_port":
				settings.forwardedPort = value
			case "tunnel_tcp_port":
				settings.tunnelTCPPort = &value
			case "tunnel_udp_port":
				settings.tunnelUDPPort = &value
			}
		case "max_connections":
			if err := boundedSetting(value, 16, 4096, &settings.maxConnections); err != nil {
				return sidecarSettings{}, err
			}
		case "max_udp_associations":
			if err := boundedSetting(value, 4, 512, &settings.maxAssociations); err != nil {
				return sidecarSettings{}, err
			}
		case "max_inbound":
			if err := boundedSetting(value, 1, 1024, &settings.maxInbound); err != nil {
				return sidecarSettings{}, err
			}
		default:
			return sidecarSettings{}, errors.New("unsupported sidecar setting")
		}
	}
	if scanner.Err() != nil {
		return sidecarSettings{}, errors.New("sidecar settings exceed input limit")
	}
	if len(settings.token) == 0 {
		return sidecarSettings{}, errors.New("sidecar settings must contain a token")
	}
	if (settings.forwardedPort == 0) != (settings.tcpPort() == 0) {
		return sidecarSettings{}, errors.New("public TCP port and tunnel TCP port must both be enabled or disabled")
	}
	return settings, nil
}

func (settings sidecarSettings) tcpPort() uint16 {
	if settings.tunnelTCPPort != nil {
		return *settings.tunnelTCPPort
	}
	return settings.forwardedPort
}

func (settings sidecarSettings) udpPort() uint16 {
	if settings.tunnelUDPPort != nil {
		return *settings.tunnelUDPPort
	}
	return settings.forwardedPort
}

func boundedSetting(value string, minimum, maximum int, output *int) error {
	number, err := strconv.Atoi(value)
	if err != nil || number < minimum || number > maximum {
		return errors.New("sidecar limit outside supported range")
	}
	*output = number
	return nil
}

func (settings sidecarSettings) tokenMatches(candidate []byte) bool {
	expected := []byte(hex.EncodeToString(settings.token))
	return len(settings.token) > 0 && subtle.ConstantTimeCompare(expected, candidate) == 1
}

func (settings sidecarSettings) authorized(r *http.Request) bool {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	return settings.tokenMatches([]byte(header[len(prefix):]))
}
