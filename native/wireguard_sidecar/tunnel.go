package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/netstack"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

const (
	handshakeFreshness = 180 * time.Second
	handshakeProbeAge  = 120 * time.Second
	handshakeCheckRate = 10 * time.Second
	dataplaneFreshness = 90 * time.Second
	dataplaneProbeRate = 30 * time.Second
	dnsLookupTimeout   = 5 * time.Second
	bootstrapDNSName   = "example.com"
)

// tunnel owns the only userspace network stack. Every application socket the
// sidecar opens on behalf of the app terminates in t.net; the only physical
// sockets are the WireGuard bind's encrypted UDP transport.
type tunnel struct {
	mu          sync.RWMutex
	device      *device.Device
	net         *netstack.Net
	inboundIP   netip.Addr
	ctx         context.Context
	cancel      context.CancelFunc
	generation  atomic.Uint64
	dataplaneAt atomic.Int64
	connections atomic.Int64
	accepted    atomic.Uint64
	rejected    atomic.Uint64
	connected   atomic.Uint64
	dialFailed  atomic.Uint64
	bytesSent   atomic.Uint64
	bytesRecv   atomic.Uint64
	udpIn       atomic.Uint64
	udpOut      atomic.Uint64
	inboundTCP  atomic.Uint64
	inboundUDP  atomic.Uint64
	// newBind is replaced in tests; production uses the default UDP bind.
	newBind func() conn.Bind
	// probe is replaced in tests that have no DNS server inside the tunnel.
	probe func(context.Context, *netstack.Net) error
}

type healthStatus struct {
	Service        string `json:"service"`
	Version        string `json:"version"`
	Protocol       int    `json:"protocol"`
	Instance       string `json:"instance"`
	Generation     uint64 `json:"generation"`
	Tunnel         string `json:"tunnel"`
	HandshakeAgeS  int64  `json:"handshake_age_s"`
	DataplaneAgeS  int64  `json:"dataplane_age_s"`
	Connections    int64  `json:"connections"`
	ProxyListen    string `json:"proxy_listen"`
	InboundPort    uint16 `json:"inbound_port"`
	TunnelTCPPort  uint16 `json:"tunnel_tcp_port"`
	TunnelUDPPort  uint16 `json:"tunnel_udp_port"`
	InboundAddress string `json:"inbound_address,omitempty"`
}

type proxyStats struct {
	ConnectionsActive   int64  `json:"connections_active"`
	ConnectionsTotal    uint64 `json:"connections_total"`
	ConnectionsRejected uint64 `json:"connections_rejected"`
	ConnectSuccesses    uint64 `json:"connect_successes"`
	DialFailures        uint64 `json:"dial_failures"`
	BytesIn             uint64 `json:"bytes_in"`
	BytesOut            uint64 `json:"bytes_out"`
	UDPDatagramsIn      uint64 `json:"udp_datagrams_in"`
	UDPDatagramsOut     uint64 `json:"udp_datagrams_out"`
	InboundTCP          uint64 `json:"inbound_tcp"`
	InboundUDP          uint64 `json:"inbound_udp"`
}

func (t *tunnel) stats() proxyStats {
	return proxyStats{
		ConnectionsActive:   t.connections.Load(),
		ConnectionsTotal:    t.accepted.Load(),
		ConnectionsRejected: t.rejected.Load(),
		ConnectSuccesses:    t.connected.Load(),
		DialFailures:        t.dialFailed.Load(),
		BytesIn:             t.bytesSent.Load(),
		BytesOut:            t.bytesRecv.Load(),
		UDPDatagramsIn:      t.udpIn.Load(),
		UDPDatagramsOut:     t.udpOut.Load(),
		InboundTCP:          t.inboundTCP.Load(),
		InboundUDP:          t.inboundUDP.Load(),
	}
}

func (t *tunnel) status() healthStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var lastHandshake time.Time
	if t.device != nil {
		lastHandshake = readLastHandshake(t.device)
	}
	status := healthStatusAt(t.device != nil, lastHandshake, time.Now(), t.connections.Load())
	status.Generation = t.generation.Load()
	status.DataplaneAgeS = -1
	if at := t.dataplaneAt.Load(); at != 0 && t.device != nil {
		status.DataplaneAgeS = handshakeAgeSeconds(time.Unix(0, at), time.Now())
	}
	if t.inboundIP.IsValid() {
		status.InboundAddress = t.inboundIP.String()
	}
	return status
}

func healthStatusAt(configured bool, lastHandshake, now time.Time, connections int64) healthStatus {
	ageSeconds := handshakeAgeSeconds(lastHandshake, now)
	tunnelState := "down"
	if configured && ageSeconds >= 0 && ageSeconds <= int64(handshakeFreshness/time.Second) {
		tunnelState = "up"
	}
	return healthStatus{
		Service: sidecarService, Version: sidecarVersion, Protocol: sidecarProtocol,
		Tunnel: tunnelState, HandshakeAgeS: ageSeconds, DataplaneAgeS: -1, Connections: connections,
	}
}

func (t *tunnel) replace(input []byte) error {
	config, err := parseConfig(input)
	if err != nil {
		return errors.New("invalid WireGuard configuration")
	}
	defer config.clearSecrets()
	if err := validateRouting(config); err != nil {
		return err
	}

	addresses := make([]netip.Addr, 0, len(config.addresses))
	for _, prefix := range config.addresses {
		addresses = append(addresses, prefix.Addr())
	}
	stage("creating userspace network stack")
	tunDevice, tunnelNet, err := netstack.CreateNetTUN(addresses, config.dns, config.mtu)
	if err != nil {
		return errors.New("could not create userspace network stack")
	}
	stage("creating WireGuard device")
	newBind := t.newBind
	if newBind == nil {
		newBind = conn.NewDefaultBind
	}
	wg := device.NewDevice(tunDevice, newBind(), device.NewLogger(device.LogLevelSilent, ""))
	uapi := config.uapi()
	stage("configuring WireGuard device")
	err = wg.IpcSetOperation(bytes.NewReader(uapi))
	clear(uapi)
	config.clearSecrets()
	if err != nil {
		_ = closeWithTimeout(wg.Close, shutdownTimeout)
		return errors.New("WireGuard rejected the configuration")
	}
	stage("starting WireGuard device")
	if err := wg.Up(); err != nil {
		_ = closeWithTimeout(wg.Close, shutdownTimeout)
		return errors.New("could not start the userspace WireGuard device")
	}
	stage("WireGuard device started")

	ctx, cancel := context.WithCancel(context.Background())
	t.mu.Lock()
	oldDevice := t.device
	oldCancel := t.cancel
	t.device = wg
	t.net = tunnelNet
	t.inboundIP = netip.Addr{}
	for _, address := range addresses {
		if address.Is4() {
			t.inboundIP = address
			break
		}
	}
	t.ctx = ctx
	t.cancel = cancel
	t.dataplaneAt.Store(0)
	t.generation.Add(1)
	t.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if oldDevice != nil {
		_ = closeWithTimeout(oldDevice.Close, shutdownTimeout)
	}
	go t.maintain(ctx, wg, tunnelNet)
	return nil
}

func (t *tunnel) clear() {
	t.mu.Lock()
	oldDevice := t.device
	oldCancel := t.cancel
	t.device = nil
	t.net = nil
	t.inboundIP = netip.Addr{}
	t.ctx = nil
	t.cancel = nil
	t.dataplaneAt.Store(0)
	t.generation.Add(1)
	t.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if oldDevice != nil {
		if err := closeWithTimeout(oldDevice.Close, shutdownTimeout); err != nil {
			stage("WireGuard device shutdown timed out")
		}
	}
}

// current returns the stack and the context that ends when it is replaced.
func (t *tunnel) current() (*netstack.Net, context.Context, netip.Addr) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.net, t.ctx, t.inboundIP
}

func (t *tunnel) network() *netstack.Net {
	network, _, _ := t.current()
	return network
}

// bound derives a context that also ends when the current tunnel is replaced.
func (t *tunnel) bound(ctx context.Context) (*netstack.Net, context.Context, context.CancelFunc, error) {
	network, tunnelCtx, _ := t.current()
	if network == nil || tunnelCtx == nil {
		return nil, nil, nil, errors.New("VPN is not configured")
	}
	derived, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(tunnelCtx, cancel)
	return network, derived, func() { stop(); cancel() }, nil
}

// errTunnelDNS reports that tunnel DNS gave no usable IPv4 address.
var errTunnelDNS = errors.New("tunneled IPv4 DNS lookup failed")

func (t *tunnel) dial(ctx context.Context, address string) (net.Conn, error) {
	tunnelNet, dialCtx, cancel, err := t.bound(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, errors.New("invalid IPv4 destination")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid IPv4 destination")
	}
	var candidates []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !ip.Is4() {
			return nil, errors.New("IPv6 destinations unsupported")
		}
		if !safeDestination(ip) {
			return nil, errors.New("unsafe destination")
		}
		candidates = append(candidates, ip)
	} else {
		if !validDomainName(host) {
			return nil, errors.New("invalid domain")
		}
		// Leave part of the client's connect window for TCP and TLS.
		dnsCtx, cancelDNS := context.WithTimeout(dialCtx, dnsLookupTimeout)
		addresses, lookupErr := tunnelNet.LookupContextIPv4(dnsCtx, host)
		cancelDNS()
		if lookupErr != nil {
			return nil, errTunnelDNS
		}
		if candidates = ipv4Candidates(addresses); len(candidates) == 0 {
			return nil, errTunnelDNS
		}
	}
	for _, ip := range candidates {
		upstream, err := tunnelNet.DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(ip, uint16(port)))
		if err == nil {
			return upstream, nil
		}
		if dialCtx.Err() != nil {
			break
		}
	}
	return nil, errors.New("tunneled IPv4 connection failed")
}

func (t *tunnel) resolveIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	tunnelNet, resolveCtx, cancel, err := t.bound(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	addresses, err := tunnelNet.LookupContextIPv4(resolveCtx, host)
	if err != nil {
		return nil, err
	}
	var filtered []netip.Addr
	for _, address := range ipv4Candidates(addresses) {
		if safeDestination(address) {
			filtered = append(filtered, address)
		}
	}
	if len(filtered) == 0 {
		return nil, errors.New("tunneled DNS returned no usable IPv4 address")
	}
	return filtered, nil
}

func ipv4Candidates(addresses []string) []netip.Addr {
	var candidates []netip.Addr
	for _, address := range addresses {
		ip, err := netip.ParseAddr(address)
		if err == nil && ip.Is4() {
			candidates = append(candidates, ip)
		}
	}
	return candidates
}

// safeDestination rejects addresses that would not leave through the tunnel
// as ordinary unicast traffic.
func safeDestination(address netip.Addr) bool {
	return address.Is4() && !address.IsUnspecified() && !address.IsMulticast() &&
		!address.IsLoopback() && address != netip.MustParseAddr("255.255.255.255")
}

func readLastHandshake(wg *device.Device) time.Time {
	stats := &handshakeStatsWriter{}
	if err := wg.IpcGetOperation(stats); err != nil {
		return time.Time{}
	}
	if stats.seconds == 0 && stats.nanoseconds == 0 {
		return time.Time{}
	}
	return time.Unix(stats.seconds, stats.nanoseconds)
}

type handshakeStatsWriter struct {
	seconds     int64
	nanoseconds int64
}

func (writer *handshakeStatsWriter) Write(data []byte) (int, error) {
	size := len(data)
	buffer := data
	for len(data) > 0 {
		lineEnd := bytes.IndexByte(data, '\n')
		line := data
		if lineEnd >= 0 {
			line = data[:lineEnd]
			data = data[lineEnd+1:]
		} else {
			data = nil
		}
		key, value, ok := bytes.Cut(line, []byte("="))
		if !ok {
			continue
		}
		switch string(key) {
		case "last_handshake_time_sec":
			writer.seconds, _ = strconv.ParseInt(string(value), 10, 64)
		case "last_handshake_time_nsec":
			writer.nanoseconds, _ = strconv.ParseInt(string(value), 10, 64)
		}
	}
	// The UAPI dump contains key material; wipe it once parsed.
	clear(buffer[:cap(buffer)])
	return size, nil
}

func defaultProbe(ctx context.Context, tunnelNet *netstack.Net) error {
	_, err := tunnelNet.LookupContextIPv4(ctx, bootstrapDNSName)
	return err
}

// maintain keeps the handshake fresh and proves the data plane: a DNS answer
// can only arrive after packets crossed the tunnel in both directions.
func (t *tunnel) maintain(ctx context.Context, wg *device.Device, tunnelNet *netstack.Net) {
	probe := t.probe
	if probe == nil {
		probe = defaultProbe
	}
	ticker := time.NewTicker(handshakeCheckRate)
	defer ticker.Stop()
	var lastProbe time.Time
	for {
		now := time.Now()
		dataplaneStale := now.Sub(time.Unix(0, t.dataplaneAt.Load())) >= dataplaneProbeRate
		if (dataplaneStale && now.Sub(lastProbe) >= handshakeCheckRate) ||
			needsHandshakeProbe(readLastHandshake(wg), now) {
			lastProbe = now
			probeCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
			err := probe(probeCtx, tunnelNet)
			cancel()
			if err == nil && ctx.Err() == nil {
				t.dataplaneAt.Store(time.Now().UnixNano())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func handshakeAgeSeconds(lastHandshake, now time.Time) int64 {
	if lastHandshake.IsZero() {
		return -1
	}
	age := now.Sub(lastHandshake)
	if age < 0 {
		return -1
	}
	seconds := int64(age / time.Second)
	if age%time.Second != 0 {
		seconds++
	}
	return seconds
}

func needsHandshakeProbe(lastHandshake, now time.Time) bool {
	if lastHandshake.IsZero() {
		return true
	}
	age := now.Sub(lastHandshake)
	return age < 0 || age >= handshakeProbeAge
}

func closeWithTimeout(closeDevice func(), timeout time.Duration) error {
	done := make(chan struct{})
	go func() {
		closeDevice()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return errors.New("WireGuard device shutdown timed out")
	}
}
