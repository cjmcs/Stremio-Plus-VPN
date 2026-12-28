package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	defaultAPIAddress   = "127.0.0.1:9023"
	defaultProxyAddress = "127.0.0.1:9022"
	defaultConfigPath   = "/data/Stremio/wg.conf"
	maxConfigSize       = 64 * 1024
	maxProxyConnections = 64
	shutdownTimeout     = 5 * time.Second
	proxyIdleTimeout    = 2 * time.Minute
)

type tunnel struct {
	mu          sync.RWMutex
	device      *device.Device
	net         *netstack.Net
	cancel      context.CancelFunc
	connections atomic.Int64
	accepted    atomic.Uint64
	rejected    atomic.Uint64
	connected   atomic.Uint64
	dialFailed  atomic.Uint64
	bytesSent   atomic.Uint64
	bytesRecv   atomic.Uint64
}

type healthStatus struct {
	Tunnel        string `json:"tunnel"`
	HandshakeAgeS int64  `json:"handshake_age_s"`
	Connections   int64  `json:"connections"`
	ProxyListen   string `json:"proxy_listen"`
}

type proxyStats struct {
	ConnectionsActive   int64  `json:"connections_active"`
	ConnectionsTotal    uint64 `json:"connections_total"`
	ConnectionsRejected uint64 `json:"connections_rejected"`
	ConnectSuccesses    uint64 `json:"connect_successes"`
	DialFailures        uint64 `json:"dial_failures"`
	BytesIn             uint64 `json:"bytes_in"`
	BytesOut            uint64 `json:"bytes_out"`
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
	}
}

func (t *tunnel) status() healthStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var lastHandshake time.Time
	if t.device != nil {
		lastHandshake = readLastHandshake(t.device)
	}
	return healthStatusAt(t.device != nil, lastHandshake, time.Now(), t.connections.Load())
}

func healthStatusAt(configured bool, lastHandshake, now time.Time, connections int64) healthStatus {
	ageSeconds := handshakeAgeSeconds(lastHandshake, now)
	tunnelState := "down"
	if configured && ageSeconds >= 0 && ageSeconds <= int64(handshakeFreshness/time.Second) {
		tunnelState = "up"
	}
	return healthStatus{Tunnel: tunnelState, HandshakeAgeS: ageSeconds, Connections: connections}
}

func (t *tunnel) replace(input []byte) error {
	config, err := parseConfig(input)
	if err != nil {
		return errors.New("invalid WireGuard configuration")
	}
	defer config.clearSecrets()
	if !routesProxyTraffic(config) {
		return errors.New("split-tunnel configs unsupported")
	}
	if !hasIPv4Address(config) || !hasIPv4DNS(config) {
		return errors.New("IPv4 address and DNS required")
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
	stage("userspace network stack created")
	stage("creating WireGuard device")
	wg := device.NewDevice(tunDevice, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	uapi := config.uapi()
	stage("configuring WireGuard device")
	err = wg.IpcSetOperation(bytes.NewReader(uapi))
	clear(uapi)
	config.clearSecrets()
	if err != nil {
		_ = closeWithTimeout(wg.Close, shutdownTimeout)
		return errors.New("WireGuard rejected the configuration")
	}
	stage("WireGuard device configured")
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
	t.cancel = cancel
	t.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if oldDevice != nil {
		_ = closeWithTimeout(oldDevice.Close, shutdownTimeout)
	}
	go maintainHandshake(ctx, wg, tunnelNet)
	return nil
}

func (t *tunnel) clear() {
	t.mu.Lock()
	oldDevice := t.device
	oldCancel := t.cancel
	t.device = nil
	t.net = nil
	t.cancel = nil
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

func (t *tunnel) dial(ctx context.Context, address string) (net.Conn, error) {
	tunnelNet := t.network()
	if tunnelNet == nil {
		return nil, errors.New("VPN is not configured")
	}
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
		candidates = append(candidates, ip)
	} else {
		addresses, lookupErr := tunnelNet.LookupContextHost(ctx, host)
		if lookupErr != nil {
			return nil, errors.New("tunneled IPv4 DNS lookup failed")
		}
		candidates = ipv4Candidates(addresses)
	}
	for _, ip := range candidates {
		upstream, err := tunnelNet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, uint16(port)))
		if err == nil {
			return upstream, nil
		}
	}
	return nil, errors.New("tunneled IPv4 connection failed")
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

func (t *tunnel) network() *netstack.Net {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.net
}

const (
	handshakeFreshness = 180 * time.Second
	handshakeProbeAge  = 120 * time.Second
	handshakeCheckRate = 10 * time.Second
	bootstrapDNSName   = "example.com"
)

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
	clear(buffer[:cap(buffer)])
	return size, nil
}

func maintainHandshake(ctx context.Context, wg *device.Device, tunnelNet *netstack.Net) {
	ticker := time.NewTicker(handshakeCheckRate)
	defer ticker.Stop()
	for {
		if needsHandshakeProbe(readLastHandshake(wg), time.Now()) {
			lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, _ = tunnelNet.LookupContextHost(lookupCtx, bootstrapDNSName)
			cancel()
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

func relayTCPWithIdleTimeout(client, upstream net.Conn, clientReader io.Reader, idleTimeout time.Duration) {
	relayTCPWithStats(client, upstream, clientReader, idleTimeout, nil)
}

func relayTCPWithStats(client, upstream net.Conn, clientReader io.Reader, idleTimeout time.Duration, stats *tunnel) {
	var deadlinesMu sync.Mutex
	setDeadlines := func() {
		deadlinesMu.Lock()
		defer deadlinesMu.Unlock()
		deadline := time.Now().Add(idleTimeout)
		_ = client.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	}
	setDeadlines()
	done := make(chan error, 2)
	copyDirection := func(destination net.Conn, source io.Reader, counter *atomic.Uint64) {
		_, err := io.Copy(activityWriter{destination: destination, refresh: setDeadlines, counter: counter}, source)
		if err == nil {
			if halfCloser, ok := destination.(interface{ CloseWrite() error }); ok {
				err = halfCloser.CloseWrite()
			} else {
				err = destination.Close()
			}
		}
		done <- err
	}
	var sent, received *atomic.Uint64
	if stats != nil {
		sent, received = &stats.bytesSent, &stats.bytesRecv
	}
	go copyDirection(upstream, clientReader, sent)
	go copyDirection(client, upstream, received)
	if err := <-done; err != nil {
		_ = client.Close()
		_ = upstream.Close()
	}
	<-done
	_ = client.Close()
	_ = upstream.Close()
}

type activityWriter struct {
	destination net.Conn
	refresh     func()
	counter     *atomic.Uint64
}

func (writer activityWriter) Write(data []byte) (int, error) {
	writer.refresh()
	n, err := writer.destination.Write(data)
	if writer.counter != nil {
		writer.counter.Add(uint64(n))
	}
	return n, err
}

type api struct {
	tunnel      *tunnel
	stop        chan struct{}
	once        sync.Once
	proxyListen string
}

func (a *api) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/health" && r.Method == http.MethodGet:
		status := a.tunnel.status()
		status.ProxyListen = a.proxyListen
		writeJSON(w, http.StatusOK, status)
	case r.URL.Path == "/stats" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, a.tunnel.stats())
	case r.URL.Path == "/stats":
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	case r.URL.Path == "/stop" && r.Method == http.MethodPost:
		w.WriteHeader(http.StatusNoContent)
		a.once.Do(func() { close(a.stop) })
	case r.URL.Path == "/stop":
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func routesProxyTraffic(config tunnelConfig) bool {
	for _, prefix := range config.peer.allowedIPs {
		if prefix.Addr().Is4() && prefix.Bits() == 0 {
			return true
		}
	}
	return false
}

func hasIPv4Address(config tunnelConfig) bool {
	for _, address := range config.addresses {
		if address.Addr().Is4() {
			return true
		}
	}
	return false
}

func hasIPv4DNS(config tunnelConfig) bool {
	for _, address := range config.dns {
		if address.Is4() {
			return true
		}
	}
	return false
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

func stage(name string) {
	fmt.Fprintf(os.Stderr, "wireguard-sidecar: stage=%s\n", name)
}

func readConfigFile(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open local WireGuard configuration")
	}
	file := os.NewFile(uintptr(fd), "wireguard-config")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("cannot open local WireGuard configuration")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		info.Size() <= 0 || info.Size() > maxConfigSize {
		return nil, errors.New("local WireGuard configuration must be a regular file no larger than 64 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil || len(data) == 0 || len(data) > maxConfigSize {
		clear(data)
		return nil, errors.New("local WireGuard configuration could not be read within the size limit")
	}
	return data, nil
}

func runSOCKS5(listener net.Listener, activeTunnel *tunnel) {
	runSOCKS5WithDialer(listener, activeTunnel, activeTunnel)
}

func runSOCKS5WithDialer(listener net.Listener, activeTunnel *tunnel, dialer tcpDialer) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	permits := make(chan struct{}, maxProxyConnections)
	var clientsMu sync.Mutex
	clients := make(map[net.Conn]struct{})
	var clientsWG sync.WaitGroup
	for {
		client, err := listener.Accept()
		if err != nil {
			cancel()
			clientsMu.Lock()
			for active := range clients {
				_ = active.Close()
			}
			clientsMu.Unlock()
			clientsWG.Wait()
			return
		}
		select {
		case permits <- struct{}{}:
			clientsMu.Lock()
			clients[client] = struct{}{}
			clientsMu.Unlock()
			activeTunnel.connections.Add(1)
			activeTunnel.accepted.Add(1)
			clientsWG.Add(1)
			go func() {
				defer func() { <-permits }()
				defer clientsWG.Done()
				defer activeTunnel.connections.Add(-1)
				defer func() {
					clientsMu.Lock()
					delete(clients, client)
					clientsMu.Unlock()
				}()
				serveSOCKS5WithStats(ctx, client, dialer, activeTunnel)
			}()
		default:
			activeTunnel.rejected.Add(1)
			_ = client.Close()
		}
	}
}

type tcpDialer interface {
	dial(context.Context, string) (net.Conn, error)
}

func serveSOCKS5(ctx context.Context, client net.Conn, dialer tcpDialer) {
	serveSOCKS5WithStats(ctx, client, dialer, nil)
}

func serveSOCKS5WithStats(ctx context.Context, client net.Conn, dialer tcpDialer, stats *tunnel) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	reader := client
	var greeting [2]byte
	if _, err := io.ReadFull(reader, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		noAuth = noAuth || method == 0
	}
	if !noAuth {
		_, _ = client.Write([]byte{5, 0xff})
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [4]byte
	if _, err := io.ReadFull(reader, request[:]); err != nil || request[0] != 5 || request[2] != 0 {
		return
	}
	if request[1] != 1 {
		writeSOCKSReply(client, 7)
		return
	}
	if request[3] == 4 {
		writeSOCKSReply(client, 8)
		return
	}
	host, err := readSOCKSHost(reader, request[3])
	if err != nil {
		writeSOCKSReply(client, 8)
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(reader, portBytes[:]); err != nil {
		return
	}
	port := uint16(portBytes[0])<<8 | uint16(portBytes[1])
	if host == "" || port == 0 {
		writeSOCKSReply(client, 8)
		return
	}
	_ = client.SetDeadline(time.Time{})
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	upstream, err := dialer.dial(dialCtx, net.JoinHostPort(host, strconv.Itoa(int(port))))
	cancel()
	if err != nil {
		if stats != nil {
			stats.dialFailed.Add(1)
		}
		writeSOCKSReply(client, 5)
		return
	}
	defer upstream.Close()
	if err := writeSOCKSReply(client, 0); err != nil {
		return
	}
	if stats != nil {
		stats.connected.Add(1)
	}
	relayTCPWithStats(client, upstream, reader, proxyIdleTimeout, stats)
}

func readSOCKSHost(reader io.Reader, addressType byte) (string, error) {
	switch addressType {
	case 1:
		var address [4]byte
		_, err := io.ReadFull(reader, address[:])
		return net.IP(address[:]).String(), err
	case 4:
		return "", errors.New("IPv6 destinations unsupported")
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil || length[0] == 0 {
			return "", errors.New("invalid SOCKS domain")
		}
		domain := make([]byte, int(length[0]))
		_, err := io.ReadFull(reader, domain)
		return string(domain), err
	default:
		return "", errors.New("unsupported SOCKS address")
	}
}

func writeSOCKSReply(writer io.Writer, reply byte) error {
	_, err := writer.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func loopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func main() {
	stage("Go main entered")
	configPath := flag.String("config", defaultConfigPath, "path to the local WireGuard config")
	apiAddress := flag.String("listen", defaultAPIAddress, "loopback health/stop API address")
	proxyAddress := flag.String("proxy", defaultProxyAddress, "SOCKS5 proxy address")
	flag.Parse()
	if !loopbackAddress(*apiAddress) {
		fmt.Fprintln(os.Stderr, "wireguard-sidecar: health API must bind to loopback")
		os.Exit(2)
	}
	if !loopbackAddress(*proxyAddress) {
		fmt.Fprintln(os.Stderr, "wireguard-sidecar: SOCKS5 proxy must bind to loopback")
		os.Exit(2)
	}

	stage("opening local configuration")
	activeTunnel := &tunnel{}
	input, configErr := readConfigFile(*configPath)
	if configErr == nil {
		stage("local configuration read")
		stage("parsing configuration")
		configErr = activeTunnel.replace(input)
		clear(input)
	}
	if configErr != nil {
		fmt.Fprintf(os.Stderr, "wireguard-sidecar: startup failed: %v\n", configErr)
		os.Exit(1)
	}
	stage("WireGuard device configured")

	stage("opening health API")
	apiListener, err := net.Listen("tcp", *apiAddress)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wireguard-sidecar: could not listen for API requests")
		os.Exit(1)
	}
	stage("opening SOCKS5 proxy")
	proxyListener, err := net.Listen("tcp", *proxyAddress)
	if err != nil {
		_ = apiListener.Close()
		fmt.Fprintln(os.Stderr, "wireguard-sidecar: could not listen for proxy connections")
		os.Exit(1)
	}

	apiHandler := &api{tunnel: activeTunnel, stop: make(chan struct{}), proxyListen: proxyListener.Addr().String()}
	apiServer := &http.Server{Handler: http.HandlerFunc(apiHandler.serveHTTP), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 * 1024}
	apiErrors := make(chan error, 1)
	go func() { apiErrors <- apiServer.Serve(apiListener) }()
	proxyDone := make(chan struct{})
	go func() { runSOCKS5(proxyListener, activeTunnel); close(proxyDone) }()

	stage("sidecar ready")
	signalCh := make(chan os.Signal, 1)
	signal.Notify(signalCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-signalCh:
	case <-apiHandler.stop:
	case err := <-apiErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "wireguard-sidecar: server stopped")
		}
	}
	stage("shutting down sidecar")
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	_ = apiServer.Shutdown(ctx)
	_ = proxyListener.Close()
	<-proxyDone
	activeTunnel.clear()
	stage("sidecar stopped")
}
