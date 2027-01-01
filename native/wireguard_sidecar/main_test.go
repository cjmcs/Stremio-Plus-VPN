package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestHealthBeforeConfiguration(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := httptest.NewServer(http.HandlerFunc((&api{tunnel: &tunnel{}, stop: make(chan struct{}), proxyListen: listener.Addr().String()}).serveHTTP))
	defer server.Close()
	response, err := http.Get(server.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 4 {
		t.Fatalf("health response has %d fields, want exactly 4", len(fields))
	}
	for _, key := range []string{"tunnel", "handshake_age_s", "connections", "proxy_listen"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("health response is missing %q", key)
		}
	}
	var status healthStatus
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatal(err)
	}
	if status.Tunnel != "down" || status.HandshakeAgeS != -1 || status.Connections != 0 || status.ProxyListen != listener.Addr().String() || !loopbackAddress(status.ProxyListen) {
		t.Fatalf("unexpected zero health state: %+v", status)
	}
}

func TestStatsEndpoint(t *testing.T) {
	active := &tunnel{}
	handler := &api{tunnel: active, stop: make(chan struct{})}
	response := httptest.NewRecorder()
	handler.serveHTTP(response, httptest.NewRequest(http.MethodGet, "/stats", nil))
	var fields map[string]uint64
	if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" || len(fields) != 7 {
		t.Fatalf("unexpected stats response: %d %v %s", response.Code, response.Header(), response.Body)
	}
	for _, key := range []string{"connections_active", "connections_total", "connections_rejected", "connect_successes", "dial_failures", "bytes_in", "bytes_out"} {
		if value, ok := fields[key]; !ok || value != 0 {
			t.Fatalf("stats %q = %d, present = %t", key, value, ok)
		}
	}
	response = httptest.NewRecorder()
	handler.serveHTTP(response, httptest.NewRequest(http.MethodPost, "/stats", nil))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET" {
		t.Fatalf("POST /stats response = %d, Allow = %q", response.Code, response.Header().Get("Allow"))
	}
}

func TestStatsCountProxyTrafficAndFailures(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	active := &tunnel{}
	dialer := &fakeDialer{addresses: make(chan string, 2), upstreams: make(chan net.Conn, 1)}
	done := make(chan struct{})
	go func() { runSOCKS5WithDialer(listener, active, dialer); close(done) }()
	defer func() { _ = listener.Close(); <-done }()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = client.Write([]byte{5, 1, 0})
	var method [2]byte
	if _, err := io.ReadFull(client, method[:]); err != nil {
		t.Fatal(err)
	}
	_, _ = client.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80})
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("CONNECT reply = %v, err = %v", reply, err)
	}
	upstream := <-dialer.upstreams
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(upstream, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := upstream.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, buf[:2]); err != nil {
		t.Fatal(err)
	}
	waitStats(t, active, func(s proxyStats) bool {
		return s.ConnectionsActive == 1 && s.ConnectionsTotal == 1 && s.ConnectSuccesses == 1 && s.BytesIn == 5 && s.BytesOut == 2
	})
	response := httptest.NewRecorder()
	(&api{tunnel: active}).serveHTTP(response, httptest.NewRequest(http.MethodGet, "/stats", nil))
	var snapshot proxyStats
	if err := json.Unmarshal(response.Body.Bytes(), &snapshot); err != nil || snapshot.BytesIn != 5 || snapshot.BytesOut != 2 || snapshot.ConnectionsActive != 1 {
		t.Fatalf("GET /stats = %s, err = %v", response.Body, err)
	}
	_ = client.Close()
	_ = upstream.Close()
	waitStats(t, active, func(s proxyStats) bool { return s.ConnectionsActive == 0 })

	failed := &tunnel{}
	failedDialer := &fakeDialer{addresses: make(chan string, 1), err: errors.New("failure")}
	c, proxy := net.Pipe()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	defer c.Close()
	go serveSOCKS5WithStats(context.Background(), proxy, failedDialer, failed)
	_, _ = c.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(c, method[:]); err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80})
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply[1] != 5 {
		t.Fatalf("failed CONNECT reply = %v, err = %v", reply, err)
	}
	if stats := failed.stats(); stats.DialFailures != 1 || stats.ConnectSuccesses != 0 || stats.BytesIn != 0 || stats.BytesOut != 0 {
		t.Fatalf("failure stats = %+v", stats)
	}
}

func TestStatsCountRejectedConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	active := &tunnel{}
	done := make(chan struct{})
	go func() { runSOCKS5(listener, active); close(done) }()
	defer func() { _ = listener.Close(); <-done }()
	var clients []net.Conn
	defer func() {
		for _, client := range clients {
			_ = client.Close()
		}
	}()
	for i := 0; i <= maxProxyConnections; i++ {
		client, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, client)
	}
	waitStats(t, active, func(s proxyStats) bool {
		return s.ConnectionsActive == maxProxyConnections && s.ConnectionsTotal == maxProxyConnections && s.ConnectionsRejected == 1
	})
}

func waitStats(t *testing.T, active *tunnel, matches func(proxyStats) bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		stats := active.stats()
		if matches(stats) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected stats: %+v", stats)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestTunnelStatusRequiresFreshHandshake(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name       string
		configured bool
		last       time.Time
		wantState  string
		wantAge    int64
	}{
		{name: "not configured", last: now, wantState: "down", wantAge: 0},
		{name: "no handshake", configured: true, wantState: "down", wantAge: -1},
		{name: "fresh handshake", configured: true, last: now.Add(-time.Second), wantState: "up", wantAge: 1},
		{name: "threshold boundary", configured: true, last: now.Add(-handshakeFreshness), wantState: "up", wantAge: 180},
		{name: "stale handshake", configured: true, last: now.Add(-handshakeFreshness - time.Millisecond), wantState: "down", wantAge: 181},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status := healthStatusAt(test.configured, test.last, now, 0)
			if status.Tunnel != test.wantState || status.HandshakeAgeS != test.wantAge {
				t.Fatalf("status = %+v, want tunnel=%q age=%d", status, test.wantState, test.wantAge)
			}
		})
	}
}

func TestConfigUploadEndpointIsAbsent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc((&api{tunnel: &tunnel{}, stop: make(chan struct{})}).serveHTTP))
	defer server.Close()
	response, err := http.Post(server.URL+"/config", "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNotFound)
	}
}

func TestResolveEndpointUsesConfiguredTunnelResolver(t *testing.T) {
	resolvedHost := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc((&api{
		tunnel: &tunnel{},
		stop:   make(chan struct{}),
		resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			resolvedHost <- host
			return []netip.Addr{
				netip.MustParseAddr("8.8.8.8"),
				netip.MustParseAddr("::1"),
				netip.MustParseAddr("224.0.0.1"),
			}, nil
		},
	}).serveHTTP))
	defer server.Close()
	response, err := http.Get(server.URL + "/resolve?host=router.example")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result struct {
		Addresses []string `json:"addresses"`
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if host := <-resolvedHost; host != "router.example" {
		t.Fatalf("resolved hostname = %q", host)
	}
	if len(result.Addresses) != 1 || result.Addresses[0] != "8.8.8.8" {
		t.Fatalf("addresses=%v", result.Addresses)
	}
}

func TestResolveEndpointFailsClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc((&api{
		tunnel: &tunnel{},
		stop:   make(chan struct{}),
		resolve: func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("tunneled DNS unavailable")
		},
	}).serveHTTP))
	defer server.Close()
	for _, test := range []struct {
		path string
		want int
	}{
		{path: "/resolve?host=router.example", want: http.StatusBadGateway},
		{path: "/resolve?host=bad%2Fname", want: http.StatusBadRequest},
	} {
		response, err := http.Get(server.URL + test.path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != test.want {
			t.Errorf("%s status = %d, want %d", test.path, response.StatusCode, test.want)
		}
	}
}

func TestResolveEndpointRejectsUnconfiguredTunnel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc((&api{
		tunnel: &tunnel{},
		stop:   make(chan struct{}),
	}).serveHTTP))
	defer server.Close()
	response, err := http.Get(server.URL + "/resolve?host=router.example")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusBadGateway)
	}
}

func TestStopEndpointRequestsGracefulShutdown(t *testing.T) {
	stop := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc((&api{tunnel: &tunnel{}, stop: stop}).serveHTTP))
	defer server.Close()
	response, err := http.Post(server.URL+"/stop", "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	select {
	case <-stop:
	default:
		t.Fatal("POST /stop did not signal shutdown")
	}
}

func TestReadConfigRejectsNonRegularFiles(t *testing.T) {
	if _, err := readConfigFile("/dev/null"); err == nil {
		t.Fatal("expected a device file to be rejected")
	}
}

func TestSOCKS5RequiresTunnelAndRejectsConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		runSOCKS5(listener, &tunnel{})
		close(done)
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(client, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	if methodReply != [2]byte{5, 0} {
		t.Fatalf("method selection = %v", methodReply)
	}
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 5 {
		t.Fatalf("SOCKS reply = %v, want connection-refused reply", reply)
	}
	_ = listener.Close()
	<-done
}

type fakeDialer struct {
	addresses chan string
	upstreams chan net.Conn
	err       error
}

func (d *fakeDialer) dial(_ context.Context, address string) (net.Conn, error) {
	d.addresses <- address
	if d.err != nil {
		return nil, d.err
	}
	proxyConn, peerConn := net.Pipe()
	d.upstreams <- peerConn
	return proxyConn, nil
}

func TestSOCKS5ConnectParsesIPv4AndDomain(t *testing.T) {
	tests := []struct {
		name     string
		address  []byte
		wantDial string
	}{
		{
			name:     "IPv4 literal",
			address:  []byte{1, 192, 0, 2, 7},
			wantDial: "192.0.2.7:443",
		},
		{
			name:     "domain",
			address:  append([]byte{3, byte(len("example.test"))}, []byte("example.test")...),
			wantDial: "example.test:443",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dialer := &fakeDialer{
				addresses: make(chan string, 1),
				upstreams: make(chan net.Conn, 1),
			}
			client, proxy := net.Pipe()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			done := make(chan struct{})
			go func() {
				serveSOCKS5(context.Background(), proxy, dialer)
				close(done)
			}()
			defer client.Close()
			defer proxy.Close()

			if _, err := client.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			var methodReply [2]byte
			if _, err := io.ReadFull(client, methodReply[:]); err != nil {
				t.Fatal(err)
			}
			if methodReply != [2]byte{5, 0} {
				t.Fatalf("method reply = %v", methodReply)
			}

			request := append([]byte{5, 1, 0}, test.address...)
			request = append(request, 1, 187)
			if _, err := client.Write(request); err != nil {
				t.Fatal(err)
			}
			var reply [10]byte
			if _, err := io.ReadFull(client, reply[:]); err != nil {
				t.Fatal(err)
			}
			if reply[0] != 5 || reply[1] != 0 {
				t.Fatalf("CONNECT reply = %v, want success", reply)
			}
			if got := <-dialer.addresses; got != test.wantDial {
				t.Fatalf("dial address = %q, want %q", got, test.wantDial)
			}

			upstream := <-dialer.upstreams
			defer upstream.Close()
			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 4)
			if _, err := io.ReadFull(upstream, buffer); err != nil {
				t.Fatal(err)
			}
			if string(buffer) != "ping" {
				t.Fatalf("upstream received %q", buffer)
			}
			if _, err := upstream.Write([]byte("pong")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(client, buffer); err != nil {
				t.Fatal(err)
			}
			if string(buffer) != "pong" {
				t.Fatalf("client received %q", buffer)
			}
			_ = client.Close()
			_ = upstream.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("SOCKS handler did not finish after peers closed")
			}
		})
	}
}

func TestSOCKS5ConnectDialFailure(t *testing.T) {
	dialer := &fakeDialer{
		addresses: make(chan string, 1),
		upstreams: make(chan net.Conn, 1),
		err:       errors.New("synthetic dial failure"),
	}
	client, proxy := net.Pipe()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	done := make(chan struct{})
	go func() {
		serveSOCKS5(context.Background(), proxy, dialer)
		close(done)
	}()
	defer client.Close()
	defer proxy.Close()
	_, _ = client.Write([]byte{5, 1, 0})
	var methodReply [2]byte
	if _, err := io.ReadFull(client, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	_, _ = client.Write([]byte{5, 1, 0, 1, 192, 0, 2, 7, 1, 187})
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 5 {
		t.Fatalf("CONNECT reply = %v, want general failure", reply)
	}
	if got := <-dialer.addresses; got != "192.0.2.7:443" {
		t.Fatalf("dial address = %q", got)
	}
	<-done
}

func TestSOCKS5UDPAssociateRequiresConfiguredTunnel(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		runSOCKS5(listener, &tunnel{})
		close(done)
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(client, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 5 {
		t.Fatalf("UDP ASSOCIATE reply = %v, want general failure without a tunnel", reply)
	}
	_ = listener.Close()
	<-done
}

type fakeUDPTransport struct {
	mu           sync.Mutex
	resolved     []string
	dialed       []netip.AddrPort
	closed       chan struct{}
	candidates   []netip.Addr
	destinations map[netip.Addr]*net.UDPAddr
	failWrite    netip.Addr
}

func (transport *fakeUDPTransport) resolveIPv4(_ context.Context, host string) ([]netip.Addr, error) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.resolved = append(transport.resolved, host)
	if transport.candidates != nil {
		return append([]netip.Addr(nil), transport.candidates...), nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func (transport *fakeUDPTransport) dialUDP(_ context.Context, address netip.AddrPort) (net.Conn, error) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.dialed = append(transport.dialed, address)
	remote := &net.UDPAddr{IP: net.IP(address.Addr().AsSlice()), Port: int(address.Port())}
	if mapped := transport.destinations[address.Addr()]; mapped != nil {
		remote = mapped
	}
	connection, err := net.DialUDP("udp4", nil, remote)
	if err != nil {
		return nil, err
	}
	if address.Addr() == transport.failWrite {
		return &ambiguousWriteUDPConn{Conn: connection}, nil
	}
	if transport.closed != nil {
		return &trackedUDPConn{Conn: connection, closed: transport.closed}, nil
	}
	return connection, nil
}

type ambiguousWriteUDPConn struct {
	net.Conn
}

func (connection *ambiguousWriteUDPConn) Write(data []byte) (int, error) {
	n, err := connection.Conn.Write(data)
	if err != nil {
		return n, err
	}
	return n, errors.New("ambiguous write failure")
}

type trackedUDPConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (connection *trackedUDPConn) Close() error {
	connection.once.Do(func() { close(connection.closed) })
	return connection.Conn.Close()
}

type fakeAssociationDialer struct {
	transport *fakeUDPTransport
	ctx       context.Context
}

func (dialer *fakeAssociationDialer) dial(context.Context, string) (net.Conn, error) {
	return nil, errors.New("TCP dialing is not used by a UDP association")
}

func (dialer *fakeAssociationDialer) udpAssociation() (udpTransport, context.Context) {
	return dialer.transport, dialer.ctx
}

func startSOCKSHandler(t *testing.T, dialer tcpDialer) (*net.TCPConn, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer listener.Close()
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			serveSOCKS5(context.Background(), connection, dialer)
		}
	}()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() {
		_ = client.Close()
		_ = listener.Close()
	})
	return client, done
}

func establishUDPAssociation(t *testing.T, control *net.TCPConn, clientUDP *net.UDPConn, host string) *net.UDPAddr {
	t.Helper()
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(control, method[:]); err != nil || method != [2]byte{5, 0} {
		t.Fatalf("method reply = %v, err=%v", method, err)
	}
	local := clientUDP.LocalAddr().(*net.UDPAddr)
	request := []byte{5, 3, 0, 1, 127, 0, 0, 1, byte(local.Port >> 8), byte(local.Port)}
	if host != "" {
		request = []byte{5, 3, 0, 3, byte(len(host))}
		request = append(request, []byte(host)...)
		request = append(request, byte(local.Port>>8), byte(local.Port))
	}
	if _, err := control.Write(request); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 || reply[3] != 1 {
		t.Fatalf("UDP ASSOCIATE reply = %v", reply)
	}
	if !net.IP(reply[4:8]).IsLoopback() || binary.BigEndian.Uint16(reply[8:]) == 0 {
		t.Fatalf("UDP relay is not a usable loopback endpoint: %v", reply)
	}
	return &net.UDPAddr{IP: net.IPv4(reply[4], reply[5], reply[6], reply[7]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
}

func TestSOCKS5UDPAssociateRelaysDomainAndFramesReply(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buffer := make([]byte, 1024)
		for i := 0; i < 2; i++ {
			n, from, readErr := server.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			_, _ = server.WriteToUDP(append([]byte("reply:"), buffer[:n]...), from)
		}
	}()

	transport := &fakeUDPTransport{}
	dialer := &fakeAssociationDialer{transport: transport, ctx: context.Background()}
	control, done := startSOCKSHandler(t, dialer)
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	relay := establishUDPAssociation(t, control, clientUDP, "")
	serverPort := server.LocalAddr().(*net.UDPAddr).Port
	for _, destination := range []struct {
		name string
		host string
	}{
		{name: "domain", host: "udp.test"},
		{name: "IPv4", host: "127.0.0.1"},
	} {
		payload := []byte(destination.name)
		var packet []byte
		if destination.name == "domain" {
			packet = []byte{0, 0, 0, 3, byte(len(destination.host))}
			packet = append(packet, []byte(destination.host)...)
		} else {
			packet = []byte{0, 0, 0, 1, 127, 0, 0, 1}
		}
		packet = append(packet, byte(serverPort>>8), byte(serverPort))
		packet = append(packet, payload...)
		if _, err := clientUDP.WriteToUDP(packet, relay); err != nil {
			t.Fatal(err)
		}

		_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		response := make([]byte, 1024)
		n, _, err := clientUDP.ReadFromUDP(response)
		if err != nil {
			t.Fatal(err)
		}
		if n < 10 || response[0] != 0 || response[1] != 0 || response[2] != 0 || response[3] != 1 {
			t.Fatalf("invalid framed UDP reply: %v", response[:n])
		}
		if !net.IP(response[4:8]).Equal(net.IPv4(127, 0, 0, 1)) ||
			int(binary.BigEndian.Uint16(response[8:10])) != serverPort ||
			string(response[10:n]) != "reply:"+destination.name {
			t.Fatalf("unexpected UDP reply frame: %v", response[:n])
		}
	}
	transport.mu.Lock()
	if len(transport.resolved) != 1 || transport.resolved[0] != "udp.test" {
		transport.mu.Unlock()
		t.Fatalf("tunneled DNS calls = %v", transport.resolved)
	}
	if len(transport.dialed) != 1 || transport.dialed[0].Addr() != netip.MustParseAddr("127.0.0.1") {
		transport.mu.Unlock()
		t.Fatalf("UDP destinations = %v", transport.dialed)
	}
	transport.mu.Unlock()

	_ = control.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("association did not stop after control connection close")
	}
}

func TestSOCKS5UDPCandidateFailoverDoesNotReplayDatagrams(t *testing.T) {
	first, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	port := first.LocalAddr().(*net.UDPAddr).Port
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	secondIP := netip.MustParseAddr("192.0.2.2")
	transport := &fakeUDPTransport{
		candidates:   []netip.Addr{netip.MustParseAddr("127.0.0.1"), secondIP},
		destinations: map[netip.Addr]*net.UDPAddr{secondIP: second.LocalAddr().(*net.UDPAddr)},
	}
	control, done := startSOCKSHandler(t, &fakeAssociationDialer{transport: transport, ctx: context.Background()})
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	relay := establishUDPAssociation(t, control, client, "")
	packet := append([]byte{0, 0, 0, 3, 8}, []byte("udp.test")...)
	packet = append(packet, byte(port>>8), byte(port))
	send := func(payload string) {
		t.Helper()
		if _, writeErr := client.WriteToUDP(append(append([]byte(nil), packet...), payload...), relay); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	buffer := make([]byte, 128)
	send("first")
	_ = first.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := first.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "first" {
		t.Fatalf("first candidate received %q: %v", buffer[:n], err)
	}
	// No response must not trigger automatic replay, even after the timeout.
	_ = second.SetReadDeadline(time.Now().Add(udpResponseTimeout + 200*time.Millisecond))
	n, _, err = second.ReadFromUDP(buffer)
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("unexpected automatic retry to second candidate: %q, err=%v", buffer[:n], err)
	}
	send("second")
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	n, source, err := second.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "second" {
		t.Fatalf("second candidate received %q: %v", buffer[:n], err)
	}
	if _, err := second.WriteToUDP([]byte("response"), source); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = client.ReadFromUDP(buffer)
	if err != nil || n < 10 || string(buffer[10:n]) != "response" || !net.IP(buffer[4:8]).Equal(net.IP(secondIP.AsSlice())) {
		t.Fatalf("candidate reply frame %v: %v", buffer[:n], err)
	}
	send("third")
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = second.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "third" {
		t.Fatalf("confirmed candidate received %q: %v", buffer[:n], err)
	}
	// Continue sending while the confirmed candidate is silent; outbound
	// activity must not indefinitely postpone response-based failover.
	for i := 0; i < 4; i++ {
		time.Sleep(700 * time.Millisecond)
		send("continued")
		_ = second.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err = second.ReadFromUDP(buffer)
		if err != nil || string(buffer[:n]) != "continued" {
			t.Fatalf("silent candidate received %q: %v", buffer[:n], err)
		}
	}
	time.Sleep(2500 * time.Millisecond)
	_ = first.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, _, err = first.ReadFromUDP(buffer)
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("automatic replay after confirmed flow loss: %q, err=%v", buffer[:n], err)
	}
	send("fourth")
	_ = first.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = first.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "fourth" {
		t.Fatalf("failover after confirmed flow loss received %q: %v", buffer[:n], err)
	}
	_ = control.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("association did not stop after control close")
	}
}

func TestSOCKS5UDPWriteErrorDoesNotReplayDatagram(t *testing.T) {
	first, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	firstIP := netip.MustParseAddr("127.0.0.1")
	secondIP := netip.MustParseAddr("192.0.2.2")
	transport := &fakeUDPTransport{
		candidates:   []netip.Addr{firstIP, secondIP},
		destinations: map[netip.Addr]*net.UDPAddr{secondIP: second.LocalAddr().(*net.UDPAddr)},
		failWrite:    firstIP,
	}
	control, done := startSOCKSHandler(t, &fakeAssociationDialer{transport: transport, ctx: context.Background()})
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	relay := establishUDPAssociation(t, control, client, "")
	port := first.LocalAddr().(*net.UDPAddr).Port
	packet := append([]byte{0, 0, 0, 3, 8}, []byte("udp.test")...)
	packet = append(packet, byte(port>>8), byte(port))
	if _, err := client.WriteToUDP(append(append([]byte(nil), packet...), "first"...), relay); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 128)
	_ = first.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := first.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "first" {
		t.Fatalf("first candidate received %q: %v", buffer[:n], err)
	}
	_ = second.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, _, err = second.ReadFromUDP(buffer)
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("ambiguous write caused replay: %q, err=%v", buffer[:n], err)
	}
	if _, err := client.WriteToUDP(append(append([]byte(nil), packet...), "next"...), relay); err != nil {
		t.Fatal(err)
	}
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = second.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "next" {
		t.Fatalf("second candidate received %q: %v", buffer[:n], err)
	}
	_ = control.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("association did not stop after control close")
	}
}

func TestUDPCandidateSelectionHandlesConfirmedFlowLoss(t *testing.T) {
	now := time.Now()
	candidates := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	t.Run("flow becomes unresponsive", func(t *testing.T) {
		flow := &udpFlow{}
		selection := &udpCandidateSelection{}
		selection.record(candidates[0], flow, 0, now, nil)
		flow.lastResponseAt.Store(now.Add(time.Second).UnixNano())
		flow.responses.Add(1)
		if got := selection.candidateIndex(candidates, now.Add(udpResponseTimeout)); got != 0 {
			t.Fatalf("responsive candidate index = %d, want 0", got)
		}
		nextSend := now.Add(2 * udpResponseTimeout)
		selection.record(candidates[0], flow, 1, nextSend, nil)
		selection.record(candidates[0], flow, 1, nextSend.Add(time.Second), nil)
		if got := selection.candidateIndex(candidates, nextSend.Add(udpResponseTimeout-time.Nanosecond)); got != 0 {
			t.Fatalf("candidate index before timeout = %d, want 0", got)
		}
		if got := selection.candidateIndex(candidates, nextSend.Add(udpResponseTimeout)); got != 1 {
			t.Fatalf("unresponsive candidate index = %d, want 1", got)
		}
		flow.lastResponseAt.Store(nextSend.Add(udpResponseTimeout + time.Second).UnixNano())
		flow.responses.Add(1)
		if got := selection.candidateIndex(candidates, nextSend.Add(2*udpResponseTimeout)); got != 0 {
			t.Fatalf("recovered candidate index = %d, want 0", got)
		}
	})
	t.Run("flow closes after reply", func(t *testing.T) {
		connection, peer := net.Pipe()
		defer peer.Close()
		flow := &udpFlow{connection: connection, cancel: func() {}}
		selection := &udpCandidateSelection{}
		selection.record(candidates[0], flow, 0, now, nil)
		flow.lastResponseAt.Store(now.Add(time.Second).UnixNano())
		flow.responses.Add(1)
		if got := selection.candidateIndex(candidates, now.Add(time.Second)); got != 0 {
			t.Fatalf("responsive candidate index = %d, want 0", got)
		}
		flow.close()
		if got := selection.candidateIndex(candidates, now.Add(2*time.Second)); got != 1 {
			t.Fatalf("closed candidate index = %d, want 1", got)
		}
	})
}

func TestUDPCandidateSelectionUsesResponseTimeDespiteContinuedWrites(t *testing.T) {
	now := time.Now()
	candidates := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	flow := &udpFlow{}
	selection := &udpCandidateSelection{}
	selection.record(candidates[0], flow, 0, now, nil)
	flow.lastResponseAt.Store(now.Add(time.Second).UnixNano())
	flow.responses.Add(1)
	if got := selection.candidateIndex(candidates, now.Add(time.Second)); got != 0 {
		t.Fatalf("responsive candidate index = %d, want 0", got)
	}
	for seconds := 2; seconds <= 6; seconds++ {
		at := now.Add(time.Duration(seconds) * time.Second)
		if got := selection.candidateIndex(candidates, at); got != 0 {
			t.Fatalf("candidate index at %s = %d, want 0", at, got)
		}
		selection.record(candidates[0], flow, 1, at, nil)
	}
	if got := selection.candidateIndex(candidates, now.Add(7*time.Second)); got != 1 {
		t.Fatalf("silent candidate index with continued writes = %d, want 1", got)
	}
}

func TestUDPCandidateSelectionUsesActualResponseTimeWhenObservationDelayed(t *testing.T) {
	now := time.Now()
	candidates := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	flow := &udpFlow{}
	selection := &udpCandidateSelection{}
	selection.record(candidates[0], flow, 0, now, nil)
	for seconds := 2; seconds <= 6; seconds++ {
		selection.record(candidates[0], flow, 0, now.Add(time.Duration(seconds)*time.Second), nil)
	}
	flow.lastResponseAt.Store(now.Add(time.Second).UnixNano())
	flow.responses.Add(1)
	if got := selection.candidateIndex(candidates, now.Add(6*time.Second)); got != 1 {
		t.Fatalf("candidate index after stale response = %d, want 1", got)
	}
}

func TestSOCKS5UDPAssociationStopsWhenTunnelIsReplaced(t *testing.T) {
	tunnelCtx, replaceTunnel := context.WithCancel(context.Background())
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	transport := &fakeUDPTransport{closed: make(chan struct{})}
	dialer := &fakeAssociationDialer{transport: transport, ctx: tunnelCtx}
	control, done := startSOCKSHandler(t, dialer)
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	relay := establishUDPAssociation(t, control, clientUDP, "")
	serverPort := server.LocalAddr().(*net.UDPAddr).Port
	packet := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(serverPort >> 8), byte(serverPort), 'x'}
	if _, err := clientUDP.WriteToUDP(packet, relay); err != nil {
		t.Fatal(err)
	}
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 16)
	if _, _, err := server.ReadFromUDP(buffer); err != nil {
		t.Fatal(err)
	}
	replaceTunnel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("association did not stop when the tunnel was replaced")
	}
	select {
	case <-transport.closed:
	case <-time.After(time.Second):
		t.Fatal("tunnel replacement did not close the active UDP flow")
	}
}

func TestSOCKS5UDPAssociateRejectsUnsafeClientEndpoints(t *testing.T) {
	tests := []struct {
		name    string
		address []byte
	}{
		{name: "non-loopback IPv4", address: []byte{1, 8, 8, 8, 8}},
		{name: "domain", address: append([]byte{3, 9}, []byte("localhost")...)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dialer := &fakeAssociationDialer{transport: &fakeUDPTransport{}, ctx: context.Background()}
			control, done := startSOCKSHandler(t, dialer)
			if _, err := control.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			var method [2]byte
			if _, err := io.ReadFull(control, method[:]); err != nil {
				t.Fatal(err)
			}
			request := append([]byte{5, 3, 0}, test.address...)
			request = append(request, 0, 0)
			if _, err := control.Write(request); err != nil {
				t.Fatal(err)
			}
			var reply [10]byte
			if _, err := io.ReadFull(control, reply[:]); err != nil {
				t.Fatal(err)
			}
			if reply[0] != 5 || reply[1] != 8 {
				t.Fatalf("unsafe UDP client endpoint reply = %v, want address-type failure", reply)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("rejected UDP association did not close")
			}
		})
	}
}

func TestParseSOCKSUDPDatagramRejectsMalformedAndUnsafeFrames(t *testing.T) {
	tests := []struct {
		name   string
		packet []byte
	}{
		{name: "reserved", packet: []byte{1, 0, 0, 1, 127, 0, 0, 1, 0, 53}},
		{name: "fragmentation", packet: []byte{0, 0, 1, 1, 127, 0, 0, 1, 0, 53}},
		{name: "short IPv4", packet: []byte{0, 0, 0, 1, 127, 0, 0, 1}},
		{name: "zero port", packet: []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0}},
		{name: "unspecified destination", packet: []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 53}},
		{name: "IPv6", packet: append([]byte{0, 0, 0, 4}, make([]byte, 18)...)},
		{name: "invalid domain", packet: []byte{0, 0, 0, 3, 3, 'a', 0, 'b', 0, 53}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseSOCKSUDPDatagram(test.packet); err == nil {
				t.Fatal("malformed or unsafe datagram was accepted")
			}
		})
	}
}

func TestSOCKS5RejectsIPv6Destinations(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		runSOCKS5(listener, &tunnel{})
		close(done)
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, _ = client.Write([]byte{5, 1, 0})
	var methodReply [2]byte
	if _, err := io.ReadFull(client, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	request := []byte{5, 1, 0, 4}
	request = append(request, make([]byte, 16)...)
	request = append(request, 0, 80)
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 8 {
		t.Fatalf("IPv6 CONNECT reply = %v, want address-type-not-supported", reply)
	}
	_ = listener.Close()
	<-done
}

func TestIPv4CandidatesDiscardIPv6(t *testing.T) {
	got := ipv4Candidates([]string{"2001:db8::1", "192.0.2.7", "::ffff:192.0.2.8"})
	if len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.7") {
		t.Fatalf("IPv4 candidates = %v", got)
	}
}

func TestTCPRelayStopsAfterIdleTimeout(t *testing.T) {
	client, peer := net.Pipe()
	done := make(chan struct{})
	go func() {
		relayTCPWithIdleTimeout(client, peer, client, 20*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle relay did not stop after its deadline")
	}
}

func tcpTestPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.AcceptTCP()
	if err != nil {
		_ = dialed.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialed.Close(); _ = accepted.Close() })
	_ = dialed.SetDeadline(time.Now().Add(2 * time.Second))
	_ = accepted.SetDeadline(time.Now().Add(2 * time.Second))
	return dialed, accepted
}

func TestTCPRelayPropagatesHalfClose(t *testing.T) {
	client, proxyClient := tcpTestPair(t)
	proxyUpstream, upstream := tcpTestPair(t)
	done := make(chan struct{})
	go func() {
		relayTCPWithIdleTimeout(proxyClient, proxyUpstream, proxyClient, time.Second)
		close(done)
	}()

	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	request, err := io.ReadAll(upstream)
	if err != nil || string(request) != "request" {
		t.Fatalf("upstream request = %q, err = %v", request, err)
	}
	if _, err := upstream.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	if err := upstream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(client)
	if err != nil || string(response) != "response" {
		t.Fatalf("client response = %q, err = %v", response, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay did not finish after both halves closed")
	}
}

type blockingDialer struct {
	started chan struct{}
}

func (d *blockingDialer) dial(ctx context.Context, _ string) (net.Conn, error) {
	close(d.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSOCKSShutdownCancelsDial(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dialer := &blockingDialer{started: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		runSOCKS5WithDialer(listener, &tunnel{}, dialer)
		close(done)
	}()
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dialer.started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	_ = listener.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SOCKS server did not cancel its dial on shutdown")
	}
}

func TestWriteSOCKSReplyShape(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() { _ = writeSOCKSReply(left, 2) }()
	response := make([]byte, 10)
	if _, err := io.ReadFull(right, response); err != nil {
		t.Fatal(err)
	}
	if response[0] != 5 || response[1] != 2 || binary.BigEndian.Uint16(response[8:]) != 0 {
		t.Fatalf("invalid SOCKS reply: %v", response)
	}
}
