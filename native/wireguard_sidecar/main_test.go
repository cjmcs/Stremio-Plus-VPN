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

func TestSOCKS5UDPAssociateUnsupported(t *testing.T) {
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
	if reply[0] != 5 || reply[1] != 7 {
		t.Fatalf("UDP ASSOCIATE reply = %v, want command-not-supported reply", reply)
	}
	_ = listener.Close()
	<-done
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
