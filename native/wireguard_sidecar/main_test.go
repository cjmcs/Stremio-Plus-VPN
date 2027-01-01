package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testToken = "00112233445566778899aabbccddeeff"

func testSettings(t *testing.T) sidecarSettings {
	t.Helper()
	settings, err := parseSidecarSettings([]byte("token=" + testToken + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return settings
}

func authorizedRequest(method, path string) *http.Request {
	request := httptest.NewRequest(method, path, nil)
	request.Header.Set("Authorization", "Bearer "+testToken)
	return request
}

func TestSettingsParsing(t *testing.T) {
	settings, err := parseSidecarSettings([]byte("# app written\ntoken=" + testToken +
		"\nforwarded_port=51413\nmax_connections=1024\nmax_udp_associations=32\nmax_inbound=64\n"))
	if err != nil {
		t.Fatal(err)
	}
	if settings.forwardedPort != 51413 || settings.maxConnections != 1024 ||
		settings.maxAssociations != 32 || settings.maxInbound != 64 {
		t.Fatalf("unexpected settings %+v", settings)
	}
	for _, invalid := range []string{"", "token=abc\n", "token=" + testToken + "\nmax_connections=1\n",
		"token=" + testToken + "\nforwarded_port=70000\n", "token=" + testToken + "\nPostUp=rm -rf /\n"} {
		if _, err := parseSidecarSettings([]byte(invalid)); err == nil {
			t.Fatalf("settings %q accepted", invalid)
		}
	}
}

func TestAPIRequiresToken(t *testing.T) {
	handler := &api{tunnel: &tunnel{}, settings: testSettings(t), stop: make(chan struct{})}
	for _, header := range []string{"", "Bearer wrong", "Bearer " + testToken[:30], "Basic " + testToken} {
		request := httptest.NewRequest(http.MethodGet, "/health", nil)
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		response := httptest.NewRecorder()
		handler.serveHTTP(response, request)
		if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "tunnel") {
			t.Fatalf("header %q: status %d", header, response.Code)
		}
	}
	response := httptest.NewRecorder()
	handler.serveHTTP(response, httptest.NewRequest(http.MethodPost, "/stop", nil))
	select {
	case <-handler.stop:
		t.Fatal("unauthenticated stop was accepted")
	default:
	}
}

func TestHealthReportsIdentityBeforeConfiguration(t *testing.T) {
	handler := &api{tunnel: &tunnel{}, settings: testSettings(t), instance: "abc",
		stop: make(chan struct{}), proxyListen: "127.0.0.1:9022"}
	response := httptest.NewRecorder()
	handler.serveHTTP(response, authorizedRequest(http.MethodGet, "/health"))
	var status healthStatus
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || status.Service != sidecarService || status.Version != sidecarVersion ||
		status.Protocol != sidecarProtocol || status.Instance != "abc" || status.Tunnel != "down" ||
		status.HandshakeAgeS != -1 || status.DataplaneAgeS != -1 || status.ProxyListen != "127.0.0.1:9022" {
		t.Fatalf("unexpected health: %d %+v", response.Code, status)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("health response may be cached")
	}
}

func TestStatsAndMethodChecks(t *testing.T) {
	handler := &api{tunnel: &tunnel{}, settings: testSettings(t), stop: make(chan struct{})}
	response := httptest.NewRecorder()
	handler.serveHTTP(response, authorizedRequest(http.MethodGet, "/stats"))
	var fields map[string]int64
	if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil || response.Code != http.StatusOK {
		t.Fatalf("stats: %d %v", response.Code, err)
	}
	for _, key := range []string{"connections_active", "bytes_in", "bytes_out", "udp_datagrams_in", "inbound_tcp"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("stats missing %s", key)
		}
	}
	response = httptest.NewRecorder()
	handler.serveHTTP(response, authorizedRequest(http.MethodPost, "/stats"))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET" {
		t.Fatalf("POST /stats = %d", response.Code)
	}
	response = httptest.NewRecorder()
	handler.serveHTTP(response, authorizedRequest(http.MethodGet, "/stop"))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /stop = %d", response.Code)
	}
	response = httptest.NewRecorder()
	handler.serveHTTP(response, authorizedRequest(http.MethodPost, "/stop"))
	select {
	case <-handler.stop:
	default:
		t.Fatal("authorized stop was ignored")
	}
}

func TestResolveEndpoint(t *testing.T) {
	handler := &api{tunnel: &tunnel{}, settings: testSettings(t), stop: make(chan struct{}),
		resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host != "tracker.example" {
				return nil, errors.New("unexpected")
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.4")}, nil
		}}
	response := httptest.NewRecorder()
	handler.serveHTTP(response, authorizedRequest(http.MethodGet, "/resolve?host=tracker.example"))
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `{"addresses":["192.0.2.4"]}` {
		t.Fatalf("resolve = %d %s", response.Code, response.Body)
	}
	for _, host := range []string{"bad host", "", "a..b"} {
		response = httptest.NewRecorder()
		handler.serveHTTP(response, authorizedRequest(http.MethodGet, "/resolve?host="+url.QueryEscape(host)))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("host %q accepted", host)
		}
	}
	unconfigured := &api{tunnel: &tunnel{}, settings: testSettings(t), stop: make(chan struct{})}
	response = httptest.NewRecorder()
	unconfigured.serveHTTP(response, authorizedRequest(http.MethodGet, "/resolve?host=tracker.example"))
	if response.Code != http.StatusBadGateway {
		t.Fatalf("resolve without tunnel = %d", response.Code)
	}
}

func TestReadConfigRejectsNonPrivateFiles(t *testing.T) {
	if _, err := readConfigFile(t.TempDir()); err == nil {
		t.Fatal("directory accepted as config")
	}
	path := t.TempDir() + "/wg.conf"
	if err := writeFileMode(path, "x", 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfigFile(path); err == nil {
		t.Fatal("world-readable config accepted")
	}
}

type fakeDialer struct {
	addresses chan string
	fail      bool
}

func (d *fakeDialer) dial(_ context.Context, address string) (net.Conn, error) {
	d.addresses <- address
	if d.fail {
		return nil, errors.New("dial failed")
	}
	client, server := net.Pipe()
	go func() { _, _ = io.Copy(server, server) }()
	return client, nil
}

func startTestSOCKS(t *testing.T, dialer tcpDialer) (string, *tunnel) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	active := &tunnel{}
	server := newSOCKSServer(active, dialer, testSettings(t))
	done := make(chan struct{})
	go func() { server.serve(listener); close(done) }()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	return listener.Addr().String(), active
}

func TestSOCKSRequiresAuthentication(t *testing.T) {
	address, active := startTestSOCKS(t, &fakeDialer{addresses: make(chan string, 1)})
	connection, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = connection.Write([]byte{5, 1, 0})
	var reply [2]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil || reply != [2]byte{5, 0xff} {
		t.Fatalf("no-auth greeting reply = %v, %v", reply, err)
	}
	if _, err := (socksClient{proxy: address, token: "ffffffffffffffffffffffffffffffff"}).open(context.Background()); err == nil {
		t.Fatal("wrong token accepted")
	}
	if active.connected.Load() != 0 {
		t.Fatal("unauthenticated client reached the dialer")
	}
}

func TestSOCKSConnectParsesIPv4AndDomain(t *testing.T) {
	dialer := &fakeDialer{addresses: make(chan string, 2)}
	address, _ := startTestSOCKS(t, dialer)
	client := socksClient{proxy: address, token: testToken}
	connection, err := client.connect(context.Background(), netip.MustParseAddrPort("192.0.2.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	if err := echo(connection, 100); err != nil {
		t.Fatal(err)
	}
	connection.Close()
	connection, err = client.connectHost(context.Background(), "tracker.example", 443)
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if first, second := <-dialer.addresses, <-dialer.addresses; first != "192.0.2.1:80" || second != "tracker.example:443" {
		t.Fatalf("dialed %s, %s", first, second)
	}
}

func TestSOCKSConnectFailureAndUnsupportedRequests(t *testing.T) {
	address, active := startTestSOCKS(t, &fakeDialer{addresses: make(chan string, 1), fail: true})
	client := socksClient{proxy: address, token: testToken}
	if _, err := client.connect(context.Background(), netip.MustParseAddrPort("192.0.2.1:80")); err == nil {
		t.Fatal("failed dial reported success")
	}
	if active.dialFailed.Load() != 1 {
		t.Fatal("dial failure not counted")
	}
	// IPv6 is refused rather than sent outside the tunnel.
	ipv6 := append([]byte{4}, make([]byte, 16)...)
	if _, _, err := client.request(context.Background(), 1, append(ipv6, 0, 80)); err == nil {
		t.Fatal("IPv6 CONNECT accepted")
	}
	// BIND needs a forwarded port; UDP needs a configured tunnel.
	if _, _, err := client.bind(context.Background()); err == nil {
		t.Fatal("BIND accepted without a forwarded port")
	}
	if _, err := client.associate(context.Background(), netip.MustParseAddrPort("0.0.0.0:0")); err == nil {
		t.Fatal("UDP ASSOCIATE accepted without a tunnel")
	}
}

func TestSOCKSConnectionLimitIsBounded(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	settings := testSettings(t)
	settings.maxConnections = 2
	active := &tunnel{}
	server := newSOCKSServer(active, &fakeDialer{addresses: make(chan string, 8)}, settings)
	done := make(chan struct{})
	go func() { server.serve(listener); close(done) }()
	defer func() { _ = listener.Close(); <-done }()
	var held []net.Conn
	for i := 0; i < 2; i++ {
		connection, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, connection)
	}
	deadline := time.Now().Add(2 * time.Second)
	for active.connections.Load() != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	extra, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || active.rejected.Load() != 1 {
		t.Fatalf("connection over the limit was served: %v", err)
	}
	for _, connection := range append(held, extra) {
		connection.Close()
	}
}

type blockingDialer struct{ started chan struct{} }

func (d *blockingDialer) dial(ctx context.Context, _ string) (net.Conn, error) {
	close(d.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSOCKSShutdownCancelsDial(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dialer := &blockingDialer{started: make(chan struct{})}
	server := newSOCKSServer(&tunnel{}, dialer, testSettings(t))
	done := make(chan struct{})
	go func() { server.serve(listener); close(done) }()
	go func() {
		_, _ = (socksClient{proxy: listener.Addr().String(), token: testToken}).connect(
			context.Background(), netip.MustParseAddrPort("192.0.2.1:80"))
	}()
	select {
	case <-dialer.started:
	case <-time.After(2 * time.Second):
		t.Fatal("dial did not start")
	}
	_ = listener.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not cancel the dial")
	}
}

func TestParseSOCKSUDPDatagramRejectsMalformedAndUnsafeFrames(t *testing.T) {
	for name, packet := range map[string][]byte{
		"reserved":      {1, 0, 0, 1, 192, 0, 2, 1, 0, 53},
		"fragmentation": {0, 0, 1, 1, 192, 0, 2, 1, 0, 53},
		"short IPv4":    {0, 0, 0, 1, 192, 0, 2, 1},
		"zero port":     {0, 0, 0, 1, 192, 0, 2, 1, 0, 0},
		"unspecified":   {0, 0, 0, 1, 0, 0, 0, 0, 0, 53},
		"loopback":      {0, 0, 0, 1, 127, 0, 0, 1, 0, 53},
		"broadcast":     {0, 0, 0, 1, 255, 255, 255, 255, 0, 53},
		"IPv6":          append([]byte{0, 0, 0, 4}, make([]byte, 18)...),
		"bad domain":    {0, 0, 0, 3, 3, 'a', 0, 'b', 0, 53},
	} {
		if _, err := parseSOCKSUDPDatagram(packet); err == nil {
			t.Fatalf("%s datagram accepted", name)
		}
	}
	datagram, err := parseSOCKSUDPDatagram([]byte{0, 0, 0, 3, 1, 'a', 0, 53, 'x'})
	if err != nil || datagram.host != "a" || datagram.port != 53 || string(datagram.payload) != "x" {
		t.Fatalf("valid domain datagram = %+v %v", datagram, err)
	}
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
	go func() { relayTCP(client, peer, 20*time.Millisecond, nil, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle relay did not stop")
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
	go func() { relayTCP(proxyClient, proxyUpstream, time.Second, nil, nil); close(done) }()
	_, _ = client.Write([]byte("request"))
	_ = client.CloseWrite()
	if request, err := io.ReadAll(upstream); err != nil || string(request) != "request" {
		t.Fatalf("upstream = %q %v", request, err)
	}
	_, _ = upstream.Write([]byte("response"))
	_ = upstream.CloseWrite()
	if response, err := io.ReadAll(client); err != nil || string(response) != "response" {
		t.Fatalf("client = %q %v", response, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay did not finish")
	}
}

func TestWriteSOCKSReplyShape(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	go func() { _ = writeSOCKSAddressReply(left, 0, netip.MustParseAddrPort("10.0.0.2:51413")) }()
	response := make([]byte, 10)
	if _, err := io.ReadFull(right, response); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(response) != "050000010a000002c8d5" || binary.BigEndian.Uint16(response[8:]) != 51413 {
		t.Fatalf("reply = %x", response)
	}
}

func TestForwardedUDPCountsOnlyUnsolicitedSources(t *testing.T) {
	association := &udpAssociation{contacted: make(map[netip.AddrPort]int64)}
	now := time.Now().UnixNano()
	peer := netip.MustParseAddrPort("198.51.100.7:6881")
	stranger := netip.MustParseAddrPort("198.51.100.8:6881")
	association.noteContacted(peer, now)
	if association.unsolicited(peer, now) {
		t.Fatal("a reply from a contacted source was counted as inbound")
	}
	if !association.unsolicited(stranger, now) {
		t.Fatal("a datagram from a new source was not counted as inbound")
	}
	if !association.unsolicited(peer, now+int64(udpContactedTTL)+1) {
		t.Fatal("contact records must expire")
	}

	full := &udpAssociation{contacted: make(map[netip.AddrPort]int64)}
	for i := 0; i < udpContactedLimit; i++ {
		full.noteContacted(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 1), now)
	}
	full.noteContacted(stranger, now)
	if full.unsolicited(stranger, now) || full.unsolicited(netip.MustParseAddrPort("192.0.2.1:1"), now) {
		t.Fatal("counting must stop instead of guessing once contacts cannot be recorded")
	}

	unforwarded := &udpAssociation{}
	unforwarded.noteContacted(peer, now)
	if unforwarded.unsolicited(stranger, now) {
		t.Fatal("only forwarded-port associations provide inbound evidence")
	}
}
