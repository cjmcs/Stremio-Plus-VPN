package main

// End-to-end torrent test: the real native engine (tests/test_torrent_wireguard.cpp)
// runs against the production sidecar, a real WireGuard tunnel and a
// controlled "provider" that owns a public address and forwards a port into
// the tunnel. Everything the swarm offers is only reachable inside the tunnel:
// an HTTP tracker (announce + scrape), a UDP tracker, a DHT node, seeders
// found through each of those and through peer exchange, and an HTTP web seed.
//
// The provider gateway is userspace: an external host connects to a loopback
// "public" endpoint and the gateway re-originates the flow inside the
// provider's netstack from the public address 198.18.0.7 with the external
// source port preserved, exactly as a provider's DNAT would, and the tunnel
// carries it to the client's tunnel-side listener. (Kernel DNAT is covered
// by provider_linux_test.go where the host permits it.)
//
// Run with tests/run_torrent_wireguard_tests.py.

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/netstack"
	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/wgtest"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var (
	e2eServerIP = netip.MustParseAddr("10.99.0.1")
	e2eClientIP = netip.MustParseAddr("10.99.0.2")
	e2ePublicIP = netip.MustParseAddr("198.18.0.7") // the provider's address remote peers come from
)

// ---------------------------------------------------------------------------
// Bencode

func benc(value any) []byte {
	var out bytes.Buffer
	var encode func(any)
	encode = func(v any) {
		switch x := v.(type) {
		case string:
			fmt.Fprintf(&out, "%d:%s", len(x), x)
		case []byte:
			fmt.Fprintf(&out, "%d:", len(x))
			out.Write(x)
		case int:
			fmt.Fprintf(&out, "i%de", x)
		case int64:
			fmt.Fprintf(&out, "i%de", x)
		case []any:
			out.WriteByte('l')
			for _, item := range x {
				encode(item)
			}
			out.WriteByte('e')
		case map[string]any:
			keys := make([]string, 0, len(x))
			for key := range x {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			out.WriteByte('d')
			for _, key := range keys {
				encode(key)
				encode(x[key])
			}
			out.WriteByte('e')
		default:
			panic(fmt.Sprintf("bencode: %T", v))
		}
	}
	encode(value)
	return out.Bytes()
}

// bdec decodes one value and returns the bytes it used.
func bdec(data []byte) (any, int, error) {
	if len(data) == 0 {
		return nil, 0, errors.New("bencode: empty")
	}
	switch c := data[0]; {
	case c == 'i':
		end := bytes.IndexByte(data, 'e')
		if end < 0 {
			return nil, 0, errors.New("bencode: int")
		}
		n, err := strconv.ParseInt(string(data[1:end]), 10, 64)
		return n, end + 1, err
	case c == 'l' || c == 'd':
		used := 1
		var list []any
		dict := map[string]any{}
		for used < len(data) && data[used] != 'e' {
			key, n, err := bdec(data[used:])
			if err != nil {
				return nil, 0, err
			}
			used += n
			if c == 'l' {
				list = append(list, key)
				continue
			}
			value, n, err := bdec(data[used:])
			if err != nil {
				return nil, 0, err
			}
			used += n
			name, ok := key.(string)
			if !ok {
				return nil, 0, errors.New("bencode: key")
			}
			dict[name] = value
		}
		if used >= len(data) {
			return nil, 0, errors.New("bencode: unterminated")
		}
		if c == 'l' {
			return list, used + 1, nil
		}
		return dict, used + 1, nil
	case c >= '0' && c <= '9':
		colon := bytes.IndexByte(data, ':')
		if colon < 0 {
			return nil, 0, errors.New("bencode: string")
		}
		n, err := strconv.Atoi(string(data[:colon]))
		if err != nil || n < 0 || colon+1+n > len(data) {
			return nil, 0, errors.New("bencode: string length")
		}
		return string(data[colon+1 : colon+1+n]), colon + 1 + n, nil
	}
	return nil, 0, errors.New("bencode: type")
}

func compactPeer(address netip.AddrPort) string {
	ip := address.Addr().As4()
	return string(binary.BigEndian.AppendUint16(ip[:], address.Port()))
}

// ---------------------------------------------------------------------------
// Fixture torrent: two files, so both the BEP 19 multi-file URL layout and a
// second transfer for the interruption test are exercised.

type fixtureFile struct {
	path   []string
	data   []byte
	offset int
}

type fixture struct {
	name     string
	files    []fixtureFile
	data     []byte
	pieceLen int
	info     []byte
	hash     [20]byte
}

func newFixture() *fixture {
	f := &fixture{name: "Stremio E2E", pieceLen: 256 << 10}
	random := rand.New(rand.NewChaCha8([32]byte{'s', 't', 'r', 'e', 'm', 'i', 'o'}))
	for _, file := range []struct {
		path []string
		size int
	}{{[]string{"Sample Video.mkv"}, 24<<20 + 12345}, {[]string{"extras", "feature.bin"}, 8<<20 + 777}} {
		data := make([]byte, file.size)
		for i := 0; i+8 <= len(data); i += 8 {
			binary.LittleEndian.PutUint64(data[i:], random.Uint64())
		}
		f.files = append(f.files, fixtureFile{path: file.path, data: data, offset: len(f.data)})
		f.data = append(f.data, data...)
	}
	var pieces bytes.Buffer
	for offset := 0; offset < len(f.data); offset += f.pieceLen {
		sum := sha1.Sum(f.data[offset:min(offset+f.pieceLen, len(f.data))])
		pieces.Write(sum[:])
	}
	var files []any
	for _, file := range f.files {
		var path []any
		for _, part := range file.path {
			path = append(path, part)
		}
		files = append(files, map[string]any{"length": len(file.data), "path": path})
	}
	f.info = benc(map[string]any{"name": f.name, "piece length": f.pieceLen, "pieces": pieces.String(), "files": files})
	f.hash = sha1.Sum(f.info)
	return f
}

func (f *fixture) pieces() int { return (len(f.data) + f.pieceLen - 1) / f.pieceLen }

// ---------------------------------------------------------------------------
// Shared swarm state: rate limiting (for the interruption test) and records.

type limiter struct {
	mu      sync.Mutex
	rate    atomic.Int64 // bytes per second, 0 = unlimited
	next    time.Time
	blocked atomic.Bool
}

func (l *limiter) wait(n int) {
	rate := l.rate.Load()
	if rate == 0 {
		return
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(time.Duration(float64(n) / float64(rate) * float64(time.Second)))
	sleep := time.Until(l.next)
	l.mu.Unlock()
	time.Sleep(sleep)
}

type records struct {
	mu            sync.Mutex
	httpAnnounces []url.Values
	httpScrapes   int
	udpAnnounces  []udpAnnounce
	udpScrapes    int
	dhtQueries    map[string]int
	dhtSources    map[string]bool
	dhtAnnounces  []int64
	webRequests   int
	webBytes      int64
	remotes       map[string]bool // every source address seen by a swarm service
	seederConns   map[string]int
	seederBytes   int64
	extHandshakes []map[string]any
	// Connections or requests that arrived while the tunnel was cut.
	duringOutage atomic.Int64
	outage       atomic.Bool
}

type udpAnnounce struct {
	ip   uint32
	port uint16
}

func newRecords() *records {
	return &records{dhtQueries: map[string]int{}, dhtSources: map[string]bool{}, remotes: map[string]bool{},
		seederConns: map[string]int{}}
}

func (r *records) waitFor(t *testing.T, timeout time.Duration, what string, ready func() bool) {
	t.Helper()
	for deadline := time.Now().Add(timeout); ; time.Sleep(50 * time.Millisecond) {
		r.mu.Lock()
		ok := ready()
		r.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			r.mu.Lock()
			defer r.mu.Unlock()
			t.Fatalf("timed out waiting for %s (dht %v, seeders %v)", what, r.dhtQueries, r.seederConns)
		}
	}
}

func (r *records) seen(address string) {
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	r.mu.Lock()
	r.remotes[address] = true
	r.mu.Unlock()
	if r.outage.Load() {
		r.duringOutage.Add(1)
	}
}

// ---------------------------------------------------------------------------
// Seeders: BitTorrent peers with BEP 10 metadata exchange and peer exchange.

type seeder struct {
	name  string
	fx    *fixture
	rec   *records
	limit *limiter
	pex   []netip.AddrPort
}

func peerMessage(id byte, payload []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+1))
	return append(append(out, id), payload...)
}

func (s *seeder) serve(connection net.Conn) error {
	defer connection.Close()
	s.rec.seen(connection.RemoteAddr().String())
	s.rec.mu.Lock()
	s.rec.seederConns[s.name]++
	s.rec.mu.Unlock()
	connection.SetDeadline(time.Now().Add(120 * time.Second))
	handshake := make([]byte, 68)
	if _, err := io.ReadFull(connection, handshake); err != nil {
		return err
	}
	if string(handshake[:20]) != "\x13BitTorrent protocol" || !bytes.Equal(handshake[28:48], s.fx.hash[:]) {
		return errors.New("bad handshake")
	}
	reply := append([]byte("\x13BitTorrent protocol"), 0, 0, 0, 0, 0, 0x10, 0, 0)
	reply = append(reply, s.fx.hash[:]...)
	reply = append(reply, []byte(fmt.Sprintf("-E2E001-%-12s", s.name))[:20]...)
	reply = append(reply, peerMessage(20, append([]byte{0}, benc(map[string]any{
		"m": map[string]any{"ut_metadata": 3, "ut_pex": 4}, "metadata_size": len(s.fx.info), "v": "e2e seeder",
	})...))...)
	bitfield := make([]byte, (s.fx.pieces()+7)/8)
	for i := 0; i < s.fx.pieces(); i++ {
		bitfield[i/8] |= 0x80 >> (i % 8)
	}
	reply = append(reply, peerMessage(5, bitfield)...)
	if _, err := connection.Write(reply); err != nil {
		return err
	}
	remoteMetadata, remotePex := 0, 0
	for {
		var size [4]byte
		if _, err := io.ReadFull(connection, size[:]); err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(size[:])
		if length > 1<<20 {
			return errors.New("oversized message")
		}
		if length == 0 {
			continue
		}
		message := make([]byte, length)
		if _, err := io.ReadFull(connection, message); err != nil {
			return err
		}
		connection.SetDeadline(time.Now().Add(120 * time.Second))
		switch message[0] {
		case 2: // interested
			if _, err := connection.Write(peerMessage(1, nil)); err != nil {
				return err
			}
		case 6: // request
			if len(message) != 13 {
				return errors.New("bad request")
			}
			piece := int(binary.BigEndian.Uint32(message[1:]))
			begin := int(binary.BigEndian.Uint32(message[5:]))
			size := int(binary.BigEndian.Uint32(message[9:]))
			offset := piece*s.fx.pieceLen + begin
			if size > 1<<17 || offset+size > len(s.fx.data) || begin+size > s.fx.pieceLen {
				return errors.New("request out of range")
			}
			s.limit.wait(size)
			header := binary.BigEndian.AppendUint32(nil, uint32(size+9))
			header = append(header, 7)
			header = append(header, message[1:9]...)
			buffers := net.Buffers{header, s.fx.data[offset : offset+size]}
			if _, err := buffers.WriteTo(connection); err != nil {
				return err
			}
			atomic.AddInt64(&s.rec.seederBytes, int64(size))
		case 20:
			if len(message) < 2 {
				continue
			}
			value, used, err := bdec(message[2:])
			dict, _ := value.(map[string]any)
			if err != nil || dict == nil {
				return errors.New("bad extension message")
			}
			switch message[1] {
			case 0:
				s.rec.mu.Lock()
				s.rec.extHandshakes = append(s.rec.extHandshakes, dict)
				s.rec.mu.Unlock()
				if m, ok := dict["m"].(map[string]any); ok {
					if id, ok := m["ut_metadata"].(int64); ok {
						remoteMetadata = int(id)
					}
					if id, ok := m["ut_pex"].(int64); ok {
						remotePex = int(id)
					}
				}
				if remotePex > 0 && len(s.pex) > 0 {
					var added strings.Builder
					for _, peer := range s.pex {
						added.WriteString(compactPeer(peer))
					}
					pex := benc(map[string]any{"added": added.String(), "added.f": strings.Repeat("\x02", len(s.pex))})
					if _, err := connection.Write(peerMessage(20, append([]byte{byte(remotePex)}, pex...))); err != nil {
						return err
					}
				}
			case 3: // ut_metadata request
				piece, _ := dict["piece"].(int64)
				start := int(piece) * 16384
				if dict["msg_type"] != int64(0) || start < 0 || start >= len(s.fx.info) || remoteMetadata == 0 {
					continue
				}
				payload := append([]byte{byte(remoteMetadata)},
					benc(map[string]any{"msg_type": 1, "piece": piece, "total_size": len(s.fx.info)})...)
				payload = append(payload, s.fx.info[start:min(start+16384, len(s.fx.info))]...)
				if _, err := connection.Write(peerMessage(20, payload)); err != nil {
					return err
				}
			}
			_ = used
		}
	}
}

// ---------------------------------------------------------------------------
// Network abstraction: the same swarm runs inside the provider's netstack
// (VPN modes) or on host loopback (the direct baseline).

type swarmNet interface {
	listenTCP(port uint16) (net.Listener, error)
	listenUDP(port uint16) (net.PacketConn, error)
	host() netip.Addr
}

type tunnelNet struct{ n *netstack.Net }

func (t tunnelNet) listenTCP(port uint16) (net.Listener, error) {
	return t.n.ListenTCPAddrPort(netip.AddrPortFrom(e2eServerIP, port))
}
func (t tunnelNet) listenUDP(port uint16) (net.PacketConn, error) {
	return t.n.ListenUDPAddrPort(netip.AddrPortFrom(e2eServerIP, port))
}
func (tunnelNet) host() netip.Addr { return e2eServerIP }

type loopbackNet struct{}

func (loopbackNet) listenTCP(uint16) (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }
func (loopbackNet) listenUDP(uint16) (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}
func (loopbackNet) host() netip.Addr { return netip.MustParseAddr("127.0.0.1") }

type swarm struct {
	fx       *fixture
	rec      *records
	limit    *limiter
	closers  []io.Closer
	seeders  map[string]netip.AddrPort
	httpAddr netip.AddrPort
	echoAddr netip.AddrPort
	dhtNodes string // compact node info for every DHT node
}

func portOf(address net.Addr) uint16 {
	return netip.MustParseAddrPort(address.String()).Port()
}

func startSwarm(t *testing.T, network swarmNet, fx *fixture) *swarm {
	t.Helper()
	s := &swarm{fx: fx, rec: newRecords(), limit: &limiter{}, seeders: map[string]netip.AddrPort{}}
	t.Cleanup(func() {
		for _, closer := range s.closers {
			closer.Close()
		}
	})
	listen := func(port uint16) net.Listener {
		listener, err := network.listenTCP(port)
		if err != nil {
			t.Fatal(err)
		}
		s.closers = append(s.closers, listener)
		return listener
	}
	// Seeders, one per discovery path; the "http" seeder also gossips "pex".
	listeners := map[string]net.Listener{}
	for index, name := range []string{"http", "udp", "dht", "pex"} {
		listeners[name] = listen(uint16(7001 + index))
		s.seeders[name] = netip.AddrPortFrom(network.host(), portOf(listeners[name].Addr()))
	}
	for name, listener := range listeners {
		peer := &seeder{name: name, fx: fx, rec: s.rec, limit: s.limit}
		if name == "http" {
			peer.pex = []netip.AddrPort{s.seeders["pex"]}
		}
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				go peer.serve(connection)
			}
		}()
	}
	// HTTP tracker (announce + BEP 48 scrape) and web seed on one server.
	web := listen(8000)
	s.httpAddr = netip.AddrPortFrom(network.host(), portOf(web.Addr()))
	mux := http.NewServeMux()
	mux.HandleFunc("/announce", func(w http.ResponseWriter, r *http.Request) {
		s.rec.seen(r.RemoteAddr)
		s.rec.mu.Lock()
		s.rec.httpAnnounces = append(s.rec.httpAnnounces, r.URL.Query())
		s.rec.mu.Unlock()
		w.Write(benc(map[string]any{"interval": 1800, "complete": 7, "incomplete": 3,
			"peers": compactPeer(s.seeders["http"])}))
	})
	mux.HandleFunc("/scrape", func(w http.ResponseWriter, r *http.Request) {
		s.rec.seen(r.RemoteAddr)
		s.rec.mu.Lock()
		s.rec.httpScrapes++
		s.rec.mu.Unlock()
		w.Write(benc(map[string]any{"files": map[string]any{string(fx.hash[:]): map[string]any{
			"complete": 9, "downloaded": 20, "incomplete": 4}}}))
	})
	mux.HandleFunc("/ws/", func(w http.ResponseWriter, r *http.Request) {
		s.rec.seen(r.RemoteAddr)
		path := strings.TrimPrefix(r.URL.Path, "/ws/"+fx.name+"/")
		for _, file := range fx.files {
			if path != strings.Join(file.path, "/") {
				continue
			}
			s.rec.mu.Lock()
			s.rec.webRequests++
			s.rec.mu.Unlock()
			http.ServeContent(&countingWriter{ResponseWriter: w, rec: s.rec, limit: s.limit}, r, "", time.Time{},
				bytes.NewReader(file.data))
			return
		}
		http.NotFound(w, r)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(web)
	s.closers = append(s.closers, server)
	// UDP tracker (BEP 15) and DHT nodes (BEP 5) on the bootstrap ports.
	packet := func(port uint16, handler func([]byte, net.Addr) []byte) netip.AddrPort {
		conn, err := network.listenUDP(port)
		if err != nil {
			t.Fatal(err)
		}
		s.closers = append(s.closers, conn)
		go func() {
			buffer := make([]byte, 65536)
			for {
				n, from, err := conn.ReadFrom(buffer)
				if err != nil {
					return
				}
				s.rec.seen(from.String())
				if reply := handler(buffer[:n], from); reply != nil {
					conn.WriteTo(reply, from)
				}
			}
		}()
		return netip.AddrPortFrom(network.host(), portOf(conn.LocalAddr()))
	}
	packet(6969, s.udpTracker)
	// A small DHT: the bootstrap ports plus more nodes that know each other,
	// enough for the engine's routing table to start searching.
	for index, port := range []uint16{6881, 25401, 6882, 6883, 6884, 6885, 6886, 6887} {
		id := strings.Repeat("\x5a", 19) + string(rune('a'+index))
		address := packet(port, func(request []byte, from net.Addr) []byte { return s.dhtNode(id, request, from) })
		s.rec.mu.Lock()
		s.dhtNodes += id + compactPeer(address)
		s.rec.mu.Unlock()
	}
	s.echoAddr = packet(7007, func(p []byte, _ net.Addr) []byte { return append([]byte(nil), p...) })
	return s
}

type countingWriter struct {
	http.ResponseWriter
	rec   *records
	limit *limiter
}

func (w *countingWriter) Write(data []byte) (int, error) {
	for written := 0; written < len(data); {
		chunk := data[written:min(written+16384, len(data))]
		w.limit.wait(len(chunk))
		n, err := w.ResponseWriter.Write(chunk)
		atomic.AddInt64(&w.rec.webBytes, int64(n))
		written += n
		if err != nil {
			return written, err
		}
	}
	return len(data), nil
}

const udpTrackerConnection = 0x5ee7c0ffee

func (s *swarm) udpTracker(request []byte, _ net.Addr) []byte {
	if len(request) < 16 {
		return nil
	}
	action := binary.BigEndian.Uint32(request[8:])
	reply := binary.BigEndian.AppendUint32(nil, action)
	reply = append(reply, request[12:16]...)
	switch {
	case action == 0 && binary.BigEndian.Uint64(request) == 0x41727101980:
		return binary.BigEndian.AppendUint64(reply, udpTrackerConnection)
	case binary.BigEndian.Uint64(request) != udpTrackerConnection:
		return nil
	case action == 1 && len(request) >= 98 && bytes.Equal(request[16:36], s.fx.hash[:]):
		s.rec.mu.Lock()
		s.rec.udpAnnounces = append(s.rec.udpAnnounces,
			udpAnnounce{ip: binary.BigEndian.Uint32(request[84:]), port: binary.BigEndian.Uint16(request[96:])})
		s.rec.mu.Unlock()
		reply = binary.BigEndian.AppendUint32(reply, 1800)
		reply = binary.BigEndian.AppendUint32(reply, 2) // leechers
		reply = binary.BigEndian.AppendUint32(reply, 8) // seeders
		return append(reply, compactPeer(s.seeders["udp"])...)
	case action == 2 && len(request) >= 36:
		s.rec.mu.Lock()
		s.rec.udpScrapes++
		s.rec.mu.Unlock()
		for range (len(request) - 16) / 20 {
			reply = binary.BigEndian.AppendUint32(reply, 8)
			reply = binary.BigEndian.AppendUint32(reply, 21)
			reply = binary.BigEndian.AppendUint32(reply, 2)
		}
		return reply
	}
	return nil
}

func (s *swarm) dhtNode(id string, request []byte, from net.Addr) []byte {
	value, _, err := bdec(request)
	query, _ := value.(map[string]any)
	if err != nil || query["y"] != "q" {
		return nil
	}
	name, _ := query["q"].(string)
	arguments, _ := query["a"].(map[string]any)
	s.rec.mu.Lock()
	s.rec.dhtQueries[name]++
	s.rec.dhtSources[from.String()] = true
	if name == "announce_peer" {
		port, _ := arguments["port"].(int64)
		if implied, _ := arguments["implied_port"].(int64); implied != 0 {
			port = -1
		}
		s.rec.dhtAnnounces = append(s.rec.dhtAnnounces, port)
	}
	nodes := s.dhtNodes
	s.rec.mu.Unlock()
	response := map[string]any{"id": id}
	switch name {
	case "find_node":
		response["nodes"] = nodes
	case "get_peers":
		response["nodes"] = nodes
		response["token"] = "e2e-token"
		response["values"] = []any{compactPeer(s.seeders["dht"])}
	case "ping", "announce_peer":
	default:
		return nil
	}
	return benc(map[string]any{"t": query["t"], "y": "r", "r": response})
}

// ---------------------------------------------------------------------------
// Provider gateway: public endpoints that DNAT into the tunnel.

func netstackStack(t *testing.T, n *netstack.Net) *stack.Stack {
	t.Helper()
	s := n.Stack()
	if s.CheckLocalAddress(1, ipv4.ProtocolNumber, tcpip.AddrFrom4(e2ePublicIP.As4())) == 0 {
		t.Fatal("provider stack does not own the public address")
	}
	return s
}

type gateway struct {
	t        *testing.T
	stack    *stack.Stack
	net      *netstack.Net
	mu       sync.Mutex
	public   uint16 // provider-assigned public port
	tcpPort  uint16 // internal tunnel ports it maps to
	udpPort  uint16
	tcp      net.Listener
	udp      net.PacketConn
	udpFlows map[string]*gonet.UDPConn
}

func newGateway(t *testing.T, server *wgtest.Server) *gateway {
	g := &gateway{t: t, net: server.Net(), stack: netstackStack(t, server.Net()), udpFlows: map[string]*gonet.UDPConn{}}
	t.Cleanup(func() { g.setMapping(0, 0, 0) })
	return g
}

// setMapping applies a provider port assignment (public 0 removes it).
func (g *gateway) setMapping(public, tcpPort, udpPort uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tcp != nil {
		g.tcp.Close()
		g.udp.Close()
		for _, flow := range g.udpFlows {
			flow.Close()
		}
		g.tcp, g.udp, g.udpFlows = nil, nil, map[string]*gonet.UDPConn{}
	}
	g.public, g.tcpPort, g.udpPort = public, tcpPort, udpPort
	if public == 0 {
		return
	}
	var err error
	if g.tcp, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
		g.t.Fatal(err)
	}
	if g.udp, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
		g.t.Fatal(err)
	}
	go g.acceptTCP(g.tcp, tcpPort)
	go g.relayUDP(g.udp, udpPort)
}

// endpoints are where the outside world reaches the current public port.
func (g *gateway) endpoints() (tcp, udp string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tcp == nil {
		return "", ""
	}
	return g.tcp.Addr().String(), g.udp.LocalAddr().String()
}

func (g *gateway) acceptTCP(listener net.Listener, internal uint16) {
	for {
		outside, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer outside.Close()
			source := portOf(outside.RemoteAddr())
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			inside, err := gonet.DialTCPWithBind(ctx, g.stack,
				tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(e2ePublicIP.As4()), Port: source},
				tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(e2eClientIP.As4()), Port: internal},
				ipv4.ProtocolNumber)
			cancel()
			if err != nil {
				return
			}
			defer inside.Close()
			done := make(chan struct{})
			go func() {
				io.Copy(inside, outside)
				inside.CloseWrite()
				close(done)
			}()
			io.Copy(outside, inside)
			outside.(*net.TCPConn).CloseWrite()
			<-done
		}()
	}
}

func (g *gateway) relayUDP(outside net.PacketConn, internal uint16) {
	buffer := make([]byte, 65536)
	// A flow that failed (e.g. ICMP port unreachable before the client bound
	// its port) is dropped so the next datagram opens a fresh one.
	drop := func(key string, flow *gonet.UDPConn) {
		g.mu.Lock()
		if g.udpFlows[key] == flow {
			delete(g.udpFlows, key)
		}
		g.mu.Unlock()
		flow.Close()
	}
	for {
		n, from, err := outside.ReadFrom(buffer)
		if err != nil {
			return
		}
		key := from.String()
		g.mu.Lock()
		flow := g.udpFlows[key]
		if flow == nil && g.udp == outside {
			flow, err = g.net.DialUDPAddrPort(netip.AddrPortFrom(e2ePublicIP, portOf(from)),
				netip.AddrPortFrom(e2eClientIP, internal))
			if err == nil {
				g.udpFlows[key] = flow
				go func() {
					reply := make([]byte, 65536)
					for {
						n, err := flow.Read(reply)
						if err != nil {
							drop(key, flow)
							return
						}
						outside.WriteTo(reply[:n], from)
					}
				}()
			} else {
				flow = nil
			}
		}
		g.mu.Unlock()
		if flow != nil {
			if _, err := flow.Write(buffer[:n]); err != nil {
				drop(key, flow)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// External peer: a remote BitTorrent client outside the tunnel that reaches
// the engine through the provider's public port and downloads from it.

type externalResult struct {
	source      string
	handshake   map[string]any
	uploadBytes int
	uploadMBps  float64
}

func externalPeer(address string, fx *fixture, pieces int) (externalResult, error) {
	var result externalResult
	connection, err := net.DialTimeout("tcp4", address, 10*time.Second)
	if err != nil {
		return result, err
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(60 * time.Second))
	local := netip.MustParseAddrPort(connection.LocalAddr().String())
	result.source = netip.AddrPortFrom(e2ePublicIP, local.Port()).String()
	hello := append([]byte("\x13BitTorrent protocol"), 0, 0, 0, 0, 0, 0x10, 0, 0)
	hello = append(hello, fx.hash[:]...)
	hello = append(hello, "-EXT001-outside-peer"...)
	hello = append(hello, peerMessage(20, append([]byte{0}, benc(map[string]any{"m": map[string]any{}})...))...)
	hello = append(hello, peerMessage(2, nil)...)
	if _, err := connection.Write(hello); err != nil {
		return result, err
	}
	handshake := make([]byte, 68)
	if _, err := io.ReadFull(connection, handshake); err != nil {
		return result, fmt.Errorf("handshake: %w", err)
	}
	if !bytes.Equal(handshake[28:48], fx.hash[:]) {
		return result, errors.New("wrong info hash")
	}
	const block = 16384
	total := pieces * fx.pieceLen / block
	sent, received := 0, 0
	unchoked := false
	var start time.Time
	for received < total {
		var size [4]byte
		if _, err := io.ReadFull(connection, size[:]); err != nil {
			return result, fmt.Errorf("after %d blocks: %w", received, err)
		}
		message := make([]byte, binary.BigEndian.Uint32(size[:]))
		if _, err := io.ReadFull(connection, message); err != nil {
			return result, err
		}
		if len(message) == 0 {
			continue
		}
		switch message[0] {
		case 1:
			unchoked = true
			start = time.Now()
		case 7:
			piece := int(binary.BigEndian.Uint32(message[1:]))
			begin := int(binary.BigEndian.Uint32(message[5:]))
			offset := piece*fx.pieceLen + begin
			if !bytes.Equal(message[9:], fx.data[offset:offset+len(message)-9]) {
				return result, errors.New("uploaded block is corrupt")
			}
			received++
			result.uploadBytes += len(message) - 9
		case 20:
			if len(message) > 1 && message[1] == 0 {
				value, _, _ := bdec(message[2:])
				result.handshake, _ = value.(map[string]any)
			}
		}
		// Keep at most 12 requests outstanding (the engine allows 16).
		for unchoked && sent < total && sent-received < 12 {
			request := binary.BigEndian.AppendUint32(nil, uint32((sent*block)/fx.pieceLen))
			request = binary.BigEndian.AppendUint32(request, uint32((sent*block)%fx.pieceLen))
			request = binary.BigEndian.AppendUint32(request, block)
			if _, err := connection.Write(peerMessage(6, request)); err != nil {
				return result, err
			}
			sent++
		}
	}
	result.uploadMBps = float64(result.uploadBytes) / (1 << 20) / time.Since(start).Seconds()
	return result, nil
}

// dhtPing sends a KRPC ping to the engine's DHT through a public UDP endpoint.
func dhtPing(address string) error {
	connection, err := net.Dial("udp4", address)
	if err != nil {
		return err
	}
	defer connection.Close()
	query := benc(map[string]any{"t": "pi", "y": "q", "q": "ping", "a": map[string]any{"id": strings.Repeat("E", 20)}})
	reply := make([]byte, 1500)
	for attempt := 0; attempt < 60; attempt++ {
		connection.Write(query)
		connection.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := connection.Read(reply)
		if err != nil {
			continue
		}
		value, _, err := bdec(reply[:n])
		response, _ := value.(map[string]any)
		if err == nil && response["t"] == "pi" && response["y"] == "r" {
			return nil
		}
	}
	return errors.New("no DHT response through the forwarded UDP port")
}

// ---------------------------------------------------------------------------
// Sidecar supervisor: runs the production sidecar the way the PS5 payload
// does, re-reading the app-written settings on every start and stopping
// when the app posts /stop (a port-mapping change).

type supervisor struct {
	t       *testing.T
	config  []byte
	dir     string
	gateway *gateway
	pause   chan chan struct{} // send a resume channel to cut the tunnel until it closes
	started chan sidecarSettings
	stops   atomic.Int32
	// maxConnections, when set, overrides the app's SOCKS capacity so a test
	// can exhaust it deterministically.
	maxConnections int
}

func (s *supervisor) run(ctx context.Context) {
	path := filepath.Join(s.dir, "wg-sidecar.conf")
	// The app validates the installed configuration before it trusts a sidecar.
	if err := os.WriteFile(filepath.Join(s.dir, "wg.conf"), s.config, 0o600); err != nil {
		s.t.Error(err)
		return
	}
	for ctx.Err() == nil {
		settings, err := loadSettings(path)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if s.maxConnections > 0 {
			settings.maxConnections = s.maxConnections
		}
		active := &tunnel{}
		if err := active.replace(bytes.Clone(s.config)); err != nil {
			s.t.Error(err)
			return
		}
		var instance *sidecar
		for deadline := time.Now().Add(5 * time.Second); ; {
			if instance, err = startSidecar(active, settings, defaultAPIAddress, defaultProxyAddress); err == nil ||
				time.Now().After(deadline) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			s.t.Error(err)
			return
		}
		if s.gateway != nil {
			if settings.forwardedPort != 0 {
				s.gateway.setMapping(settings.forwardedPort, settings.tcpPort(), settings.udpPort())
			} else {
				s.gateway.setMapping(0, 0, 0)
			}
		}
		select {
		case s.started <- settings:
		default:
		}
		var resume chan struct{}
		select {
		case <-ctx.Done():
		case <-instance.api.stop:
			s.stops.Add(1)
		case resume = <-s.pause:
		}
		instance.shutdown()
		if resume != nil {
			<-resume
		}
	}
}

// ---------------------------------------------------------------------------
// Scenarios

type e2eEnv struct {
	native, preload, report string
}

func e2eEnvironment(t *testing.T) e2eEnv {
	native := os.Getenv("STREMIO_TORRENT_WG_TEST")
	if native == "" || testing.Short() {
		t.Skip("run tests/run_torrent_wireguard_tests.py")
	}
	return e2eEnv{native: native, preload: os.Getenv("STREMIO_EGRESS_AUDIT"), report: os.Getenv("STREMIO_E2E_REPORT")}
}

func waitFile(t *testing.T, path string, timeout time.Duration, exited <-chan error) string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		if data, err := os.ReadFile(path); err == nil {
			return string(data)
		}
		select {
		case err := <-exited:
			t.Fatalf("native harness exited before %s: %v", filepath.Base(path), err)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", filepath.Base(path))
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func writeMarker(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name+".tmp"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, name+".tmp"), filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func fileDigests(fx *fixture) string {
	var sums []string
	for _, file := range fx.files {
		sum := sha1.Sum(file.data)
		sums = append(sums, hex.EncodeToString(sum[:]))
	}
	return strings.Join(sums, ",")
}

type nativeRun struct {
	dir    string
	exited chan error
	output *bytes.Buffer
	result string
}

func startNative(t *testing.T, env e2eEnv, fx *fixture, mode string, sources []string, extra ...string) *nativeRun {
	t.Helper()
	run := &nativeRun{dir: t.TempDir(), exited: make(chan error, 1), output: &bytes.Buffer{}}
	run.result = filepath.Join(run.dir, "result.json")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	command := exec.CommandContext(ctx, env.native, run.dir)
	command.Env = append(os.Environ(), "STREMIO_E2E_MODE="+mode, "STREMIO_E2E_HASH="+hex.EncodeToString(fx.hash[:]),
		"STREMIO_E2E_SOURCES="+strings.Join(sources, "\n"), "STREMIO_E2E_FILE_SHA1="+fileDigests(fx),
		"STREMIO_E2E_RESULT="+run.result, "ASAN_OPTIONS=detect_leaks=0")
	command.Env = append(command.Env, extra...)
	if mode != "direct" && env.preload != "" {
		command.Env = append(command.Env, "LD_PRELOAD="+env.preload,
			"STREMIO_EGRESS_LOG="+filepath.Join(run.dir, "egress.log"))
	}
	command.Stdout, command.Stderr = run.output, run.output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { run.exited <- command.Wait() }()
	t.Cleanup(func() {
		if t.Failed() || os.Getenv("STREMIO_E2E_VERBOSE") != "" {
			t.Logf("native output:\n%s", run.output.String())
		}
	})
	return run
}

func (run *nativeRun) finish(t *testing.T) map[string]any {
	t.Helper()
	select {
	case err := <-run.exited:
		if err != nil {
			t.Fatalf("native harness failed: %v", err)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("native harness did not exit")
	}
	data, err := os.ReadFile(run.result)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("result %s: %v", data, err)
	}
	if log, err := os.ReadFile(filepath.Join(run.dir, "egress.log")); err == nil && len(log) > 0 {
		t.Fatalf("direct egress or system DNS attempted in VPN mode:\n%s", log)
	}
	return result
}

func writeReport(t *testing.T, env e2eEnv, mode string, result map[string]any) {
	t.Helper()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	result["go_process_heap_mib"] = float64(memory.HeapInuse) / (1 << 20)
	result["go_process_sys_mib"] = float64(memory.Sys) / (1 << 20)
	data, _ := json.MarshalIndent(result, "", "  ")
	t.Logf("%s: %s", mode, data)
	if env.report != "" {
		if err := os.WriteFile(filepath.Join(env.report, mode+".json"), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func startProvider(t *testing.T) (*wgtest.Server, []byte) {
	t.Helper()
	keys := make([]wgtest.Key, 3)
	for i := range keys {
		var err error
		if keys[i], err = wgtest.NewKey(); err != nil {
			t.Fatal(err)
		}
	}
	server, err := wgtest.Start(wgtest.Options{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), ServerIP: e2eServerIP, ClientIP: e2eClientIP,
		ServerKey: keys[0], ClientKey: keys[1], Preshared: keys[2].Private,
		ExtraAddresses: []netip.Addr{e2ePublicIP},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server, []byte(server.ClientConfig(netip.MustParseAddr("127.0.0.1")))
}

func vpnSources(s *swarm) []string {
	return []string{
		"tracker:http://" + s.httpAddr.String() + "/announce",
		"tracker:udp://" + netip.AddrPortFrom(e2eServerIP, 6969).String() + "/announce",
		"webseed:http://" + s.httpAddr.String() + "/ws/",
	}
}

// TestTorrentOverWireGuardForwarded: provider with port forwarding. Covers
// metadata, every discovery path, web seeds, inbound TCP upload and inbound
// DHT through the public port, tunnel interruption and a mapping change.
func TestTorrentOverWireGuardForwarded(t *testing.T) {
	env := e2eEnvironment(t)
	fx := newFixture()
	server, config := startProvider(t)
	sw := startSwarm(t, tunnelNet{server.Net()}, fx)
	gw := newGateway(t, server)
	run := startNative(t, env, fx, "forwarded", vpnSources(sw))
	ctx, cancel := context.WithCancel(context.Background())
	sup := &supervisor{t: t, config: config, dir: run.dir, gateway: gw,
		pause: make(chan chan struct{}), started: make(chan sidecarSettings, 4)}
	supervised := make(chan struct{})
	go func() { sup.run(ctx); close(supervised) }()
	defer func() { cancel(); <-supervised }()

	waitFile(t, filepath.Join(run.dir, "phase1"), 150*time.Second, run.exited)
	tcpPublic, udpPublic := gw.endpoints()
	if tcpPublic == "" {
		t.Fatal("provider mapping missing")
	}
	upload, err := externalPeer(tcpPublic, fx, 8)
	if err != nil {
		t.Fatalf("external peer via public port: %v", err)
	}
	if port, _ := upload.handshake["p"].(int64); port != 51413 {
		t.Fatalf("engine advertised port %v to peers, want the public 51413", upload.handshake["p"])
	}
	for _, key := range []string{"yourip", "ipv4", "ipv6"} {
		if _, ok := upload.handshake[key]; ok {
			t.Fatalf("engine published %q in its extension handshake", key)
		}
	}
	writeMarker(t, run.dir, "external-peer", upload.source)
	if err := dhtPing(udpPublic); err != nil {
		t.Fatal(err)
	}

	// Interruption during an active (throttled) transfer.
	waitFile(t, filepath.Join(run.dir, "throttle-request"), 60*time.Second, run.exited)
	sw.limit.rate.Store(1 << 20)
	writeMarker(t, run.dir, "throttle-on", "")
	waitFile(t, filepath.Join(run.dir, "interrupt-now"), 60*time.Second, run.exited)
	resume := make(chan struct{})
	sup.pause <- resume
	blockedState := waitFile(t, filepath.Join(run.dir, "blocked"), 30*time.Second, run.exited)
	sw.rec.outage.Store(true)
	time.Sleep(2 * time.Second) // nothing may reach the swarm while the tunnel is down
	sw.rec.outage.Store(false)
	if n := sw.rec.duringOutage.Load(); n != 0 {
		t.Fatalf("%d swarm contacts while the tunnel was down", n)
	}
	sw.limit.rate.Store(0)
	close(resume)
	writeMarker(t, run.dir, "restored", "")
	waitFile(t, filepath.Join(run.dir, "phase2"), 150*time.Second, run.exited)

	// Provider mapping change: the app restarts the sidecar with new ports.
	waitFile(t, filepath.Join(run.dir, "remapped"), 60*time.Second, run.exited)
	newTCP, newUDP := gw.endpoints()
	if newTCP == tcpPublic || newTCP == "" {
		t.Fatal("gateway did not apply the new mapping")
	}
	if _, err := net.DialTimeout("tcp4", tcpPublic, time.Second); err == nil {
		t.Fatal("old public port still forwards")
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
	if old, err := server.Net().DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(e2eClientIP, 51414)); err == nil {
		old.Close()
		dialCancel()
		t.Fatal("old tunnel-side listener still accepts")
	}
	dialCancel()
	second, err := externalPeer(newTCP, fx, 1)
	if err != nil {
		t.Fatalf("external peer after remap: %v", err)
	}
	if port, _ := second.handshake["p"].(int64); port != 51420 {
		t.Fatalf("engine advertised %v after remap", second.handshake["p"])
	}
	// DHT discovery and announce restart with every tunnel change; allow the
	// restarted DHT to finish before the engine is released.
	sw.rec.waitFor(t, 90*time.Second, "DHT peer discovery and announce", func() bool {
		return sw.rec.seederConns["dht"] > 0 && len(sw.rec.dhtAnnounces) > 0
	})
	writeMarker(t, run.dir, "external-peer-2", second.source)
	if err := dhtPing(newUDP); err != nil {
		t.Fatalf("after remap: %v", err)
	}
	result := run.finish(t)

	rec := sw.rec
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for address := range rec.remotes {
		if address != e2eClientIP.String() {
			t.Fatalf("swarm saw source %s; only the tunnel address may appear", address)
		}
	}
	for _, name := range []string{"http", "udp", "dht", "pex"} {
		if rec.seederConns[name] == 0 {
			t.Fatalf("no connection to the %s-discovered seeder (dht %v from %v)", name, rec.dhtQueries, rec.dhtSources)
		}
	}
	if len(rec.httpAnnounces) == 0 || rec.httpScrapes == 0 || len(rec.udpAnnounces) == 0 || rec.udpScrapes == 0 {
		t.Fatalf("tracker traffic missing: http %d/%d udp %d/%d", len(rec.httpAnnounces), rec.httpScrapes,
			len(rec.udpAnnounces), rec.udpScrapes)
	}
	for _, query := range rec.httpAnnounces {
		if _, ok := query["ip"]; ok {
			t.Fatal("HTTP announce published an IP address")
		}
		if port := query.Get("port"); port != "51413" && port != "51420" && port != "0" {
			t.Fatalf("HTTP announce port %s", port)
		}
	}
	for _, announce := range rec.udpAnnounces {
		if announce.ip != 0 || (announce.port != 51413 && announce.port != 51420 && announce.port != 0) {
			t.Fatalf("UDP announce ip=%x port=%d", announce.ip, announce.port)
		}
	}
	if rec.dhtQueries["get_peers"] == 0 || rec.dhtQueries["ping"]+rec.dhtQueries["find_node"] == 0 {
		t.Fatalf("DHT bootstrap/search missing: %v", rec.dhtQueries)
	}
	for _, port := range rec.dhtAnnounces {
		if port != 51413 && port != 51420 {
			t.Fatalf("DHT announce_peer port %d", port)
		}
	}
	for source := range rec.dhtSources {
		port := netip.MustParseAddrPort(source).Port()
		if port != 51415 && port != 51422 {
			t.Fatalf("DHT traffic from %s, not the stable tunnel-side UDP port", source)
		}
	}
	if rec.webBytes == 0 || rec.webRequests == 0 {
		t.Fatal("web seed unused")
	}
	if sup.stops.Load() == 0 {
		t.Fatal("mapping change did not restart the sidecar")
	}
	result["blocked_state"] = blockedState
	result["upload_mib_s"] = upload.uploadMBps
	result["upload_bytes"] = upload.uploadBytes
	result["dht_queries"] = rec.dhtQueries
	result["dht_announces"] = len(rec.dhtAnnounces)
	result["dht_announce_ports"] = rec.dhtAnnounces
	result["web_requests"] = rec.webRequests
	result["seeder_connections"] = rec.seederConns
	writeReport(t, env, "forwarded", result)
}

// TestTorrentOverWireGuardOutgoingOnly: provider without port forwarding.
// Everything but inbound works, and nothing claims to be reachable.
func TestTorrentOverWireGuardOutgoingOnly(t *testing.T) {
	env := e2eEnvironment(t)
	fx := newFixture()
	server, config := startProvider(t)
	sw := startSwarm(t, tunnelNet{server.Net()}, fx)
	run := startNative(t, env, fx, "outgoing", vpnSources(sw))
	ctx, cancel := context.WithCancel(context.Background())
	sup := &supervisor{t: t, config: config, dir: run.dir, pause: make(chan chan struct{}),
		started: make(chan sidecarSettings, 4)}
	supervised := make(chan struct{})
	go func() { sup.run(ctx); close(supervised) }()
	defer func() { cancel(); <-supervised }()
	waitFile(t, filepath.Join(run.dir, "phase1"), 150*time.Second, run.exited)
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
	for _, port := range []uint16{51413, 51414, 6881} {
		if c, err := server.Net().DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(e2eClientIP, port)); err == nil {
			c.Close()
			t.Fatalf("tunnel-side listener on %d without port forwarding", port)
		}
	}
	dialCancel()
	sw.rec.waitFor(t, 90*time.Second, "DHT peer discovery", func() bool {
		return sw.rec.dhtQueries["get_peers"] > 0 && sw.rec.seederConns["dht"] > 0
	})
	writeMarker(t, run.dir, "external-peer", "")
	waitFile(t, filepath.Join(run.dir, "throttle-request"), 60*time.Second, run.exited)
	sw.limit.rate.Store(1 << 20)
	writeMarker(t, run.dir, "throttle-on", "")
	waitFile(t, filepath.Join(run.dir, "interrupt-now"), 60*time.Second, run.exited)
	resume := make(chan struct{})
	sup.pause <- resume
	waitFile(t, filepath.Join(run.dir, "blocked"), 30*time.Second, run.exited)
	sw.limit.rate.Store(0)
	close(resume)
	writeMarker(t, run.dir, "restored", "")
	result := run.finish(t)
	sw.rec.mu.Lock()
	defer sw.rec.mu.Unlock()
	for _, query := range sw.rec.httpAnnounces {
		if query.Get("port") != "0" {
			t.Fatalf("outgoing-only announce advertised port %s", query.Get("port"))
		}
	}
	for _, announce := range sw.rec.udpAnnounces {
		if announce.port != 0 {
			t.Fatalf("outgoing-only UDP announce port %d", announce.port)
		}
	}
	if len(sw.rec.dhtAnnounces) != 0 {
		t.Fatal("outgoing-only DHT announced a port")
	}
	if sw.rec.dhtQueries["get_peers"] == 0 || sw.rec.seederConns["dht"] == 0 {
		t.Fatal("outgoing-only DHT search did not find peers")
	}
	writeReport(t, env, "outgoing", result)
}

// TestTorrentDirectBaseline is the same workload with the VPN off: the
// comparison point for throughput, latency, CPU and memory.
func TestTorrentDirectBaseline(t *testing.T) {
	env := e2eEnvironment(t)
	fx := newFixture()
	sw := startSwarm(t, loopbackNet{}, fx)
	var peers []string
	for _, address := range sw.seeders {
		peers = append(peers, address.String())
	}
	run := startNative(t, env, fx, "direct", []string{"webseed:http://" + sw.httpAddr.String() + "/ws/"},
		"STREMIO_E2E_PEERS="+strings.Join(peers, ","), "STREMIO_E2E_UDP_ECHO="+sw.echoAddr.String())
	port := waitFile(t, filepath.Join(run.dir, "phase1"), 150*time.Second, run.exited)
	upload, err := externalPeer("127.0.0.1:"+port, fx, 8)
	if err != nil {
		t.Fatalf("external peer: %v", err)
	}
	writeMarker(t, run.dir, "external-peer", upload.source)
	result := run.finish(t)
	result["upload_mib_s"] = upload.uploadMBps
	result["upload_bytes"] = upload.uploadBytes
	writeReport(t, env, "direct", result)
}
