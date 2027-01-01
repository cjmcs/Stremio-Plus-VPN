// Package wgtest is a controlled WireGuard peer for integration tests and the
// PS5 diagnostic payload. It runs real WireGuard (wireguard-go) and serves a
// fixed set of test services on its tunnel address, either in a userspace
// netstack or, in services-only mode, on a host address such as a kernel
// wg-quick interface.
package wgtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/netstack"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// Service ports on the server's tunnel address.
const (
	PortEcho      = 7  // TCP and UDP echo
	PortEcho2     = 8  // second UDP echo, for multi-destination checks
	PortSource    = 9  // TCP: client sends an 8-byte length, server streams that many bytes
	PortSink      = 10 // TCP: server counts bytes until EOF and replies with an 8-byte count
	PortCallback  = 11 // TCP: "tcp|udp <port> <hex token>\n" makes the server connect back
	PortDNS       = 53 // UDP DNS: every A query resolves to the server's tunnel address
	MaxTransfer   = 1 << 30
	callbackLimit = 64
)

// Key is a Curve25519 key pair in WireGuard's base64 form.
type Key struct {
	Private string
	Public  string
}

func NewKey() (Key, error) {
	var private [32]byte
	if _, err := rand.Read(private[:]); err != nil {
		return Key{}, err
	}
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	public, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return Key{}, err
	}
	return Key{Private: base64.StdEncoding.EncodeToString(private[:]),
		Public: base64.StdEncoding.EncodeToString(public)}, nil
}

// Network abstracts where the services listen: a netstack or the host.
type Network interface {
	ListenTCP(netip.AddrPort) (net.Listener, error)
	ListenUDP(netip.AddrPort) (net.PacketConn, error)
	DialTCP(context.Context, netip.AddrPort) (net.Conn, error)
	DialUDP(netip.AddrPort) (net.Conn, error)
}

type netstackNetwork struct{ net *netstack.Net }

func (n netstackNetwork) ListenTCP(a netip.AddrPort) (net.Listener, error) {
	return n.net.ListenTCPAddrPort(a)
}
func (n netstackNetwork) ListenUDP(a netip.AddrPort) (net.PacketConn, error) {
	return n.net.ListenUDPAddrPort(a)
}
func (n netstackNetwork) DialTCP(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	return n.net.DialContextTCPAddrPort(ctx, a)
}
func (n netstackNetwork) DialUDP(a netip.AddrPort) (net.Conn, error) {
	return n.net.DialUDPAddrPort(netip.AddrPort{}, a)
}

// HostNetwork serves on an address of the host, e.g. a wg-quick interface.
type HostNetwork struct{}

func (HostNetwork) ListenTCP(a netip.AddrPort) (net.Listener, error) {
	return net.Listen("tcp4", a.String())
}
func (HostNetwork) ListenUDP(a netip.AddrPort) (net.PacketConn, error) {
	return net.ListenPacket("udp4", a.String())
}
func (HostNetwork) DialTCP(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp4", a.String())
}
func (HostNetwork) DialUDP(a netip.AddrPort) (net.Conn, error) {
	return net.Dial("udp4", a.String())
}

// Options describe a userspace test server and its single client peer.
type Options struct {
	Listen    netip.AddrPort // physical UDP address for WireGuard (port 0 picks one)
	ServerIP  netip.Addr     // server tunnel address, e.g. 10.99.0.1
	ClientIP  netip.Addr     // client tunnel address, e.g. 10.99.0.2
	ServerKey Key
	ClientKey Key
	MTU       int
	Preshared string // optional base64 preshared key
	// Additional addresses owned by the server's netstack, e.g. the public
	// address a test provider gateway uses as the source of forwarded traffic.
	ExtraAddresses []netip.Addr
}

// Server is a running controlled WireGuard peer.
type Server struct {
	options  Options
	device   *device.Device
	services *Services
	net      *netstack.Net
	port     uint16
}

// Net is the server's userspace network stack (its tunnel side).
func (server *Server) Net() *netstack.Net { return server.net }

func (server *Server) ListenTCP(port uint16) (net.Listener, error) {
	return server.services.network.ListenTCP(netip.AddrPortFrom(server.options.ServerIP, port))
}

func Start(options Options) (*Server, error) {
	if options.MTU == 0 {
		options.MTU = 1420
	}
	addresses := append([]netip.Addr{options.ServerIP}, options.ExtraAddresses...)
	tunDevice, tunnelNet, err := netstack.CreateNetTUN(addresses, nil, options.MTU)
	if err != nil {
		return nil, err
	}
	wg := device.NewDevice(tunDevice, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	var uapi strings.Builder
	fmt.Fprintf(&uapi, "private_key=%s\nlisten_port=%d\nreplace_peers=true\npublic_key=%s\n",
		hexKey(options.ServerKey.Private), options.Listen.Port(), hexKey(options.ClientKey.Public))
	if options.Preshared != "" {
		fmt.Fprintf(&uapi, "preshared_key=%s\n", hexKey(options.Preshared))
	}
	fmt.Fprintf(&uapi, "replace_allowed_ips=true\nallowed_ip=%s/32\n", options.ClientIP)
	if err := wg.IpcSet(uapi.String()); err != nil {
		wg.Close()
		return nil, err
	}
	if err := wg.Up(); err != nil {
		wg.Close()
		return nil, err
	}
	port, err := listenPort(wg)
	if err != nil {
		wg.Close()
		return nil, err
	}
	services, err := StartServices(netstackNetwork{tunnelNet}, options.ServerIP, options.ClientIP)
	if err != nil {
		wg.Close()
		return nil, err
	}
	return &Server{options: options, device: wg, services: services, net: tunnelNet, port: port}, nil
}

func listenPort(wg *device.Device) (uint16, error) {
	state, err := wg.IpcGet()
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(state, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.Atoi(value)
			return uint16(port), err
		}
	}
	return 0, errors.New("listen port unavailable")
}

// Port is the bound WireGuard UDP port.
func (server *Server) Port() uint16 { return server.port }

// SetDown simulates a tunnel interruption by stopping the server's device.
func (server *Server) SetDown() error { return server.device.Down() }

// SetUp restores the device after SetDown.
func (server *Server) SetUp() error { return server.device.Up() }

// SetDNSFailure makes the tunnel DNS service answer every query with SERVFAIL.
func (server *Server) SetDNSFailure(fail bool) { server.services.dnsFail.Store(fail) }

// DropAAAA simulates a DNS server that answers A queries but ignores AAAA.
func (server *Server) DropAAAA() { server.services.dropAAAA.Store(true) }

func (server *Server) Close() {
	server.services.Close()
	server.device.Close()
}

// ClientConfig is the standard wg-quick configuration for the client peer.
func (server *Server) ClientConfig(endpointHost netip.Addr) string {
	var out strings.Builder
	fmt.Fprintf(&out, "[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\nMTU = %d\n\n",
		server.options.ClientKey.Private, server.options.ClientIP, server.options.ServerIP, server.options.MTU)
	fmt.Fprintf(&out, "[Peer]\nPublicKey = %s\n", server.options.ServerKey.Public)
	if server.options.Preshared != "" {
		fmt.Fprintf(&out, "PresharedKey = %s\n", server.options.Preshared)
	}
	fmt.Fprintf(&out, "Endpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
		netip.AddrPortFrom(endpointHost, server.port))
	return out.String()
}

func hexKey(value string) string {
	key, _ := base64.StdEncoding.DecodeString(value)
	return hex.EncodeToString(key)
}

// Services are the test endpoints reachable at the server's tunnel address.
type Services struct {
	network  Network
	serverIP netip.Addr
	clientIP netip.Addr
	ctx      context.Context
	cancel   context.CancelFunc
	closers  []io.Closer
	wg       sync.WaitGroup
	slots    chan struct{}
	dnsFail  atomic.Bool
	dropAAAA atomic.Bool
}

func StartServices(network Network, serverIP, clientIP netip.Addr) (*Services, error) {
	ctx, cancel := context.WithCancel(context.Background())
	services := &Services{network: network, serverIP: serverIP, clientIP: clientIP,
		ctx: ctx, cancel: cancel, slots: make(chan struct{}, callbackLimit)}
	tcp := map[uint16]func(net.Conn){
		PortEcho:   func(c net.Conn) { _, _ = io.Copy(c, c) },
		PortSource: services.source, PortSink: services.sink, PortCallback: services.callback,
	}
	for port, handler := range tcp {
		listener, err := network.ListenTCP(netip.AddrPortFrom(serverIP, port))
		if err != nil {
			services.Close()
			return nil, err
		}
		services.closers = append(services.closers, listener)
		services.wg.Add(1)
		go services.acceptLoop(listener, handler)
	}
	udp := map[uint16]func([]byte) []byte{
		PortEcho:  func(p []byte) []byte { return p },
		PortEcho2: func(p []byte) []byte { return append([]byte("echo2:"), p...) },
		PortDNS:   services.dns,
	}
	for port, handler := range udp {
		packet, err := network.ListenUDP(netip.AddrPortFrom(serverIP, port))
		if err != nil {
			services.Close()
			return nil, err
		}
		services.closers = append(services.closers, packet)
		services.wg.Add(1)
		go services.packetLoop(packet, handler)
	}
	return services, nil
}

func (services *Services) Close() {
	services.cancel()
	for _, closer := range services.closers {
		_ = closer.Close()
	}
	services.wg.Wait()
}

func (services *Services) acceptLoop(listener net.Listener, handler func(net.Conn)) {
	defer services.wg.Done()
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case services.slots <- struct{}{}:
		default:
			_ = connection.Close()
			continue
		}
		services.wg.Add(1)
		go func() {
			defer services.wg.Done()
			defer func() { <-services.slots }()
			defer connection.Close()
			stop := context.AfterFunc(services.ctx, func() { _ = connection.Close() })
			defer stop()
			handler(connection)
		}()
	}
}

func (services *Services) packetLoop(packet net.PacketConn, handler func([]byte) []byte) {
	defer services.wg.Done()
	buffer := make([]byte, 65535)
	for {
		n, from, err := packet.ReadFrom(buffer)
		if err != nil {
			return
		}
		if reply := handler(buffer[:n]); reply != nil {
			_, _ = packet.WriteTo(reply, from)
		}
	}
}

func (services *Services) source(c net.Conn) {
	var length [8]byte
	if _, err := io.ReadFull(c, length[:]); err != nil {
		return
	}
	remaining := binary.BigEndian.Uint64(length[:])
	if remaining > MaxTransfer {
		return
	}
	chunk := make([]byte, 64*1024)
	for remaining > 0 {
		n := uint64(len(chunk))
		if remaining < n {
			n = remaining
		}
		if _, err := c.Write(chunk[:n]); err != nil {
			return
		}
		remaining -= n
	}
}

func (services *Services) sink(c net.Conn) {
	count, _ := io.Copy(io.Discard, c)
	var reply [8]byte
	binary.BigEndian.PutUint64(reply[:], uint64(count))
	_, _ = c.Write(reply[:])
}

// callback connects back to the client's tunnel address, standing in for a
// remote peer that reaches the provider-forwarded port.
func (services *Services) callback(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReaderSize(c, 256).ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(line)
	if len(fields) != 3 {
		_, _ = c.Write([]byte("err\n"))
		return
	}
	port, err := strconv.Atoi(fields[1])
	token, tokenErr := hex.DecodeString(fields[2])
	if err != nil || port < 1 || port > 65535 || tokenErr != nil || len(token) == 0 || len(token) > 64 {
		_, _ = c.Write([]byte("err\n"))
		return
	}
	target := netip.AddrPortFrom(services.clientIP, uint16(port))
	ctx, cancel := context.WithTimeout(services.ctx, 10*time.Second)
	defer cancel()
	switch fields[0] {
	case "tcp":
		back, err := services.network.DialTCP(ctx, target)
		if err != nil {
			_, _ = c.Write([]byte("err\n"))
			return
		}
		defer back.Close()
		_, err = back.Write(token)
		reply := make([]byte, len(token))
		_ = back.SetReadDeadline(time.Now().Add(10 * time.Second))
		if err == nil {
			_, err = io.ReadFull(back, reply)
		}
		if err != nil || !bytes.Equal(reply, token) {
			_, _ = c.Write([]byte("err\n"))
			return
		}
	case "udp":
		back, err := services.network.DialUDP(target)
		if err != nil {
			_, _ = c.Write([]byte("err\n"))
			return
		}
		defer back.Close()
		for i := 0; i < 3; i++ {
			if _, err := back.Write(token); err != nil {
				_, _ = c.Write([]byte("err\n"))
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	default:
		_, _ = c.Write([]byte("err\n"))
		return
	}
	_, _ = c.Write([]byte("ok\n"))
}

func (services *Services) dns(query []byte) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	if question.Type == dnsmessage.TypeAAAA && services.dropAAAA.Load() {
		return nil
	}
	rcode := dnsmessage.RCodeSuccess
	if services.dnsFail.Load() {
		rcode = dnsmessage.RCodeServerFailure
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true,
		Authoritative: true, RecursionDesired: header.RecursionDesired, RecursionAvailable: true, RCode: rcode})
	builder.EnableCompression()
	if builder.StartQuestions() != nil || builder.Question(question) != nil || builder.StartAnswers() != nil {
		return nil
	}
	if rcode == dnsmessage.RCodeSuccess && question.Type == dnsmessage.TypeA && question.Class == dnsmessage.ClassINET {
		resource := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
		if builder.AResource(resource, dnsmessage.AResource{A: services.serverIP.As4()}) != nil {
			return nil
		}
	}
	reply, err := builder.Finish()
	if err != nil {
		return nil
	}
	return reply
}
