package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	socksHandshakeTimeout = 20 * time.Second
	socksDialTimeout      = 15 * time.Second
	proxyIdleTimeout      = 5 * time.Minute
	inboundHandoffTimeout = 5 * time.Second
)

type tcpDialer interface {
	dial(context.Context, string) (net.Conn, error)
}

// socksServer is the single local data-plane entry point. Outgoing TCP uses
// CONNECT, tunnel-side inbound TCP uses BIND and UDP uses UDP ASSOCIATE.
type socksServer struct {
	tunnel       *tunnel
	dialer       tcpDialer
	settings     sidecarSettings
	inbound      *inboundHub
	associations chan struct{}
}

func newSOCKSServer(active *tunnel, dialer tcpDialer, settings sidecarSettings) *socksServer {
	server := &socksServer{
		tunnel: active, dialer: dialer, settings: settings,
		associations: make(chan struct{}, settings.maxAssociations),
	}
	if port := settings.tcpPort(); port != 0 {
		server.inbound = &inboundHub{tunnel: active, port: port, limit: settings.maxInbound}
	}
	return server
}

func (server *socksServer) serve(listener net.Listener) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	permits := make(chan struct{}, server.settings.maxConnections)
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
			if server.inbound != nil {
				server.inbound.close()
			}
			return
		}
		select {
		case permits <- struct{}{}:
		default:
			server.tunnel.rejected.Add(1)
			_ = client.Close()
			continue
		}
		clientsMu.Lock()
		clients[client] = struct{}{}
		clientsMu.Unlock()
		server.tunnel.connections.Add(1)
		server.tunnel.accepted.Add(1)
		clientsWG.Add(1)
		go func() {
			defer func() { <-permits }()
			defer clientsWG.Done()
			defer server.tunnel.connections.Add(-1)
			defer func() {
				clientsMu.Lock()
				delete(clients, client)
				clientsMu.Unlock()
			}()
			server.handle(ctx, client)
		}()
	}
}

func (server *socksServer) authenticate(client net.Conn) bool {
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return false
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return false
	}
	offered := false
	for _, method := range methods {
		offered = offered || method == 2
	}
	if !offered {
		_, _ = client.Write([]byte{5, 0xff})
		return false
	}
	if _, err := client.Write([]byte{5, 2}); err != nil {
		return false
	}
	// RFC 1929 username/password sub-negotiation.
	var header [2]byte
	if _, err := io.ReadFull(client, header[:]); err != nil || header[0] != 1 || header[1] == 0 {
		return false
	}
	username := make([]byte, int(header[1]))
	if _, err := io.ReadFull(client, username); err != nil {
		return false
	}
	var length [1]byte
	if _, err := io.ReadFull(client, length[:]); err != nil || length[0] == 0 {
		return false
	}
	password := make([]byte, int(length[0]))
	if _, err := io.ReadFull(client, password); err != nil {
		return false
	}
	ok := string(username) == socksUsername && server.settings.tokenMatches(password)
	clear(password)
	if !ok {
		_, _ = client.Write([]byte{1, 1})
		return false
	}
	_, err := client.Write([]byte{1, 0})
	return err == nil
}

func (server *socksServer) handle(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	if !server.authenticate(client) {
		return
	}
	var request [4]byte
	if _, err := io.ReadFull(client, request[:]); err != nil || request[0] != 5 || request[2] != 0 {
		return
	}
	command := request[1]
	if command != 1 && command != 2 && command != 3 {
		_ = writeSOCKSReply(client, 7)
		return
	}
	if request[3] == 4 {
		_ = writeSOCKSReply(client, 8)
		return
	}
	host, err := readSOCKSHost(client, request[3])
	if err != nil {
		_ = writeSOCKSReply(client, 8)
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(client, portBytes[:]); err != nil {
		return
	}
	port := uint16(portBytes[0])<<8 | uint16(portBytes[1])
	if host == "" || (command == 1 && port == 0) {
		_ = writeSOCKSReply(client, 8)
		return
	}
	_ = client.SetDeadline(time.Time{})
	switch command {
	case 1:
		server.connect(ctx, client, host, port)
	case 2:
		server.bind(ctx, client)
	case 3:
		server.associate(ctx, client, host, port)
	}
}

func (server *socksServer) connect(ctx context.Context, client net.Conn, host string, port uint16) {
	// Relayed connections belong to the tunnel generation they were opened
	// on and close when it is replaced or removed.
	var tunnelCtx context.Context
	if server.dialer == tcpDialer(server.tunnel) {
		if _, tunnelCtx, _ = server.tunnel.current(); tunnelCtx == nil {
			server.tunnel.dialFailed.Add(1)
			_ = writeSOCKSReply(client, 5)
			return
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, socksDialTimeout)
	upstream, err := server.dialer.dial(dialCtx, net.JoinHostPort(host, strconv.Itoa(int(port))))
	cancel()
	if err != nil {
		server.tunnel.dialFailed.Add(1)
		_ = writeSOCKSReply(client, connectFailureReply(err))
		return
	}
	defer upstream.Close()
	if tunnelCtx != nil {
		stop := context.AfterFunc(tunnelCtx, func() {
			_ = upstream.Close()
			_ = client.Close()
		})
		defer stop()
	}
	if err := writeSOCKSReply(client, 0); err != nil {
		return
	}
	server.tunnel.connected.Add(1)
	relayTCP(client, upstream, proxyIdleTimeout, &server.tunnel.bytesSent, &server.tunnel.bytesRecv)
}

func (server *socksServer) associate(ctx context.Context, client net.Conn, host string, port uint16) {
	provider, ok := server.dialer.(udpAssociationProvider)
	if !ok {
		_ = writeSOCKSReply(client, 7)
		return
	}
	transport, tunnelCtx := provider.udpAssociation()
	if transport == nil || tunnelCtx == nil {
		_ = writeSOCKSReply(client, 5)
		return
	}
	select {
	case server.associations <- struct{}{}:
		defer func() { <-server.associations }()
	default:
		server.tunnel.rejected.Add(1)
		_ = writeSOCKSReply(client, 1)
		return
	}
	associationCtx, cancel := context.WithCancel(ctx)
	stopTunnelWatch := context.AfterFunc(tunnelCtx, cancel)
	defer func() {
		stopTunnelWatch()
		cancel()
	}()
	serveSOCKS5UDP(associationCtx, client, transport, host, port, server.settings.udpPort(),
		udpCounters{in: &server.tunnel.udpIn, out: &server.tunnel.udpOut,
			unsolicited: &server.tunnel.inboundUDP})
}

// bind waits for one connection accepted inside the tunnel on the forwarded
// port (RFC 1928 BIND). The first reply names the tunnel address, the second
// the remote peer; afterwards the connection is relayed like CONNECT.
func (server *socksServer) bind(ctx context.Context, client net.Conn) {
	hub := server.inbound
	if hub == nil {
		_ = writeSOCKSReply(client, 2)
		return
	}
	address, err := hub.ensure()
	if err != nil {
		_ = writeSOCKSReply(client, 5)
		return
	}
	if err := writeSOCKSAddressReply(client, 0, address); err != nil {
		return
	}
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The client must stay silent until the second reply; a read returning
	// means it closed (cancelling the wait) or broke the protocol.
	readerDone := make(chan error, 1)
	go func() {
		var extra [1]byte
		_, readErr := client.Read(extra[:])
		if readErr == nil {
			readErr = errors.New("unexpected data before BIND completed")
		}
		readerDone <- readErr
		cancel()
	}()
	session, ok := hub.wait(waitCtx)
	_ = client.SetReadDeadline(time.Now())
	readErr := <-readerDone
	_ = client.SetReadDeadline(time.Time{})
	var timeout net.Error
	if !ok || !errors.As(readErr, &timeout) || !timeout.Timeout() {
		if ok {
			session.finish()
		}
		return
	}
	defer session.finish()
	remote, valid := tcpAddrPort(session.conn.RemoteAddr())
	if !valid || writeSOCKSAddressReply(client, 0, remote) != nil {
		return
	}
	server.tunnel.inboundTCP.Add(1)
	relayTCP(client, session.conn, proxyIdleTimeout, &server.tunnel.bytesSent, &server.tunnel.bytesRecv)
}

func tcpAddrPort(address net.Addr) (netip.AddrPort, bool) {
	tcp, ok := address.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(tcp.IP)
	if !ok || !ip.Unmap().Is4() || tcp.Port < 1 || tcp.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(tcp.Port)), true
}

// inboundHub owns the tunnel-side listener for the forwarded port and hands
// each accepted connection to exactly one waiting BIND request.
type inboundHub struct {
	tunnel *tunnel
	port   uint16
	limit  int

	mu         sync.Mutex
	listener   *inboundListener
	generation uint64
	waiters    chan chan *inboundSession
	closed     bool
}

type inboundSession struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
}

func (session *inboundSession) finish() {
	session.once.Do(func() { close(session.done) })
}

func (hub *inboundHub) ensure() (netip.AddrPort, error) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if hub.closed {
		return netip.AddrPort{}, errors.New("inbound listener closed")
	}
	_, _, address := hub.tunnel.current()
	generation := hub.tunnel.generation.Load()
	if hub.listener != nil && hub.generation == generation && !hub.listener.isClosed() {
		return netip.AddrPortFrom(address, hub.port), nil
	}
	if hub.listener != nil {
		hub.listener.close()
	}
	if hub.waiters == nil {
		hub.waiters = make(chan chan *inboundSession)
	}
	listener, err := hub.tunnel.startInbound(context.Background(), hub.port, hub.limit, hub.handoff)
	if err != nil {
		hub.listener = nil
		return netip.AddrPort{}, err
	}
	hub.listener = listener
	hub.generation = generation
	return netip.AddrPortFrom(address, hub.port), nil
}

func (hub *inboundHub) handoff(ctx context.Context, conn net.Conn) {
	hub.mu.Lock()
	waiters := hub.waiters
	hub.mu.Unlock()
	timer := time.NewTimer(inboundHandoffTimeout)
	defer timer.Stop()
	select {
	case waiter := <-waiters:
		session := &inboundSession{conn: conn, done: make(chan struct{})}
		waiter <- session
		select {
		case <-session.done:
		case <-ctx.Done():
		}
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (hub *inboundHub) wait(ctx context.Context) (*inboundSession, bool) {
	hub.mu.Lock()
	waiters := hub.waiters
	hub.mu.Unlock()
	waiter := make(chan *inboundSession, 1)
	select {
	case waiters <- waiter:
		return <-waiter, true
	case <-ctx.Done():
		return nil, false
	}
}

func (hub *inboundHub) close() {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	hub.closed = true
	if hub.listener != nil {
		hub.listener.close()
		hub.listener = nil
	}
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

// connectFailureReply distinguishes a tunnel DNS failure (host unreachable)
// from a refused or unreachable destination, so the app can explain it.
func connectFailureReply(err error) byte {
	if errors.Is(err, errTunnelDNS) {
		return 4
	}
	return 5
}

func writeSOCKSReply(writer io.Writer, reply byte) error {
	return writeSOCKSBytes(writer, []byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
}

func writeSOCKSAddressReply(writer io.Writer, reply byte, address netip.AddrPort) error {
	if !address.Addr().Is4() {
		return errors.New("reply address must be IPv4")
	}
	ip := address.Addr().As4()
	return writeSOCKSBytes(writer, []byte{5, reply, 0, 1, ip[0], ip[1], ip[2], ip[3],
		byte(address.Port() >> 8), byte(address.Port())})
}

func writeSOCKSUDPAssociateReply(writer io.Writer, address *net.UDPAddr) error {
	ip, ok := netip.AddrFromSlice(address.IP.To4())
	if !ok || address.Port < 1 || address.Port > 65535 {
		return errors.New("invalid UDP relay address")
	}
	return writeSOCKSAddressReply(writer, 0, netip.AddrPortFrom(ip, uint16(address.Port)))
}

func writeSOCKSBytes(writer io.Writer, response []byte) error {
	for len(response) > 0 {
		n, err := writer.Write(response)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		response = response[n:]
	}
	return nil
}

// relayTCP copies both directions until each side finishes, refreshing an
// idle deadline on activity. TCP flow control provides backpressure.
func relayTCP(client, upstream net.Conn, idleTimeout time.Duration, sent, received *atomic.Uint64) {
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
		buffer := make([]byte, 64*1024)
		_, err := io.CopyBuffer(activityWriter{destination: destination, refresh: setDeadlines, counter: counter}, source, buffer)
		if err == nil {
			if halfCloser, ok := destination.(interface{ CloseWrite() error }); ok {
				err = halfCloser.CloseWrite()
			} else {
				err = destination.Close()
			}
		}
		done <- err
	}
	go copyDirection(upstream, client, sent)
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

func validDomainName(name string) bool {
	if len(name) == 0 || len(name) > 253 || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z') &&
				!(character >= 'A' && character <= 'Z') &&
				!(character >= '0' && character <= '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func controlPeerIPv4(control net.Conn) *netip.Addr {
	tcpAddr, ok := control.RemoteAddr().(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil {
		return nil
	}
	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok || !ip.Unmap().Is4() || !ip.Unmap().IsLoopback() {
		return nil
	}
	ip = ip.Unmap()
	return &ip
}
