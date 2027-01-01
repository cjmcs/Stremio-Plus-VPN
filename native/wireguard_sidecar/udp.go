package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxSOCKSUDPDatagramSize = 65507
	socksUDPHeaderSize      = 10
	udpResolveTimeout       = 5 * time.Second
	udpResolveCacheTTL      = 60 * time.Second
	udpResolveCacheSize     = 64
	// Sources contacted through a forwarded-port association are remembered
	// so replies are not mistaken for unsolicited (inbound) datagrams.
	udpContactedLimit = 4096
	udpContactedTTL   = 5 * time.Minute
)

// udpTransport opens unconnected UDP sockets inside the tunnel. One socket
// serves every destination of an association and receives datagrams from any
// remote host, so DHT and uTP peers can answer and initiate.
type udpTransport interface {
	resolveIPv4(context.Context, string) ([]netip.Addr, error)
	listenUDP(port uint16) (net.PacketConn, error)
}

type udpAssociationProvider interface {
	udpAssociation() (udpTransport, context.Context)
}

type netstackUDPTransport struct {
	tunnel *tunnel
}

func (transport netstackUDPTransport) resolveIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return transport.tunnel.resolveIPv4(ctx, host)
}

func (transport netstackUDPTransport) listenUDP(port uint16) (net.PacketConn, error) {
	network, _, address := transport.tunnel.current()
	if network == nil || !address.Is4() {
		return nil, errors.New("VPN is not configured")
	}
	return network.ListenUDPAddrPort(netip.AddrPortFrom(address, port))
}

func (t *tunnel) udpAssociation() (udpTransport, context.Context) {
	_, ctx, _ := t.current()
	if ctx == nil {
		return nil, nil
	}
	return netstackUDPTransport{tunnel: t}, ctx
}

type udpCounters struct {
	in, out *atomic.Uint64
	// unsolicited counts datagrams on the forwarded port from sources this
	// association never sent to: evidence that the public mapping works.
	unsolicited *atomic.Uint64
}

// serveSOCKS5UDP relays one SOCKS5 UDP association. requested is the
// ASSOCIATE request address: 0.0.0.0:0 or the client's loopback endpoint
// (RFC 1928), or 0.0.0.0:<forwarded port> to receive unsolicited datagrams
// on the provider-forwarded port inside the tunnel. The native client uses
// 127.0.0.2:<client port> to request forwarding and pin its local endpoint.
func serveSOCKS5UDP(ctx context.Context, control net.Conn, transport udpTransport, requestedHost string,
	requestedPort uint16, forwardedPort uint16, counters udpCounters) {
	controlIP := controlPeerIPv4(control)
	requestedIP, err := netip.ParseAddr(requestedHost)
	if controlIP == nil || err != nil || !requestedIP.Is4() {
		_ = writeSOCKSReply(control, 8)
		return
	}
	var bindPort, clientPort uint16
	switch {
	case requestedIP.IsUnspecified() && requestedPort != 0:
		if forwardedPort == 0 || requestedPort != forwardedPort {
			_ = writeSOCKSReply(control, 2)
			return
		}
		bindPort = requestedPort
	case requestedIP.IsUnspecified():
	case requestedIP.IsLoopback() && requestedIP == *controlIP:
		clientPort = requestedPort
	case requestedIP == netip.AddrFrom4([4]byte{127, 0, 0, 2}) &&
		*controlIP == netip.AddrFrom4([4]byte{127, 0, 0, 1}):
		if forwardedPort == 0 || requestedPort == 0 {
			_ = writeSOCKSReply(control, 2)
			return
		}
		bindPort, clientPort = forwardedPort, requestedPort
	default:
		_ = writeSOCKSReply(control, 8)
		return
	}

	remote, err := transport.listenUDP(bindPort)
	if err != nil {
		_ = writeSOCKSReply(control, 1)
		return
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = remote.Close()
		_ = writeSOCKSReply(control, 1)
		return
	}
	if err := writeSOCKSUDPAssociateReply(control, relay.LocalAddr().(*net.UDPAddr)); err != nil {
		_ = relay.Close()
		_ = remote.Close()
		return
	}

	association := &udpAssociation{
		ctx: ctx, relay: relay, remote: remote, transport: transport,
		controlIP: *controlIP, clientPort: clientPort, counters: counters,
		resolved: make(map[string]resolvedHost),
	}
	if bindPort != 0 {
		association.contacted = make(map[netip.AddrPort]int64)
	}
	if clientPort != 0 {
		association.client.Store(net.UDPAddrFromAddrPort(netip.AddrPortFrom(*controlIP, clientPort)))
	}
	association.run(control)
}

type resolvedHost struct {
	address netip.Addr
	expires time.Time
}

type udpAssociation struct {
	ctx        context.Context
	relay      *net.UDPConn
	remote     net.PacketConn
	transport  udpTransport
	controlIP  netip.Addr
	clientPort uint16
	counters   udpCounters
	client     atomic.Pointer[net.UDPAddr]
	activity   atomic.Int64
	resolved   map[string]resolvedHost
	contactMu  sync.Mutex
	contacted  map[netip.AddrPort]int64 // nil unless bound to the forwarded port
	// contactedFull stops unsolicited counting once a destination could not
	// be recorded, so a reply is never counted as inbound.
	contactedFull bool
}

// noteContacted records a destination. When the table is full of recent
// entries, it reports false and unsolicited counting pauses (never guesses).
func (association *udpAssociation) noteContacted(target netip.AddrPort, now int64) {
	if association.contacted == nil {
		return
	}
	association.contactMu.Lock()
	defer association.contactMu.Unlock()
	if _, ok := association.contacted[target]; !ok && len(association.contacted) >= udpContactedLimit {
		for key, at := range association.contacted {
			if now-at > int64(udpContactedTTL) {
				delete(association.contacted, key)
			}
		}
	}
	if len(association.contacted) < udpContactedLimit {
		association.contacted[target] = now
	} else if _, ok := association.contacted[target]; ok {
		association.contacted[target] = now
	} else {
		association.contactedFull = true
	}
}

func (association *udpAssociation) unsolicited(source netip.AddrPort, now int64) bool {
	if association.contacted == nil {
		return false
	}
	association.contactMu.Lock()
	defer association.contactMu.Unlock()
	if association.contactedFull {
		return false
	}
	at, ok := association.contacted[source]
	return !ok || now-at > int64(udpContactedTTL)
}

func (association *udpAssociation) run(control net.Conn) {
	ctx, cancel := context.WithCancel(association.ctx)
	defer cancel()
	association.activity.Store(time.Now().UnixNano())
	var workers sync.WaitGroup
	workers.Add(3)
	go func() {
		defer workers.Done()
		var extra [1]byte
		_, _ = control.Read(extra[:])
		cancel()
	}()
	go func() {
		defer workers.Done()
		defer cancel()
		association.fromClient(ctx)
	}()
	go func() {
		defer workers.Done()
		defer cancel()
		association.fromTunnel(ctx)
	}()
	idle := time.NewTicker(time.Second)
	defer idle.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-idle.C:
			if time.Since(time.Unix(0, association.activity.Load())) >= proxyIdleTimeout {
				cancel()
			}
		}
	}
	_ = association.relay.Close()
	_ = association.remote.Close()
	_ = control.SetReadDeadline(time.Now())
	workers.Wait()
}

func (association *udpAssociation) fromClient(ctx context.Context) {
	packet := make([]byte, maxSOCKSUDPDatagramSize+1)
	for ctx.Err() == nil {
		n, from, err := association.relay.ReadFromUDP(packet)
		if err != nil {
			return
		}
		if n > maxSOCKSUDPDatagramSize || !association.fromAllowedClient(from) {
			continue
		}
		datagram, err := parseSOCKSUDPDatagram(packet[:n])
		if err != nil {
			continue
		}
		destination, ok := association.destination(ctx, datagram.host)
		if !ok {
			continue
		}
		association.activity.Store(time.Now().UnixNano())
		target := &net.UDPAddr{IP: destination.AsSlice(), Port: int(datagram.port)}
		association.noteContacted(netip.AddrPortFrom(destination.Unmap(), datagram.port), time.Now().UnixNano())
		if _, err := association.remote.WriteTo(datagram.payload, target); err == nil && association.counters.out != nil {
			association.counters.out.Add(1)
		}
	}
}

// fromAllowedClient pins the association to the first loopback UDP source
// from the control connection's address (and its announced port, if any).
func (association *udpAssociation) fromAllowedClient(from *net.UDPAddr) bool {
	ip, ok := netip.AddrFromSlice(from.IP)
	if !ok || ip.Unmap() != association.controlIP {
		return false
	}
	if association.clientPort != 0 && from.Port != int(association.clientPort) {
		return false
	}
	if current := association.client.Load(); current != nil {
		return current.Port == from.Port
	}
	client := &net.UDPAddr{IP: append(net.IP(nil), from.IP...), Port: from.Port}
	return association.client.CompareAndSwap(nil, client) || association.client.Load().Port == from.Port
}

func (association *udpAssociation) destination(ctx context.Context, host string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, safeDestination(ip)
	}
	key := strings.ToLower(host)
	now := time.Now()
	if cached, ok := association.resolved[key]; ok && now.Before(cached.expires) {
		return cached.address, true
	}
	resolveCtx, cancel := context.WithTimeout(ctx, udpResolveTimeout)
	candidates, err := association.transport.resolveIPv4(resolveCtx, host)
	cancel()
	if err != nil || len(candidates) == 0 || !safeDestination(candidates[0]) {
		return netip.Addr{}, false
	}
	if len(association.resolved) >= udpResolveCacheSize {
		for name, entry := range association.resolved {
			if now.After(entry.expires) || len(association.resolved) >= udpResolveCacheSize {
				delete(association.resolved, name)
			}
		}
	}
	association.resolved[key] = resolvedHost{address: candidates[0], expires: now.Add(udpResolveCacheTTL)}
	return candidates[0], true
}

// fromTunnel reads each datagram after a reserved header so framing it for
// the client needs no copy of the payload.
func (association *udpAssociation) fromTunnel(ctx context.Context) {
	buffer := make([]byte, socksUDPHeaderSize+maxSOCKSUDPDatagramSize)
	for ctx.Err() == nil {
		n, from, err := association.remote.ReadFrom(buffer[socksUDPHeaderSize:])
		if err != nil {
			return
		}
		source, ok := from.(*net.UDPAddr)
		client := association.client.Load()
		if !ok || client == nil || n > maxSOCKSUDPDatagramSize-socksUDPHeaderSize {
			continue
		}
		address, valid := netip.AddrFromSlice(source.IP)
		if !valid || !address.Unmap().Is4() || source.Port < 1 || source.Port > 65535 {
			continue
		}
		frame := buffer[:socksUDPHeaderSize+n]
		frame[0], frame[1], frame[2], frame[3] = 0, 0, 0, 1
		copy(frame[4:8], address.Unmap().AsSlice())
		binary.BigEndian.PutUint16(frame[8:10], uint16(source.Port))
		if _, err := association.relay.WriteToUDP(frame, client); err == nil {
			now := time.Now().UnixNano()
			association.activity.Store(now)
			if association.counters.in != nil {
				association.counters.in.Add(1)
			}
			if association.counters.unsolicited != nil &&
				association.unsolicited(netip.AddrPortFrom(address.Unmap(), uint16(source.Port)), now) {
				association.counters.unsolicited.Add(1)
			}
		}
	}
}

type socksUDPDatagram struct {
	host    string
	port    uint16
	payload []byte
}

func parseSOCKSUDPDatagram(packet []byte) (socksUDPDatagram, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return socksUDPDatagram{}, errors.New("invalid SOCKS UDP header")
	}
	offset := 4
	host := ""
	switch packet[3] {
	case 1:
		if len(packet) < offset+4+2 {
			return socksUDPDatagram{}, errors.New("short IPv4 SOCKS UDP datagram")
		}
		host = netip.AddrFrom4([4]byte(packet[offset : offset+4])).String()
		offset += 4
	case 3:
		if len(packet) < offset+1 {
			return socksUDPDatagram{}, errors.New("short domain SOCKS UDP datagram")
		}
		length := int(packet[offset])
		offset++
		if length == 0 || len(packet) < offset+length+2 {
			return socksUDPDatagram{}, errors.New("invalid domain SOCKS UDP datagram")
		}
		host = string(packet[offset : offset+length])
		offset += length
	case 4:
		return socksUDPDatagram{}, errors.New("IPv6 SOCKS UDP is unsupported")
	default:
		return socksUDPDatagram{}, errors.New("unsupported SOCKS UDP address type")
	}
	port := binary.BigEndian.Uint16(packet[offset : offset+2])
	offset += 2
	if port == 0 {
		return socksUDPDatagram{}, errors.New("zero SOCKS UDP destination port")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !safeDestination(ip) {
			return socksUDPDatagram{}, errors.New("unsafe SOCKS UDP destination")
		}
	} else if !validDomainName(host) {
		return socksUDPDatagram{}, errors.New("invalid SOCKS UDP domain")
	}
	return socksUDPDatagram{host: host, port: port, payload: packet[offset:]}, nil
}
