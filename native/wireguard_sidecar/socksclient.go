package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// socksClient speaks the sidecar's authenticated SOCKS5 dialect. The
// diagnostic payload and the Go tests use it; the app has its own C++ client
// (src/net_transport.cpp) implementing the same exchanges.
type socksClient struct {
	proxy string
	token string
}

func (client socksClient) open(ctx context.Context) (net.Conn, error) {
	var dialer net.Dialer
	connection, err := dialer.DialContext(ctx, "tcp4", client.proxy)
	if err != nil {
		return nil, err
	}
	_ = connection.SetDeadline(time.Now().Add(20 * time.Second))
	request := []byte{5, 1, 2, 1, byte(len(socksUsername))}
	request = append(request, socksUsername...)
	request = append(request, byte(len(client.token)))
	request = append(request, client.token...)
	if _, err := connection.Write(request); err != nil {
		connection.Close()
		return nil, err
	}
	var reply [4]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil || reply != [4]byte{5, 2, 1, 0} {
		connection.Close()
		return nil, errors.New("SOCKS5 authentication failed")
	}
	return connection, nil
}

func readSOCKSAddressReply(connection net.Conn) (netip.AddrPort, error) {
	var reply [10]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if reply[0] != 5 || reply[2] != 0 || reply[3] != 1 {
		return netip.AddrPort{}, errors.New("malformed SOCKS5 reply")
	}
	if reply[1] != 0 {
		return netip.AddrPort{}, errors.New("SOCKS5 request refused")
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(reply[4:8])), binary.BigEndian.Uint16(reply[8:10])), nil
}

func (client socksClient) request(ctx context.Context, command byte, address []byte) (net.Conn, netip.AddrPort, error) {
	connection, err := client.open(ctx)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	if _, err := connection.Write(append([]byte{5, command, 0}, address...)); err != nil {
		connection.Close()
		return nil, netip.AddrPort{}, err
	}
	bound, err := readSOCKSAddressReply(connection)
	if err != nil {
		connection.Close()
		return nil, netip.AddrPort{}, err
	}
	_ = connection.SetDeadline(time.Time{})
	return connection, bound, nil
}

func ipv4Address(address netip.AddrPort) []byte {
	ip := address.Addr().As4()
	return []byte{1, ip[0], ip[1], ip[2], ip[3], byte(address.Port() >> 8), byte(address.Port())}
}

func (client socksClient) connect(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	connection, _, err := client.request(ctx, 1, ipv4Address(target))
	return connection, err
}

func (client socksClient) connectHost(ctx context.Context, host string, port uint16) (net.Conn, error) {
	address := append([]byte{3, byte(len(host))}, host...)
	address = append(address, byte(port>>8), byte(port))
	connection, _, err := client.request(ctx, 1, address)
	return connection, err
}

// bind returns the pending connection and the tunnel address it listens on.
func (client socksClient) bind(ctx context.Context) (net.Conn, netip.AddrPort, error) {
	return client.request(ctx, 2, ipv4Address(netip.AddrPortFrom(netip.IPv4Unspecified(), 0)))
}

// acceptBind waits for BIND's second reply, which names the remote peer.
func (client socksClient) acceptBind(pending net.Conn, timeout time.Duration) (netip.AddrPort, error) {
	_ = pending.SetReadDeadline(time.Now().Add(timeout))
	remote, err := readSOCKSAddressReply(pending)
	_ = pending.SetReadDeadline(time.Time{})
	return remote, err
}

type socksAssociation struct {
	control net.Conn
	local   *net.UDPConn
	relay   *net.UDPAddr
	buffer  []byte
}

func (client socksClient) associate(ctx context.Context, requested netip.AddrPort) (*socksAssociation, error) {
	control, relay, err := client.request(ctx, 3, ipv4Address(requested))
	if err != nil {
		return nil, err
	}
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		control.Close()
		return nil, err
	}
	return &socksAssociation{control: control, local: local,
		relay: net.UDPAddrFromAddrPort(relay), buffer: make([]byte, 65535)}, nil
}

func (association *socksAssociation) send(destination netip.AddrPort, payload []byte) error {
	frame := append([]byte{0, 0, 0}, ipv4Address(destination)...)
	_, err := association.local.WriteToUDP(append(frame, payload...), association.relay)
	return err
}

func (association *socksAssociation) receive(deadline time.Time) (netip.AddrPort, []byte, error) {
	_ = association.local.SetReadDeadline(deadline)
	n, _, err := association.local.ReadFromUDP(association.buffer)
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	if n < 10 || association.buffer[3] != 1 {
		return netip.AddrPort{}, nil, errors.New("malformed SOCKS5 UDP frame")
	}
	source := netip.AddrPortFrom(netip.AddrFrom4([4]byte(association.buffer[4:8])),
		binary.BigEndian.Uint16(association.buffer[8:10]))
	return source, append([]byte(nil), association.buffer[10:n]...), nil
}

func (association *socksAssociation) Close() {
	association.control.Close()
	association.local.Close()
}
