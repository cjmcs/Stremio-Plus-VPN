package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cjmcs/stremio-plus-vpn/native/wireguard_sidecar/internal/netstack"
)

func inboundTestTunnel(t *testing.T) (*tunnel, context.CancelFunc, netip.Addr) {
	t.Helper()
	address := netip.MustParseAddr("10.47.0.2")
	dev, network, err := netstack.CreateNetTUN([]netip.Addr{address}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = dev.Close()
	})
	return &tunnel{net: network, inboundIP: address, ctx: ctx, cancel: cancel}, cancel, address
}

func inboundTestPort(t *testing.T) uint16 {
	t.Helper()
	host, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	return uint16(host.Addr().(*net.TCPAddr).Port)
}

func inboundTestDial(t *testing.T, tunnel *tunnel, address netip.Addr, port uint16) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := tunnel.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(address, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func awaitInbound(t *testing.T, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for inbound listener")
	}
}

func TestInboundNetstackListener(t *testing.T) {
	tunnel, _, address := inboundTestTunnel(t)
	port := inboundTestPort(t)
	handled := make(chan struct{})
	inbound, err := tunnel.startInbound(context.Background(), port, 32, func(_ context.Context, conn net.Conn) {
		defer close(handled)
		_, _ = io.Copy(conn, conn)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inbound.close(); awaitInbound(t, inbound.done) })

	client := inboundTestDial(t, tunnel, address, port)
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write([]byte("tunnel")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "tunnel" {
		t.Fatalf("echo = %q, err = %v", buf, err)
	}
	_ = client.Close()
	awaitInbound(t, handled)
}

func TestInboundValidation(t *testing.T) {
	activeTunnel, cancelTunnel, _ := inboundTestTunnel(t)
	handler := func(context.Context, net.Conn) {}
	if _, err := activeTunnel.startInbound(context.Background(), 0, 32, handler); err == nil {
		t.Fatal("zero port must not activate a listener")
	}
	if _, err := activeTunnel.startInbound(context.Background(), 1234, 32, nil); err == nil {
		t.Fatal("missing handler accepted")
	}
	if _, err := (&tunnel{}).startInbound(context.Background(), 1234, 32, handler); err == nil {
		t.Fatal("missing tunnel accepted")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := activeTunnel.startInbound(canceled, 1234, 32, handler); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context: %v", err)
	}
	cancelTunnel()
	if _, err := activeTunnel.startInbound(context.Background(), 1234, 32, handler); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled tunnel: %v", err)
	}
}

func TestInboundPortCannotBeSharedAndIsReleased(t *testing.T) {
	activeTunnel, _, _ := inboundTestTunnel(t)
	port := inboundTestPort(t)
	handler := func(context.Context, net.Conn) {}
	first, err := activeTunnel.startInbound(context.Background(), port, 32, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.close(); awaitInbound(t, first.done) })
	if duplicate, err := activeTunnel.startInbound(context.Background(), port, 32, handler); err == nil {
		duplicate.close()
		awaitInbound(t, duplicate.done)
		t.Fatal("duplicate tunnel listener accepted")
	}
	first.close()
	awaitInbound(t, first.done)
	second, err := activeTunnel.startInbound(context.Background(), port, 32, handler)
	if err != nil {
		t.Fatalf("closed listener retained port: %v", err)
	}
	second.close()
	awaitInbound(t, second.done)
}

func TestInboundCancellationClosesListenerAndSessions(t *testing.T) {
	for _, cancelWhich := range []string{"caller", "tunnel", "clear"} {
		t.Run(cancelWhich, func(t *testing.T) {
			tunnel, cancelTunnel, address := inboundTestTunnel(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started, stopped := make(chan struct{}), make(chan struct{})
			port := inboundTestPort(t)
			inbound, err := tunnel.startInbound(ctx, port, 32, func(_ context.Context, conn net.Conn) {
				close(started)
				var b [1]byte
				_, _ = conn.Read(b[:])
				close(stopped)
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { inbound.close(); awaitInbound(t, inbound.done) })
			client := inboundTestDial(t, tunnel, address, port)
			awaitInbound(t, started)
			switch cancelWhich {
			case "caller":
				cancel()
			case "tunnel":
				cancelTunnel()
			case "clear":
				tunnel.clear()
			}
			awaitInbound(t, inbound.done)
			awaitInbound(t, stopped)
			_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := client.Read(make([]byte, 1)); err == nil {
				t.Fatal("session remained open")
			} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatalf("session did not close: %v", err)
			}
			inbound.close()
		})
	}
}

func TestInboundConnectionLimit(t *testing.T) {
	tunnel, _, address := inboundTestTunnel(t)
	port := inboundTestPort(t)
	started := make(chan struct{}, testInboundLimit+1)
	stopped := make(chan struct{}, testInboundLimit+1)
	inbound, err := tunnel.startInbound(context.Background(), port, testInboundLimit, func(_ context.Context, conn net.Conn) {
		started <- struct{}{}
		var b [1]byte
		_, _ = conn.Read(b[:])
		stopped <- struct{}{}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inbound.close(); awaitInbound(t, inbound.done) })
	clients := make([]net.Conn, 0, testInboundLimit)
	for i := 0; i < testInboundLimit; i++ {
		clients = append(clients, inboundTestDial(t, tunnel, address, port))
		awaitInbound(t, started)
	}
	excess := inboundTestDial(t, tunnel, address, port)
	_ = excess.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := excess.Read(make([]byte, 1)); err == nil {
		t.Fatal("excess session remained open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatalf("excess session was not rejected: %v", err)
	}
	select {
	case <-started:
		t.Fatal("excess session reached handler")
	default:
	}
	_ = clients[0].Close()
	awaitInbound(t, stopped)
	// Wait for the handler's deferred removal rather than assuming it happens
	// before its completion signal.
	deadline := time.Now().Add(3 * time.Second)
	for {
		inbound.mu.Lock()
		count := len(inbound.sessions)
		inbound.mu.Unlock()
		if count < testInboundLimit {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("closed session was not released")
		}
		time.Sleep(time.Millisecond)
	}
	inboundTestDial(t, tunnel, address, port)
	awaitInbound(t, started)
	inbound.close()
	awaitInbound(t, inbound.done)
	for i := 0; i < testInboundLimit; i++ {
		awaitInbound(t, stopped)
	}
}

const testInboundLimit = 32
