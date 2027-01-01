package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
)

// inboundListener accepts connections inside the tunnel's netstack only; the
// SOCKS BIND handler (socks.go) hands them to the authenticated app.
type inboundListener struct {
	listener net.Listener
	cancel   context.CancelFunc
	stop     func() bool
	done     chan struct{}

	mu       sync.Mutex
	closed   bool
	limit    int
	sessions map[net.Conn]struct{}
}

// startInbound listens only inside the current tunnel's IPv4 netstack. Port zero
// is rejected: a caller must explicitly supply the provider-forwarded port.
// Handlers must return when their connection is closed or their context ends.
func (t *tunnel) startInbound(ctx context.Context, port uint16, limit int, handler func(context.Context, net.Conn)) (*inboundListener, error) {
	if ctx == nil || port == 0 || handler == nil || limit < 1 {
		return nil, errors.New("inbound listener requires a context, nonzero port, and handler")
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.net == nil || t.ctx == nil || !t.inboundIP.Is4() || t.inboundIP.IsUnspecified() {
		return nil, errors.New("VPN is not configured")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	listener, err := t.net.ListenTCPAddrPort(netip.AddrPortFrom(t.inboundIP, port))
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	inbound := &inboundListener{
		listener: listener,
		cancel:   cancel,
		stop:     context.AfterFunc(t.ctx, cancel),
		done:     make(chan struct{}),
		limit:    limit,
		sessions: make(map[net.Conn]struct{}),
	}
	go func() {
		<-life.Done()
		inbound.close()
	}()
	go inbound.serve(life, handler)
	return inbound, nil
}

func (inbound *inboundListener) close() {
	inbound.cancel()
	inbound.stop()
	inbound.mu.Lock()
	defer inbound.mu.Unlock()
	if inbound.closed {
		return
	}
	inbound.closed = true
	_ = inbound.listener.Close()
	for session := range inbound.sessions {
		_ = session.Close()
	}
}

func (inbound *inboundListener) isClosed() bool {
	inbound.mu.Lock()
	defer inbound.mu.Unlock()
	return inbound.closed
}

func (inbound *inboundListener) serve(ctx context.Context, handler func(context.Context, net.Conn)) {
	defer close(inbound.done)
	defer inbound.close()
	for {
		session, err := inbound.listener.Accept()
		if err != nil {
			return
		}
		inbound.mu.Lock()
		if inbound.closed || ctx.Err() != nil || len(inbound.sessions) >= inbound.limit {
			inbound.mu.Unlock()
			_ = session.Close()
			continue
		}
		inbound.sessions[session] = struct{}{}
		inbound.mu.Unlock()
		go func() {
			defer func() {
				_ = session.Close()
				inbound.mu.Lock()
				delete(inbound.sessions, session)
				inbound.mu.Unlock()
			}()
			handler(ctx, session)
		}()
	}
}
