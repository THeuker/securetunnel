package edge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// UDP has no connections, so a client's packets belong together by its
// address and port, as in a NAT router. The times are those of Linux's
// connection tracking.
// Variables for tests.
var (
	udpIdle       = 2 * time.Minute
	udpUnanswered = 30 * time.Second // nothing came back: a scan, or a made-up address
	udpCheck      = 5 * time.Second  // how often to look
)

const (
	// maxUDPClients is per route and edge. Anyone can make up addresses, and
	// each takes a stream of the tunnel that other services use too.
	maxUDPClients = 1000
	// udpRetry is how long a client's packets are dropped after its target
	// could not be reached, so that not every packet tries again.
	udpRetry = time.Second
)

type udpRoute struct {
	e     *Edge
	r     Route
	pc    *net.UDPConn
	ctx   context.Context
	stop  context.CancelFunc
	mu    sync.Mutex
	flows map[netip.AddrPort]*udpFlow
	full  time.Time // last time it was logged that there is no room
}

// udpFlow is one client of a route.
type udpFlow struct {
	in       chan []byte
	last     atomic.Int64 // of the last packet either way, Unix nanoseconds
	answered atomic.Bool
}

func (u *udpRoute) Close() error {
	u.stop()
	return u.pc.Close()
}

func (e *Edge) startUDPRoute(ctx context.Context, r Route) error {
	addr, err := net.ResolveUDPAddr("udp", r.Listen)
	if err != nil {
		return fmt.Errorf("route %s: listen: %w", r.Name, err)
	}
	pc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("route %s: listen: %w", r.Name, err)
	}
	_ = pc.SetReadBuffer(1 << 20) // the system may allow less
	u := &udpRoute{e: e, r: r, pc: pc, flows: map[netip.AddrPort]*udpFlow{}}
	u.ctx, u.stop = context.WithCancel(ctx)
	e.mu.Lock()
	if e.addrs.UDP == nil {
		e.addrs.UDP = map[string]string{}
	}
	e.addrs.UDP[r.displayName()] = pc.LocalAddr().String()
	e.tcp[r.key()] = &portRoute{route: r, ln: u}
	e.mu.Unlock()
	e.addCloser(u.Close)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		u.read()
	}()
	return nil
}

func (u *udpRoute) read() {
	buf := make([]byte, tunnel.MaxPacket)
	for {
		n, from, err := u.pc.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Windows reports here that an earlier packet to some client did
			// not arrive. The pause is for errors that do not go away.
			time.Sleep(time.Millisecond)
			continue
		}
		if f := u.flow(from); f != nil {
			select {
			case f.in <- append([]byte(nil), buf[:n]...):
			default: // more than the tunnel takes: UDP loses packets
			}
		}
	}
}

// flow finds or starts the client's flow. It returns nil when the packet is
// refused, which the client does not hear.
func (u *udpRoute) flow(from netip.AddrPort) *udpFlow {
	u.mu.Lock()
	defer u.mu.Unlock()
	if f := u.flows[from]; f != nil {
		return f
	}
	e, now := u.e, time.Now()
	reason := ""
	switch {
	case !u.r.allows(from.Addr()):
		reason = reasonAddress
	case len(u.flows) >= maxUDPClients:
		if now.Sub(u.full) > time.Minute {
			u.full = now
			e.log.Warn("udp route has too many clients; dropping new ones", "route", u.r.displayName(), "clients", len(u.flows))
		}
		reason = reasonClients
	case e.overLimit(&u.r, "", from.Addr()) > 0:
		reason = reasonLimit
	}
	if reason != "" {
		e.noteAccess(u.r, &visit{outcome: api.AccessRefused, reason: reason}, from.String(), "", "", 0, now)
		return nil
	}
	f := &udpFlow{in: make(chan []byte, 64)}
	f.last.Store(now.UnixNano())
	u.flows[from] = f
	go func() {
		u.serve(from, f)
		u.mu.Lock()
		delete(u.flows, from)
		u.mu.Unlock()
	}()
	return f
}

const reasonClients = "Too many clients at once"

// serve carries one client's packets until it goes quiet, the tunnel drops
// or the route changes. After that its next packet starts over.
func (u *udpRoute) serve(from netip.AddrPort, f *udpFlow) {
	e, start := u.e, time.Now()
	dctx, cancel := context.WithTimeout(u.ctx, 15*time.Second)
	st, err := e.reg.dialProto(dctx, tunnel.ProtoUDP, siteKey(u.r.Org, u.r.Site), u.r.Name, u.r.Target)
	cancel()
	if err != nil {
		if u.ctx.Err() != nil {
			return
		}
		e.log.Warn("udp route dial failed", "route", u.r.displayName(), "client", from.String(), "err", err)
		e.noteAccess(u.r, &visit{outcome: api.AccessFailed, reason: failure(err)}, from.String(), "", "", 0, start)
		select {
		case <-time.After(udpRetry):
		case <-u.ctx.Done():
		}
		return
	}
	e.noteAccess(u.r, &visit{outcome: api.AccessOpened}, from.String(), "", "", 0, start)
	p := tunnel.NewPackets(st)
	p.Start()
	defer p.Close()
	go func() {
		for {
			select {
			case b := <-p.In():
				f.answered.Store(true)
				f.last.Store(time.Now().UnixNano())
				_, _ = u.pc.WriteToUDPAddrPort(b, from)
			case <-p.Done():
				return
			}
		}
	}()
	idle := time.NewTicker(udpCheck)
	defer idle.Stop()
	for {
		select {
		case b := <-f.in:
			f.last.Store(time.Now().UnixNano())
			if p.Send(b) != nil {
				return
			}
			continue
		case <-idle.C:
			quiet := time.Since(time.Unix(0, f.last.Load()))
			if quiet < udpUnanswered || f.answered.Load() && quiet < udpIdle {
				continue
			}
		case <-p.Done():
		case <-u.ctx.Done():
		}
		break
	}
	e.log.Debug("udp", "route", u.r.displayName(), "client", from.String(), "duration", time.Since(start).Round(time.Millisecond), "answered", f.answered.Load())
}
