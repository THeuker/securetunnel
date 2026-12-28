package edge

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/tunnel"
)

// packetSession is a connector whose UDP targets answer, or not.
type packetSession struct {
	*fakeSession
	answers bool
	open    atomic.Int32
}

func (s *packetSession) OpenStream(context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		if _, err := tunnel.ReadHeader(b); err != nil {
			return
		}
		p := tunnel.NewPackets(b)
		if tunnel.WriteReply(b, tunnel.StatusOK, "") != nil {
			return
		}
		p.Start()
		s.open.Add(1)
		defer s.open.Add(-1)
		for {
			select {
			case m := <-p.In():
				if s.answers {
					_ = p.Send(m)
				}
			case <-p.Done():
				return
			}
		}
	}()
	return a, nil
}

func udpEdge(t *testing.T, answers bool, r Route) (*udpRoute, *packetSession) {
	t.Helper()
	e := &Edge{reg: newRegistry(), log: slog.New(slog.DiscardHandler), tcp: map[string]*portRoute{}}
	s := &packetSession{fakeSession: fake(always(tunnel.StatusOK)), answers: answers}
	join(e.reg, "c", s)
	r.Name, r.Org, r.Site, r.Type, r.Listen, r.Target = "u", "o", "home", "udp", "127.0.0.1:0", "t:1"
	if err := e.startUDPRoute(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	u := e.tcp[r.key()].ln.(*udpRoute)
	t.Cleanup(func() { u.Close(); s.Close() })
	return u, s
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

func (u *udpRoute) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.flows)
}

func TestUDPClientsExpire(t *testing.T) {
	a, b, c := udpIdle, udpUnanswered, udpCheck
	udpIdle, udpUnanswered, udpCheck = 1500*time.Millisecond, 200*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { udpIdle, udpUnanswered, udpCheck = a, b, c })
	for _, answers := range []bool{false, true} {
		u, s := udpEdge(t, answers, Route{})
		start := time.Now()
		conn, err := net.Dial("udp", u.pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("x"))
		waitFor(t, "the client", func() bool { return s.open.Load() == 1 })
		waitFor(t, "the client to expire", func() bool { return u.count() == 0 && s.open.Load() == 0 })
		if took := time.Since(start); (took >= udpIdle) != answers {
			t.Errorf("answered %v: gone after %v", answers, took)
		}
		u.Close()
	}
}

func TestUDPClientsAreLimited(t *testing.T) {
	addr := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(1000+i))
	}
	u, _ := udpEdge(t, false, Route{RateLimit: -1})
	for i := range maxUDPClients {
		if u.flow(addr(i)) == nil {
			t.Fatalf("client %d refused", i)
		}
	}
	if u.flow(addr(maxUDPClients)) != nil {
		t.Error("a client too many")
	}
	if u.flow(addr(0)) == nil {
		t.Error("a known client is refused")
	}
	u, _ = udpEdge(t, false, Route{RateLimit: 10})
	n := 0
	for i := range 50 {
		if u.flow(addr(i)) != nil {
			n++
		}
	}
	if n != 10 {
		t.Errorf("%d new clients from one address, want 10", n)
	}
}

func TestUDPFallsBackToAnotherConnector(t *testing.T) {
	u, s := udpEdge(t, true, Route{})
	join(u.e.reg, "old", fake(always(tunnel.StatusBadRequest)))
	for range 4 {
		st, err := u.e.reg.dialProto(t.Context(), tunnel.ProtoUDP, "o/home", "u", "t:1")
		if err != nil {
			t.Fatal(err)
		}
		st.Close()
	}
	s.Close()
	waitFor(t, "the good one to leave", func() bool { return len(u.e.reg.list("o/home")) == 1 })
	_, err := u.e.reg.dialProto(t.Context(), tunnel.ProtoUDP, "o/home", "u", "t:1")
	if got := checkError(err).Result; got != "old_connector" {
		t.Errorf("only an old connector: %v %s", err, got)
	}
}
