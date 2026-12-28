package edge

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/tunnel"
)

// fakeSession answers every stream as answer says, or not at all.
type fakeSession struct {
	answer func(tunnel.StreamHeader) (tunnel.Status, bool)
	opened atomic.Int32
	done   chan struct{}
	closed atomic.Bool
}

func fake(answer func(tunnel.StreamHeader) (tunnel.Status, bool)) *fakeSession {
	return &fakeSession{answer: answer, done: make(chan struct{})}
}

func (s *fakeSession) OpenStream(context.Context) (net.Conn, error) {
	if s.closed.Load() {
		return nil, net.ErrClosed
	}
	s.opened.Add(1)
	a, b := net.Pipe()
	go func() {
		h, err := tunnel.ReadHeader(b)
		if err != nil {
			return
		}
		if st, ok := s.answer(h); ok {
			_ = tunnel.WriteReply(b, st, "")
			return
		}
		<-s.done
		b.Close()
	}()
	return a, nil
}
func (s *fakeSession) AcceptStream() (net.Conn, error) { return nil, net.ErrClosed }
func (s *fakeSession) Done() <-chan struct{}           { return s.done }
func (s *fakeSession) RemoteAddr() net.Addr            { return &net.UDPAddr{} }
func (s *fakeSession) Transport() string               { return "fake" }
func (s *fakeSession) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		close(s.done)
	}
	return nil
}

func always(st tunnel.Status) func(tunnel.StreamHeader) (tunnel.Status, bool) {
	return func(h tunnel.StreamHeader) (tunnel.Status, bool) {
		if h.Proto != tunnel.ProtoTCP {
			return tunnel.StatusBadRequest, true
		}
		return st, true
	}
}

func silent(tunnel.StreamHeader) (tunnel.Status, bool) { return 0, false }

func shorten(t *testing.T) {
	a, b, c, d := replyAfter, probeTimeout, returnWait, allowWait
	replyAfter, probeTimeout, returnWait, allowWait = 50*time.Millisecond, 100*time.Millisecond, 400*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { replyAfter, probeTimeout, returnWait, allowWait = a, b, c, d })
}

func join(r *registry, name string, s tunnel.Session) {
	e := &entry{info: ConnectorInfo{Site: "home", Name: name}, sess: s, key: "o/home"}
	r.add(e)
	go func() { <-s.Done(); r.remove(e) }()
}

func dialOnce(r *registry) (time.Duration, error) {
	start := time.Now()
	c, err := r.dial(context.Background(), "o/home", "app", "app:80")
	if err == nil {
		c.Close()
	}
	return time.Since(start), err
}

func TestDial(t *testing.T) {
	shorten(t)

	t.Run("a connector that cannot reach the target is left alone for a while", func(t *testing.T) {
		r, bad := newRegistry(), fake(always(tunnel.StatusDialFailed))
		join(r, "bad", bad)
		join(r, "good", fake(always(tunnel.StatusOK)))
		for range 10 {
			if _, err := dialOnce(r); err != nil {
				t.Fatal(err)
			}
		}
		if n := bad.opened.Load(); n > 1 {
			t.Errorf("asked it %d times", n)
		}
	})
	t.Run("unreachable for all fails at once", func(t *testing.T) {
		r := newRegistry()
		join(r, "a", fake(always(tunnel.StatusDialFailed)))
		join(r, "b", fake(always(tunnel.StatusDenied)))
		var se *StatusError
		if d, err := dialOnce(r); !errors.As(err, &se) || se.Status != tunnel.StatusDialFailed || d > allowWait/2 {
			t.Errorf("%v after %s", err, d)
		}
	})
	t.Run("a refused target is tried again for a moment", func(t *testing.T) {
		r, start := newRegistry(), time.Now()
		join(r, "a", fake(func(tunnel.StreamHeader) (tunnel.Status, bool) {
			if time.Since(start) < 150*time.Millisecond {
				return tunnel.StatusDenied, true
			}
			return tunnel.StatusOK, true
		}))
		if _, err := dialOnce(r); err != nil {
			t.Error(err)
		}
		r = newRegistry()
		join(r, "a", fake(always(tunnel.StatusDenied)))
		if d, err := dialOnce(r); err == nil || d > time.Second {
			t.Errorf("%v after %s", err, d)
		}
	})
	t.Run("a silent tunnel is closed and another used", func(t *testing.T) {
		r, dead := newRegistry(), fake(silent)
		join(r, "a", dead)
		join(r, "b", fake(always(tunnel.StatusOK)))
		if d, err := dialOnce(r); err != nil || d > time.Second {
			t.Errorf("%v after %s", err, d)
		}
		if !dead.closed.Load() {
			t.Error("the silent tunnel is still there")
		}
	})
	t.Run("a slow target does not cost the tunnel", func(t *testing.T) {
		r := newRegistry()
		slow := fake(func(h tunnel.StreamHeader) (tunnel.Status, bool) {
			if h.Proto != tunnel.ProtoTCP {
				return tunnel.StatusBadRequest, true
			}
			time.Sleep(300 * time.Millisecond)
			return tunnel.StatusOK, true
		})
		join(r, "a", slow)
		if _, err := dialOnce(r); err != nil || slow.closed.Load() {
			t.Errorf("%v, closed %v", err, slow.closed.Load())
		}
	})
	t.Run("a second live tunnel of the same connector stays", func(t *testing.T) {
		// Connectors before v0.1.11 keep two.
		r, first := newRegistry(), fake(always(tunnel.StatusOK))
		join(r, "a", first)
		join(r, "a", fake(always(tunnel.StatusOK)))
		time.Sleep(2 * probeTimeout)
		if first.closed.Load() || len(r.list("o/home")) != 2 {
			t.Error("a live tunnel was closed")
		}
	})
	t.Run("no connector", func(t *testing.T) {
		r := newRegistry()
		if d, err := dialOnce(r); !errors.Is(err, ErrNoConnector) || d > returnWait/2 {
			t.Errorf("never there: %v after %s", err, d)
		}
		s := fake(always(tunnel.StatusOK))
		join(r, "a", s)
		s.Close()
		time.Sleep(20 * time.Millisecond)
		if d, err := dialOnce(r); !errors.Is(err, ErrNoConnector) || d < returnWait/2 {
			t.Errorf("just gone: %v after %s", err, d)
		}
		time.AfterFunc(100*time.Millisecond, func() { join(r, "a", fake(always(tunnel.StatusOK))) })
		if d, err := dialOnce(r); err != nil || d > returnWait {
			t.Errorf("back: %v after %s", err, d)
		}
	})
}
