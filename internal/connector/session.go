package connector

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/THeuker/securetunnel/internal/tunnel"
)

const (
	// stopFor is how long requests under way get when the connector stops.
	// Docker kills a container 10 seconds after it asks it to stop.
	stopFor = 5 * time.Second
	// quietFor is how long nothing may have moved before an answer counts as
	// complete and delivered.
	quietFor = 500 * time.Millisecond
)

// session is a tunnel that can be retired: it finishes the streams it has
// and takes no new ones. It tells the edge by opening a stream itself, which
// connectors do for nothing else. Edges up to v0.1.17 do not look at that. For
// those, a refused stream closes without a reply, and they open another on
// the next tunnel. Nothing has reached the target then, so that is safe.
type session struct {
	tunnel.Session
	last atomic.Int64 // when a stream last carried something, Unix nanoseconds

	mu      sync.Mutex
	retired bool
	open    map[*watched]bool
	empty   chan struct{} // closed when retired without streams
}

func newSession(s tunnel.Session) *session {
	return &session{Session: s, open: map[*watched]bool{}, empty: make(chan struct{})}
}

// begin takes on a stream, unless the session is retired.
func (s *session) begin() (*watched, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return nil, false
	}
	w := &watched{s: s}
	w.owes.Store(true) // until the target is reached
	s.open[w] = true
	return w, true
}

func (s *session) end(w *watched) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, w)
	if s.retired && len(s.open) == 0 {
		close(s.empty)
	}
}

func (s *session) retire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return
	}
	s.retired = true
	if len(s.open) == 0 {
		close(s.empty)
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), stopFor)
		defer cancel()
		if st, err := s.OpenStream(ctx); err == nil {
			st.Close()
		}
	}()
}

// quiet reports whether no target still owes an answer and the last bytes
// had time to arrive.
func (s *session) quiet() bool {
	if time.Since(time.Unix(0, s.last.Load())) < quietFor {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for w := range s.open {
		if w.owes.Load() {
			return false
		}
	}
	return true
}

// finish retires the session and closes it when its requests are answered.
// Connections that are merely open, which the edge keeps for later, do not
// count, nor do WebSockets.
func (s *session) finish() {
	s.retire()
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for start := time.Now(); !s.quiet() && time.Since(start) < stopFor; {
		select {
		case <-s.Done():
			return
		case <-t.C:
		}
	}
	s.Close()
}

// reached notes that the target answered the dial, or did not.
func (w *watched) reached() {
	w.owes.Store(false)
	w.s.last.Store(time.Now().UnixNano())
}

// watched is a connection to a target that notes who spoke last. After the
// edge did, the target owes an answer.
type watched struct {
	net.Conn
	s     *session
	owes  atomic.Bool
	ended func() // called when the visitor sends no more; may be nil
}

func (w *watched) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if n > 0 {
		w.owes.Store(false)
		w.s.last.Store(time.Now().UnixNano())
	}
	return n, err
}

func (w *watched) Write(b []byte) (int, error) {
	w.owes.Store(true)
	w.s.last.Store(time.Now().UnixNano())
	return w.Conn.Write(b)
}

func (w *watched) CloseWrite() error {
	if w.ended != nil {
		w.ended()
	}
	if c, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return w.Conn.Close()
}

// goneAfter is how long an answer may be stuck after the visitor's side
// ended, before the visitor counts as gone.
const goneAfter = 2 * time.Minute

// visitor is a stream of a tunnel over TCP. There, the edge says the same
// when a visitor has nothing more to send as when they left, such as halfway
// a download. The rest of the answer then waits for room that never comes,
// and would keep the connection to the target open for as long as the tunnel
// lasts. Over QUIC, writing fails at once when the visitor has left.
type visitor struct {
	net.Conn
	wait time.Duration
	done atomic.Bool
}

// ended also puts a limit on a write that is waiting already.
func (v *visitor) ended() {
	v.done.Store(true)
	_ = v.SetWriteDeadline(time.Now().Add(v.wait))
}

func (v *visitor) Write(b []byte) (int, error) {
	if v.done.Load() {
		_ = v.SetWriteDeadline(time.Now().Add(v.wait))
	}
	return v.Conn.Write(b)
}

// WriteTo lets io.Copy use the stream's own, which copies less.
func (v *visitor) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, v.Conn) }

func (v *visitor) CloseWrite() error {
	if c, ok := v.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return v.Conn.Close()
}
