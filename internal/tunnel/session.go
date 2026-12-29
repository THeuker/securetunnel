package tunnel

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/xtaci/smux"
)

// Transport names, as shown in logs and status.
const (
	TransportQUIC = "quic"
	TransportTCP  = "tcp"
)

// Session is one tunnel connection between a connector and an edge, carrying
// many streams. Either side can open streams; in practice the edge opens them.
type Session interface {
	// OpenStream opens a new bidirectional stream to the peer.
	OpenStream(ctx context.Context) (net.Conn, error)
	// AcceptStream waits for the peer to open a stream. It returns an error
	// once the session is closed.
	AcceptStream() (net.Conn, error)
	// Done is closed when the session ends for any reason.
	Done() <-chan struct{}
	Close() error
	RemoteAddr() net.Addr
	Transport() string
}

// QUICConfig is the quic-go configuration used by both sides.
func QUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       30 * time.Second,
		KeepAlivePeriod:      10 * time.Second,
		MaxIncomingStreams:   10000,
		EnableDatagrams:      true, // see ProtoUDP
		// What one stream may have under way. More makes a single download
		// over a long distance faster: this gives some 160 Mbit/s at 100 ms.
		MaxStreamReceiveWindow: 2 << 20,
		// All streams share this, because one tunnel carries everything. It
		// must be many times the above, also at the start: a few downloads
		// that nobody reads would hold up everyone else.
		InitialConnectionReceiveWindow: 64 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
	}
}

// SmuxConfig is the smux configuration used by both sides of the TCP fallback.
func SmuxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 10 * time.Second
	c.KeepAliveTimeout = 30 * time.Second
	// A stream waits for the other side after this much, so a small buffer
	// makes it slow over a distance.
	c.MaxStreamBuffer = 512 << 10
	// Shared by all streams, as above: 128 stalled ones do not hold up the
	// rest.
	c.MaxReceiveBuffer = 64 << 20
	return c
}

// --- QUIC ---

type quicSession struct {
	conn  *quic.Conn
	grams *datagrams
}

// NewQUICSession wraps an established QUIC connection.
func NewQUICSession(conn *quic.Conn) Session {
	return &quicSession{conn: conn, grams: newDatagrams(conn)}
}

func (s *quicSession) OpenStream(ctx context.Context) (net.Conn, error) {
	st, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStream{Stream: st, conn: s.conn, grams: s.grams}, nil
}

func (s *quicSession) AcceptStream() (net.Conn, error) {
	st, err := s.conn.AcceptStream(s.conn.Context())
	if err != nil {
		return nil, err
	}
	return &quicStream{Stream: st, conn: s.conn, grams: s.grams}, nil
}

func (s *quicSession) Done() <-chan struct{} { return s.conn.Context().Done() }
func (s *quicSession) Close() error          { return s.conn.CloseWithError(0, "closed") }
func (s *quicSession) RemoteAddr() net.Addr  { return s.conn.RemoteAddr() }
func (s *quicSession) Transport() string     { return TransportQUIC }

// quicStream adapts a QUIC stream to net.Conn.
type quicStream struct {
	*quic.Stream
	conn  *quic.Conn
	grams *datagrams
}

func (s *quicStream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *quicStream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Close ends both directions. A QUIC stream's own Close only ends the write side.
func (s *quicStream) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

// CloseWrite ends the write side and keeps reading.
func (s *quicStream) CloseWrite() error { return s.Stream.Close() }

// --- TLS over TCP with smux ---

type muxSession struct {
	sess *smux.Session
	conn net.Conn
}

// NewMuxClient starts the connector side of a TCP fallback session.
func NewMuxClient(conn net.Conn) (Session, error) {
	s, err := smux.Client(conn, SmuxConfig())
	if err != nil {
		return nil, err
	}
	return &muxSession{sess: s, conn: conn}, nil
}

// NewMuxServer starts the edge side of a TCP fallback session.
func NewMuxServer(conn net.Conn) (Session, error) {
	s, err := smux.Server(conn, SmuxConfig())
	if err != nil {
		return nil, err
	}
	return &muxSession{sess: s, conn: conn}, nil
}

func (s *muxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.sess.OpenStream()
}

func (s *muxSession) AcceptStream() (net.Conn, error) { return s.sess.AcceptStream() }
func (s *muxSession) Done() <-chan struct{}           { return s.sess.CloseChan() }
func (s *muxSession) RemoteAddr() net.Addr            { return s.conn.RemoteAddr() }
func (s *muxSession) Transport() string               { return TransportTCP }

func (s *muxSession) Close() error {
	err := s.sess.Close()
	s.conn.Close()
	return err
}

// Pipe copies bytes both ways between a and b until both directions finish,
// then closes both. Where a side supports half-close, EOF in one direction is
// passed on without cutting the other direction short.
func Pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
