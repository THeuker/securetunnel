package edge

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/THeuker/securetunnel/internal/tunnel"
)

// Some apps remember who signed in on a connection instead of asking for a
// cookie with every request. If two people's requests reach such an app over
// one connection, one is taken for the other. So no connection to an app
// carries the requests of two visitors, unless the route shares them.

const (
	// visitorAtOnce is how many requests of one visitor an app without
	// HTTP/2 gets at once. Browsers do the same, but send far more over the
	// HTTP/2 they speak with the edge.
	visitorAtOnce = 6
	// visitorHTTP2 is how many connections a visitor gets to an app with
	// HTTP/2, and visitorHTTP2AtOnce how many requests those carry: apps
	// allow 100 or more on one.
	visitorHTTP2       = 2
	visitorHTTP2AtOnce = 100
	// visitorSlow is when a request stops counting for visitorAtOnce, so that
	// a few that stay open, for live updates, do not hold up the rest.
	visitorSlow = 2 * time.Second
	// visitorIdle is how long a visitor's connection stays open unused.
	visitorIdle = 30 * time.Second
	// busy is how many open connections through a site's connectors leave a
	// visitor visitorAtOnceBusy requests at once instead. A tunnel carries
	// 10,000, and a connector's machine has some 16,000 to 28,000 ports for
	// connections to one app, each of which stays taken for a minute or more
	// after use. So reusing a connection is better than opening another.
	busy              = 1500
	visitorAtOnceBusy = 2
	// full is how many make the edge close a visitor's connections as soon as
	// none of their requests is under way.
	full = 7000
	// openAtOnce is how many connections to one app are being set up at the
	// same time. An app refuses them when too many wait to be accepted.
	openAtOnce = 100
	// openWait is how long a connection waits for its turn.
	openWait = 15 * time.Second
)

// openAgain are the pauses before trying again when an app refuses a
// connection, which it also does for a moment when it is flooded.
var openAgain = []time.Duration{150 * time.Millisecond, 500 * time.Millisecond}

// openAgainWithin is how soon it must have failed for that: an address that
// does not answer at all takes longer, and will not answer now either.
const openAgainWithin = 3 * time.Second

var errOpenBusy = errors.New("too many connections to it are being opened at once")

// opener limits how fast connections to one app are set up.
type opener chan struct{}

func (o opener) dial(connect dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		start := time.Now()
		for try := 0; ; try++ {
			c, err := o.once(ctx, connect, network, addr)
			var refused *StatusError
			if err == nil || try == len(openAgain) || time.Since(start) > openAgainWithin ||
				!errors.As(err, &refused) || refused.Status != tunnel.StatusDialFailed {
				return c, err
			}
			select {
			case <-time.After(openAgain[try] + rand.N(openAgain[try])):
			case <-ctx.Done():
				return nil, err
			}
		}
	}
}

func (o opener) once(ctx context.Context, connect dialFunc, network, addr string) (net.Conn, error) {
	select {
	case o <- struct{}{}:
	default:
		wait := time.NewTimer(openWait)
		defer wait.Stop()
		select {
		case o <- struct{}{}:
		case <-wait.C:
			return nil, &reachError{errOpenBusy}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	defer func() { <-o }()
	return connect(ctx, network, addr)
}

// countedConn lowers n when it closes.
type countedConn struct {
	net.Conn
	n    *atomic.Int64
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.n.Add(-1) })
	return c.Conn.Close()
}

// siteConns is about the connections to apps through a site's connectors.
type siteConns struct {
	open  atomic.Int64 // how many there are
	moves atomic.Int64 // how often a connector took no more on a tunnel
}

func (e *Edge) toSite(site string) *siteConns {
	n, _ := e.siteConns.LoadOrStore(site, new(siteConns))
	return n.(*siteConns)
}

// browserConn is a connection from a browser, with the connections to apps
// that were opened for it.
type browserConn struct {
	mu     sync.Mutex
	closed bool
	sets   map[visitorKey]*visitorUpstream
}

// visitorKey tells visitors on one browser connection apart: a load balancer
// or a company proxy may send several people's requests over one.
type visitorKey struct {
	route *visitorTransport
	who   string
}

type browserConnKey struct{}

// connContext and connState follow the browser connections of an http.Server.
func (e *Edge) connContext(ctx context.Context, c net.Conn) context.Context {
	bc := &browserConn{}
	e.browsers.Store(c, bc)
	return context.WithValue(ctx, browserConnKey{}, bc)
}

func (e *Edge) connState(c net.Conn, s http.ConnState) {
	if s != http.StateClosed && s != http.StateHijacked {
		return
	}
	if bc, ok := e.browsers.LoadAndDelete(c); ok {
		bc.(*browserConn).close()
	}
}

func (b *browserConn) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for _, u := range b.sets {
		u.CloseIdleConnections()
	}
	b.sets = nil
}

// leaveIdle closes unused connections to a site's apps from before a tunnel
// was replaced.
func (b *browserConn) leaveIdle(to *siteConns) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, u := range b.sets {
		if k.route.to != to {
			continue
		}
		u.mu.Lock()
		if u.set != nil && u.set.moves != to.moves.Load() {
			u.set.CloseIdleConnections()
		}
		u.mu.Unlock()
	}
}

// get returns the connections for k, and drops those of visitors that are
// gone: http.Transport closes what is left by itself.
func (b *browserConn) get(k visitorKey) *visitorUpstream {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.sets[k]
	if u == nil {
		for old, o := range b.sets {
			if now.Sub(o.used) > 2*visitorIdle {
				delete(b.sets, old)
			}
		}
		u = newVisitorUpstream(k.route)
		if b.sets == nil && !b.closed {
			b.sets = map[visitorKey]*visitorUpstream{}
		}
		if !b.closed {
			b.sets[k] = u
		}
	}
	u.used = now
	return u
}

func (b *browserConn) gone() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// visitorTransport sends each visitor's requests to an app over connections
// of their own, or everyone's over shared ones.
type visitorTransport struct {
	share     bool
	shared    atomic.Pointer[upstream]
	newShared func() *upstream
	fresh     func(limit int) *upstream // with at most limit connections, not counting WebSockets
	to        *siteConns
	h2        atomic.Bool // it last answered with HTTP/2: one connection carries many requests
}

func (t *visitorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.share {
		return t.shared.Load().RoundTrip(req)
	}
	b, ok := req.Context().Value(browserConnKey{}).(*browserConn)
	if !ok { // never through the edge's listener
		u := t.fresh(1)
		defer u.CloseIdleConnections()
		return u.RoundTrip(req)
	}
	return b.get(visitorKey{t, visitOf(req.Context()).session}).roundTrip(req, b)
}

// visitorUpstream holds one visitor's connections to one app.
type visitorUpstream struct {
	route      *visitorTransport
	used       time.Time     // guarded by browserConn.mu
	slots, few chan struct{} // for requests that are not slow

	mu     sync.Mutex
	active int
	set    *connSet
}

// connSet is a limited set of connections. Without the limit, http.Transport
// opens one for every request that finds none free, even if one becomes free
// long before the new one is ready.
type connSet struct {
	*upstream
	limit, active int
	moves         int64 // siteConns.moves when it was new
}

func newVisitorUpstream(t *visitorTransport) *visitorUpstream {
	return &visitorUpstream{route: t, slots: make(chan struct{}, visitorAtOnce), few: make(chan struct{}, visitorAtOnceBusy)}
}

// begin picks the connections for a request. Slow requests can fill a set;
// the rest then go on with another.
func (u *visitorUpstream) begin(limit int) *connSet {
	u.mu.Lock()
	defer u.mu.Unlock()
	room := limit
	if u.set != nil {
		room = u.set.limit
	}
	if u.route.h2.Load() {
		limit, room = min(limit, visitorHTTP2), visitorHTTP2AtOnce
	}
	// After a move, a set only finishes the requests it has: a connection
	// that is always in use would keep the old tunnel busy for as long.
	moves := u.route.to.moves.Load()
	if u.set == nil || u.set.active >= room || u.set.moves != moves {
		if u.set != nil {
			u.set.CloseIdleConnections()
		}
		u.set = &connSet{upstream: u.route.fresh(limit), limit: limit, moves: moves}
	}
	u.active++
	u.set.active++
	return u.set
}

func (u *visitorUpstream) end(s *connSet, b *browserConn) {
	u.mu.Lock()
	u.active--
	s.active--
	unused := s != u.set || u.active == 0 && u.route.to.open.Load() > full
	u.mu.Unlock()
	if unused || b.gone() {
		s.CloseIdleConnections()
	}
}

func (u *visitorUpstream) CloseIdleConnections() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.set != nil {
		u.set.CloseIdleConnections()
	}
}

func (u *visitorUpstream) roundTrip(req *http.Request, b *browserConn) (*http.Response, error) {
	slots, limit := u.slots, visitorAtOnce
	if u.route.to.open.Load() > busy {
		slots, limit = u.few, visitorAtOnceBusy
	}
	if req.Header.Get("Upgrade") != "" {
		s := u.begin(limit)
		defer u.end(s, b)
		return s.RoundTrip(req) // a WebSocket keeps its connection to itself
	}
	release := func() {}
	if !u.route.h2.Load() {
		select {
		case slots <- struct{}{}:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		free := sync.OnceFunc(func() { <-slots })
		slow := time.AfterFunc(visitorSlow, free)
		release = func() { slow.Stop(); free() }
	}
	s := u.begin(limit)
	done := sync.OnceFunc(func() { u.end(s, b); release() })
	resp, err := s.RoundTrip(req)
	if err != nil {
		done()
		return nil, err
	}
	if h2 := resp.ProtoMajor == 2; h2 != u.route.h2.Load() {
		u.route.h2.Store(h2)
	}
	resp.Body = &doneBody{ReadCloser: resp.Body, done: done}
	return resp, nil
}

type doneBody struct {
	io.ReadCloser
	done func()
}

func (b *doneBody) Close() error {
	err := b.ReadCloser.Close()
	b.done()
	return err
}
