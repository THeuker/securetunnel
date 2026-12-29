package connector

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// target is where an edge is reached, and the name on its certificate.
type target struct {
	edge, quic, serverName string
}

// link keeps the tunnels to one edge.
type link struct {
	name    string
	target  atomic.Pointer[target]
	tunnels atomic.Int32
	remote  atomic.Pointer[string] // the address the last tunnel really went to
	stop    context.CancelFunc
}

// links are the edges a connector keeps a tunnel to: those on the signed
// list, or the one from its config or enrollment while there is no list.
type links struct {
	mu   sync.Mutex
	ctx  context.Context // nil until Run
	want []api.ConnectorEdge
	m    map[string]*link
	wg   sync.WaitGroup
}

// setEdges takes a new list from the control plane.
func (c *Connector) setEdges(list []api.ConnectorEdge) {
	if c.pinned {
		return
	}
	c.links.mu.Lock()
	defer c.links.mu.Unlock()
	if slices.Equal(c.links.want, list) {
		return
	}
	c.links.want = list
	if c.links.ctx != nil {
		c.reconcile()
	}
}

// startLinks opens the tunnels.
func (c *Connector) startLinks(ctx context.Context) {
	c.links.mu.Lock()
	defer c.links.mu.Unlock()
	c.links.ctx = ctx
	c.reconcile()
}

// reconcile has a link for each wanted edge, and no others. Needs links.mu.
func (c *Connector) reconcile() {
	l := &c.links
	if l.ctx.Err() != nil {
		return
	}
	want := map[string]target{}
	for _, e := range l.want {
		want[e.Name] = target{edge: e.Address, quic: e.Address, serverName: e.ServerName}
	}
	if len(want) == 0 {
		want[api.BuiltinEdge] = target{edge: c.cfg.Edge, quic: c.cfg.EdgeQUIC, serverName: c.cfg.ServerName}
	}
	var fresh []*link
	for name, t := range want {
		old := l.m[name]
		if old != nil {
			if *old.target.Load() == t {
				continue
			}
			if old.leadsTo(l.ctx, t) {
				old.target.Store(&t) // for the next time; what is open stays
				continue
			}
			c.log.Info("an edge has a new address", "edge", name, "address", t.edge)
		}
		n := c.startLink(name, t)
		fresh = append(fresh, n)
		if old != nil {
			l.wg.Go(func() { old.stopAfter(l.ctx, n) })
		}
	}
	for name, old := range l.m {
		if _, ok := want[name]; !ok {
			c.log.Info("an edge is gone; closing the tunnel to it", "edge", name)
			delete(l.m, name)
			l.wg.Go(func() { old.stopAfter(l.ctx, fresh...) })
		}
	}
	c.report()
}

func (c *Connector) startLink(name string, t target) *link {
	ctx, cancel := context.WithCancel(c.links.ctx)
	n := &link{name: name, stop: cancel}
	n.target.Store(&t)
	if c.links.m == nil {
		c.links.m = map[string]*link{}
	}
	c.links.m[name] = n
	for i := range c.cfg.Connections {
		c.links.wg.Go(func() { c.loop(ctx, n, i) })
	}
	return n
}

// leadsTo says whether the open tunnel already goes to t.
func (l *link) leadsTo(ctx context.Context, t target) bool {
	remote := l.remote.Load()
	if l.tunnels.Load() == 0 || remote == nil || l.target.Load().serverName != t.serverName {
		return false
	}
	host, port, err := net.SplitHostPort(t.edge)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return true // no better idea than to stay
	}
	for _, ip := range ips {
		if net.JoinHostPort(ip.Unmap().String(), port) == *remote {
			return true
		}
	}
	return false
}

// stopAfter ends a link once one that takes over has a tunnel, or fails to
// get one for a while.
func (l *link) stopAfter(ctx context.Context, next ...*link) {
	defer l.stop()
	for start := time.Now(); len(next) > 0 && time.Since(start) < 15*time.Second; {
		if slices.ContainsFunc(next, func(n *link) bool { return n.tunnels.Load() > 0 }) {
			sleep(ctx, settleFor)
			return
		}
		if !sleep(ctx, 50*time.Millisecond) {
			return
		}
	}
}

// opened notes a new tunnel.
func (c *Connector) opened(l *link, remote net.Addr) {
	if remote != nil {
		s := remote.String()
		if h, p, err := net.SplitHostPort(s); err == nil {
			s = net.JoinHostPort(strings.TrimPrefix(h, "::ffff:"), p)
		}
		l.remote.Store(&s)
	}
	l.tunnels.Add(1)
	c.tunnels.Add(1)
	c.report()
}

func (c *Connector) closed(l *link) {
	l.tunnels.Add(-1)
	c.tunnels.Add(-1)
	c.report()
}

// report notes the tunnels for "st health" and tells the control plane.
func (c *Connector) report() {
	c.writeStatus()
	if c.agent != nil {
		c.agent.Changed()
	}
}

// status is what the control plane hears with each poll: how many tunnels
// are open, and to which edges.
func (c *Connector) status() url.Values {
	c.links.mu.Lock()
	defer c.links.mu.Unlock()
	q := url.Values{"tunnels": {strconv.Itoa(int(c.tunnels.Load()))}}
	if len(c.links.m) > 0 {
		var parts []string
		for _, name := range slices.Sorted(maps.Keys(c.links.m)) {
			parts = append(parts, fmt.Sprintf("%s:%d", name, c.links.m[name].tunnels.Load()))
		}
		q.Set("edges", strings.Join(parts, ","))
	}
	return q
}

func (c *Connector) tlsFor(t *target) *tls.Config {
	tc := c.tlsConf.Clone()
	tc.ServerName = t.serverName
	return tc
}

func (l *link) logger(log *slog.Logger) *slog.Logger {
	return log.With("edge", l.name, "address", l.target.Load().edge)
}
