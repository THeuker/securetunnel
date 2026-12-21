package edge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/tunnel"
)

// ErrNoConnector means no connector for the route's site is online.
var ErrNoConnector = errors.New("no connector online for site")

// StatusError is a connector's refusal of a stream.
type StatusError struct {
	Status tunnel.Status
	Msg    string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("connector: %s: %s", e.Status, e.Msg)
}

// ConnectorInfo describes one live tunnel, for status and tests.
type ConnectorInfo struct {
	Org       string
	Site      string
	Name      string
	Transport string
	Remote    string
	Since     time.Time
}

type entry struct {
	info   ConnectorInfo
	sess   tunnel.Session
	key    string // org/site
	serial string // client certificate serial, hex
}

// registry tracks live tunnels per org/site key.
type registry struct {
	mu    sync.Mutex
	sites map[string][]*entry
	next  map[string]int
}

func newRegistry() *registry {
	return &registry{sites: map[string][]*entry{}, next: map[string]int{}}
}

func (r *registry) add(e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sites[e.key] = append(r.sites[e.key], e)
}

func (r *registry) remove(e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sites[e.key]
	if i := slices.Index(list, e); i >= 0 {
		r.sites[e.key] = slices.Delete(list, i, i+1)
	}
}

// candidates returns the site's tunnels in round-robin order.
func (r *registry) candidates(site string) []*entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sites[site]
	if len(list) == 0 {
		return nil
	}
	start := r.next[site] % len(list)
	r.next[site] = start + 1
	out := make([]*entry, 0, len(list))
	out = append(out, list[start:]...)
	return append(out, list[:start]...)
}

func (r *registry) list(site string) []ConnectorInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ConnectorInfo
	for _, e := range r.sites[site] {
		out = append(out, e.info)
	}
	return out
}

// closeWhere closes the tunnels matching f and returns how many.
func (r *registry) closeWhere(f func(*entry) bool) int {
	r.mu.Lock()
	var hit []*entry
	for _, l := range r.sites {
		for _, e := range l {
			if f(e) {
				hit = append(hit, e)
			}
		}
	}
	r.mu.Unlock()
	for _, e := range hit {
		e.sess.Close()
	}
	return len(hit)
}

func (r *registry) closeAll() {
	r.mu.Lock()
	var all []*entry
	for _, l := range r.sites {
		all = append(all, l...)
	}
	r.mu.Unlock()
	for _, e := range all {
		e.sess.Close()
	}
}

// dial opens a stream to target through a connector of site (an org/site key). It tries each
// live tunnel once; a refusal from a connector is final.
func (r *registry) dial(ctx context.Context, site, route, target string) (net.Conn, error) {
	cands := r.candidates(site)
	if len(cands) == 0 {
		return nil, ErrNoConnector
	}
	var lastErr error
	for _, e := range cands {
		st, err := e.sess.OpenStream(ctx)
		if err != nil {
			lastErr = err
			continue
		}
		if err := handshake(ctx, st, route, target); err != nil {
			st.Close()
			var se *StatusError
			if errors.As(err, &se) {
				return nil, err
			}
			lastErr = err
			continue
		}
		return st, nil
	}
	return nil, fmt.Errorf("all tunnels for site %s failed: %w", site, lastErr)
}

func handshake(ctx context.Context, st net.Conn, route, target string) error {
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = st.SetDeadline(deadline)
	defer st.SetDeadline(time.Time{})
	if err := tunnel.WriteHeader(st, tunnel.StreamHeader{Proto: tunnel.ProtoTCP, Route: route, Target: target}); err != nil {
		return err
	}
	status, msg, err := tunnel.ReadReply(st)
	if err != nil {
		return err
	}
	if status != tunnel.StatusOK {
		return &StatusError{Status: status, Msg: msg}
	}
	return nil
}
