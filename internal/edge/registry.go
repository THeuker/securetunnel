package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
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
	Replaced  bool // the connector uses another tunnel now, and this one only for what is still open
}

type entry struct {
	info   ConnectorInfo
	sess   tunnel.Session
	key    string // org/site
	serial string // client certificate serial, hex

	probing atomic.Bool // see probe
	// Guarded by registry.mu:
	doubt  bool                 // its connector came back; it may be a dead one
	failed map[string]time.Time // targets it could not reach lately
}

// How the edge gets past a tunnel or connector that does not work. They are
// variables for tests.
var (
	// A tunnel that leaves a request without an answer for replyAfter gets
	// probed, and is closed when it does not answer that within probeTimeout.
	replyAfter   = 2 * time.Second
	probeTimeout = 5 * time.Second
	// A request waits this long for a tunnel that just dropped to come back,
	// if that was no longer than lostLately ago.
	returnWait = 5 * time.Second
	lostLately = time.Minute
	// A request waits this long for a connector to hear of a new service.
	allowWait = 2 * time.Second
	// A connector that cannot reach a target comes last for it this long.
	failedFor = 30 * time.Second
)

// registry tracks live tunnels per org/site key.
type registry struct {
	mu    sync.Mutex
	sites map[string][]*entry
	next  map[string]int
	lost  map[string]time.Time // when a site's last tunnel closed
	added chan struct{}        // closed and replaced when a tunnel is added
	moved func(*entry)         // told when a connector has replaced a tunnel
}

func newRegistry() *registry {
	return &registry{sites: map[string][]*entry{}, next: map[string]int{}, lost: map[string]time.Time{}, added: make(chan struct{})}
}

func (r *registry) add(e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// A connector that restarts or changes networks may leave a dead tunnel
	// behind that would hold up requests until it times out.
	for _, old := range r.sites[e.key] {
		if old.info.Name == e.info.Name {
			old.doubt = true
			go r.probe(old)
			if old.info.Transport == tunnel.TransportTCP && e.info.Transport == tunnel.TransportQUIC {
				r.replaced(old) // it got back to QUIC
			}
		}
	}
	r.sites[e.key] = append(r.sites[e.key], e)
	delete(r.lost, e.key)
	close(r.added)
	r.added = make(chan struct{})
}

// replaced notes that a connector has moved to another tunnel, or is
// stopping. Its streams go on, and new ones only try it when there is no
// other. r.mu must be held.
func (r *registry) replaced(e *entry) {
	if e.info.Replaced {
		return
	}
	e.info.Replaced = true
	if r.moved != nil {
		r.moved(e)
	}
}

// retire does the same for a connector that says so.
func (r *registry) retire(e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.replaced(e)
}

func (r *registry) remove(e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sites[e.key]
	if i := slices.Index(list, e); i >= 0 {
		list = slices.Delete(list, i, i+1)
		r.sites[e.key] = list
		if len(list) == 0 {
			delete(r.sites, e.key)
			delete(r.next, e.key)
			r.lost[e.key] = time.Now()
		}
	}
	// If its replacement did not last, a connector goes on with the tunnel it
	// had. If it does not, the next request on that one tells.
	same := func(o *entry) bool { return o.info.Name == e.info.Name }
	if !e.info.Replaced && !slices.ContainsFunc(list, func(o *entry) bool { return same(o) && !o.info.Replaced }) {
		for _, o := range list {
			if same(o) {
				o.info.Replaced = false
			}
		}
	}
	for k, at := range r.lost {
		if time.Since(at) > lostLately {
			delete(r.lost, k)
		}
	}
}

// probe closes a tunnel that no longer answers. It asks for a protocol that
// does not exist, which every version of the connector refuses at once.
func (r *registry) probe(e *entry) {
	if !e.probing.CompareAndSwap(false, true) {
		return
	}
	defer e.probing.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	st, err := e.sess.OpenStream(ctx)
	if err == nil {
		err = handshake(ctx, st, 0, "", "")
		st.Close()
	}
	var refused *StatusError
	if err != nil && !errors.As(err, &refused) {
		e.sess.Close()
		return
	}
	r.mu.Lock()
	e.doubt = false
	r.mu.Unlock()
}

// candidates returns the site's tunnels in round-robin order, with those
// that are less likely to work for target last.
func (r *registry) candidates(site, target string) []*entry {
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
	out = append(out, list[:start]...)
	worse := func(e *entry) int {
		n := 0
		if at, ok := e.failed[target]; ok && time.Since(at) < failedFor {
			n = 1
		}
		if e.doubt {
			n = 2
		}
		if e.info.Replaced {
			n = 3
		}
		return n
	}
	slices.SortStableFunc(out, func(a, b *entry) int { return worse(a) - worse(b) })
	return out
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

// dial opens a stream to target through a connector of site (an org/site
// key). A connector that refuses or cannot reach the target is no reason to
// give up while another one may. Nothing has reached the target when a dial
// fails, so trying again is safe.
func (r *registry) dial(ctx context.Context, site, route, target string) (net.Conn, error) {
	return r.dialProto(ctx, tunnel.ProtoTCP, site, route, target)
}

func (r *registry) dialProto(ctx context.Context, proto tunnel.Proto, site, route, target string) (net.Conn, error) {
	start := time.Now()
	for {
		r.mu.Lock()
		added := r.added
		lost, wasUp := r.lost[site]
		r.mu.Unlock()
		cands := r.candidates(site, failedKey(proto, target))
		var refused *StatusError
		var broken error
		tried := map[string]bool{} // connectors that answered
		for _, e := range cands {
			if tried[e.info.Name] {
				continue
			}
			st, err := r.open(ctx, e, proto, route, target)
			if err == nil {
				return st, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var se *StatusError
			if !errors.As(err, &se) {
				broken = err
				continue
			}
			tried[e.info.Name] = true
			// Not reaching the target says more than not being allowed to.
			if refused == nil || refused.Status == tunnel.StatusDenied {
				refused = se
			}
		}
		var wait time.Duration // before looking again
		switch waited := time.Since(start); {
		case refused != nil && refused.Status == tunnel.StatusDenied && waited < allowWait:
			// The edge hears of a new service a moment before the connector.
			wait = 200 * time.Millisecond
		case refused != nil:
			return nil, refused
		case waited < returnWait && (broken != nil || wasUp && time.Since(lost) < lostLately):
			wait = returnWait - waited
			if broken != nil {
				wait = min(wait, 500*time.Millisecond)
			}
		case broken != nil:
			return nil, fmt.Errorf("all tunnels for site %s failed: %w", site, broken)
		default:
			return nil, ErrNoConnector
		}
		t := time.NewTimer(wait)
		select {
		case <-added:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
}

// failedKey is target in entry.failed.
func failedKey(proto tunnel.Proto, target string) string {
	if proto == tunnel.ProtoUDP {
		return tunnel.UDPTarget(target)
	}
	return target
}

// open opens a stream to target on one tunnel.
func (r *registry) open(ctx context.Context, e *entry, proto tunnel.Proto, route, target string) (net.Conn, error) {
	slow := time.AfterFunc(replyAfter, func() { r.probe(e) })
	defer slow.Stop()
	octx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	st, err := e.sess.OpenStream(octx)
	if err != nil {
		return nil, err
	}
	if err = handshake(octx, st, proto, route, target); err != nil {
		st.Close()
	}
	var se *StatusError
	unreachable := errors.As(err, &se) && se.Status == tunnel.StatusDialFailed
	r.mu.Lock()
	if errors.Is(err, io.EOF) {
		// Closed without a reply: the connector takes no more on this one.
		r.replaced(e)
	}
	if unreachable {
		if e.failed == nil {
			e.failed = map[string]time.Time{}
		}
		for t, at := range e.failed {
			if time.Since(at) > failedFor {
				delete(e.failed, t)
			}
		}
		e.failed[failedKey(proto, target)] = time.Now()
	} else if err == nil {
		delete(e.failed, failedKey(proto, target))
	}
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return st, nil
}

func handshake(ctx context.Context, st net.Conn, proto tunnel.Proto, route, target string) error {
	if d, ok := ctx.Deadline(); ok {
		_ = st.SetDeadline(d)
	}
	defer st.SetDeadline(time.Time{})
	if err := tunnel.WriteHeader(st, tunnel.StreamHeader{Proto: proto, Route: route, Target: target}); err != nil {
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
