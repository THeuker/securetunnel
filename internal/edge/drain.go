package edge

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"
)

// An edge that stops lets the requests that are under way finish first.
// While it waits it takes no new visitors, so it must not wait long: with one
// edge, nobody else gets in until the next one runs.

const (
	// drainFor is how long requests get. Docker kills a container 10 seconds
	// after it asks it to stop.
	drainFor = 5 * time.Second
	// lastBytes is how long finished answers get to leave.
	lastBytes = time.Second
)

type runningKey struct{}

// countRunning counts the requests under way.
func (e *Edge) countRunning(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		e.running.Add(1)
		done := sync.OnceFunc(func() { e.running.Add(-1) })
		defer done()
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), runningKey{}, done)))
	})
}

// neverEnds says that a request is not worth waiting for: a WebSocket, a TCP
// stream or live updates, which last until someone closes the page.
func neverEnds(ctx context.Context) {
	if done, ok := ctx.Value(runningKey{}).(func()); ok {
		done()
	}
}

// Drain stops taking connections and waits for the requests under way, but
// not for long. Call Close after it.
func (e *Edge) Drain() {
	e.mu.Lock()
	stop, https := slices.Clone(e.stopTaking), e.httpsSrv
	for _, tr := range e.tcp {
		if tr.route.Type == "tcp" {
			stop = append(stop, tr.ln.Close)
		}
	}
	e.mu.Unlock()
	if https == nil || !e.draining.CompareAndSwap(false, true) {
		return
	}
	for _, f := range stop {
		_ = f()
	}
	ctx, cancel := context.WithTimeout(context.Background(), drainFor+lastBytes)
	defer cancel()
	left := make(chan struct{})
	go func() {
		// Tells browsers to go elsewhere, and closes connections once their
		// last answer is out. Connectors on TCP are connections too.
		_ = https.Shutdown(ctx)
		close(left)
	}()
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for start := time.Now(); e.running.Load() > 0; <-t.C {
		if time.Since(start) > drainFor {
			e.log.Info("stopping with requests under way", "requests", e.running.Load())
			break
		}
	}
	e.reg.closeAll()
	select {
	case <-left:
	case <-time.After(lastBytes):
	}
}

// leaveIdle closes the unused connections to a site's apps, some of which
// hold up a tunnel that its connector no longer wants, until that tunnel is
// gone. Those in use close after their request, see visitorUpstream.begin.
func (e *Edge) leaveIdle(site string, gone <-chan struct{}) {
	to := e.toSite(site)
	var shared []*upstream
	e.mu.RLock()
	for _, rt := range e.routes {
		if rt.proxy == nil {
			continue
		}
		if t := rt.proxy.Transport.(*visitorTransport); t.to == to && t.share {
			shared = append(shared, t.shared.Swap(t.newShared()))
		}
	}
	e.mu.RUnlock()
	for start := time.Now(); time.Since(start) < 5*time.Minute; {
		e.browsers.Range(func(_, bc any) bool {
			bc.(*browserConn).leaveIdle(to)
			return true
		})
		for _, u := range shared {
			u.CloseIdleConnections()
		}
		select {
		case <-gone:
			return
		case <-time.After(time.Second):
		}
	}
}
