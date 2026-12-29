package edge

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

const (
	accessLogInterval = 10 * time.Second
	accessLogBatch    = 200   // events in one report, which must stay under 1 MB
	accessLogMax      = 10000 // events waiting to be reported
	// Strangers can make up addresses and paths without end. Past this many
	// events without a user, an organization's others are counted together.
	accessLogStrangers = 500
)

// visit is what the access log says about one request. It travels in the
// request's context, because what happened is known in several places.
type visit struct {
	who, outcome, reason string
	session              string            // tells the visitor's requests from those of others
	upgraded             func()            // notes an upgrade at once: it can stay open for hours
	claims               api.SessionClaims // of the visitor's session, if the request came with one
}

type visitCtxKey struct{}

func withVisit(ctx context.Context, v *visit) context.Context {
	return context.WithValue(ctx, visitCtxKey{}, v)
}

func visitOf(ctx context.Context) *visit {
	if v, ok := ctx.Value(visitCtxKey{}).(*visit); ok {
		return v
	}
	return &visit{}
}

func (v *visit) refused(reason string) { v.outcome, v.reason = api.AccessRefused, reason }
func (v *visit) failed(reason string)  { v.outcome, v.reason = api.AccessFailed, reason }

const (
	reasonAddress = policy.RefusedAddress
	reasonNobody  = "The rules let nobody in"
	reasonToken   = "Unknown or expired service token"
	reasonEngine  = "The access rules could not be loaded"
)

// failure says in plain words why a target did not answer.
func failure(err error) string {
	var refused *StatusError
	switch {
	case errors.Is(err, ErrNoConnector):
		return "No connector online"
	case errors.As(err, &refused) && refused.Status == tunnel.StatusDialFailed:
		return "The connector cannot reach it: " + refused.Msg
	case errors.As(err, &refused) && refused.Status == tunnel.StatusBadRequest:
		return "The connector is too old for UDP: update it"
	}
	return err.Error()
}

type accessKey struct {
	org, resource, who, client, outcome, reason, method string
	status                                              int
	minute                                              int64
}

// accessEvents collects what happened between two reports. A page is many
// requests, so the same thing in the same minute is one event with a count.
type accessEvents struct {
	mu        sync.Mutex
	seen      map[accessKey]*api.AccessEvent
	strangers map[string]int // events without a user, per organization
	dropped   int
}

func (a *accessEvents) note(ev api.AccessEvent) {
	k := accessKey{org: ev.Org, resource: ev.Resource, who: ev.Who, client: ev.Client, outcome: ev.Outcome,
		reason: ev.Reason, minute: ev.Time.Unix() / 60, status: ev.Status, method: ev.Method}
	if ev.Outcome == api.AccessOpened && ev.Status < 400 {
		// Not a row for each redirect, form and unchanged picture.
		k.status, k.method = 0, ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen, a.strangers = map[accessKey]*api.AccessEvent{}, map[string]int{}
	}
	old := a.seen[k]
	if old == nil && ev.Who == "" && a.strangers[ev.Org] >= accessLogStrangers {
		k.client, k.reason, k.method = "", "", ""
		ev.Client, ev.Reason, ev.Method, ev.Path = "", "", "", ""
		old = a.seen[k]
	}
	if old != nil {
		old.Count += ev.Count
		old.Millis = max(old.Millis, ev.Millis)
		if ev.Until.After(old.Until) {
			old.Until = ev.Until
		}
		return
	}
	if len(a.seen) >= accessLogMax {
		a.dropped += ev.Count
		return
	}
	if ev.Who == "" {
		a.strangers[ev.Org]++
	}
	a.seen[k] = &ev
}

func (a *accessEvents) take() ([]api.AccessEvent, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]api.AccessEvent, 0, len(a.seen))
	for _, ev := range a.seen {
		out = append(out, *ev)
	}
	dropped := a.dropped
	a.seen, a.strangers, a.dropped = nil, nil, 0
	return out, dropped
}

// noteAccess puts one use of a route in the access log.
func (e *Edge) noteAccess(r Route, v *visit, client, method, path string, status int, start time.Time) {
	if e.cfg.Auth == nil || v.outcome == "" {
		return // no control plane to report to, or nothing but a sign-in
	}
	if ap, ok := addrOf(client); ok {
		client = ap.Addr().Unmap().String()
	}
	if len(path) > api.MaxAccessText {
		path = strings.ToValidUTF8(path[:api.MaxAccessText], "")
	}
	reason := v.reason
	if len(reason) > api.MaxAccessText {
		reason = strings.ToValidUTF8(reason[:api.MaxAccessText], "")
	}
	now := time.Now()
	e.access.note(api.AccessEvent{Time: start.UTC(), Until: now.UTC(), Org: r.Org, Resource: r.Name, Who: v.who, Client: client,
		Outcome: v.outcome, Reason: reason, Status: status, Method: method, Path: path, Count: 1, Millis: now.Sub(start).Milliseconds()})
}

// logVisit notes a request.
func (e *Edge) logVisit(rt *httpRoute, v *visit, req *http.Request, status int, start time.Time) {
	// Never the query: it can hold secrets.
	e.noteAccess(rt.Route, v, req.RemoteAddr, req.Method, req.URL.Path, status, start)
}

// reportAccess sends the access log to the control plane, and once more when
// the edge closes. What fails to arrive is kept for next time.
func (e *Edge) reportAccess(stop <-chan struct{}) {
	defer e.wg.Done()
	interval := e.cfg.AccessLogInterval
	if interval <= 0 {
		interval = accessLogInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	failing := false
	send := func() {
		events, dropped := e.access.take()
		if dropped > 0 {
			e.log.Warn("access log is full; requests not recorded", "requests", dropped)
		}
		for len(events) > 0 {
			n := min(len(events), accessLogBatch)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := e.cfg.Auth.AccessLog(ctx, events[:n])
			cancel()
			if err != nil {
				if !failing {
					e.log.Warn("report the access log; will keep trying", "err", err)
				}
				failing = true
				for _, ev := range events {
					e.access.note(ev)
				}
				return
			}
			failing = false
			events = events[n:]
		}
	}
	for {
		select {
		case <-t.C:
			send()
		case <-stop:
			send()
			return
		}
	}
}
