package edge

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/THeuker/securetunnel/internal/api"
)

// When a session ends, so does all that it opened. A new request asks for a
// sign-in, but a WebSocket or a download that is already open would go on for
// hours: a remote desktop in a second tab, for example. And the app has a
// session of its own in a cookie, which would be waiting for whoever signs in
// next.

// sessionUse is a request under way that depends on a session.
type sessionUse struct {
	rt     *httpRoute
	claims api.SessionClaims
	cancel context.CancelFunc
	ended  atomic.Bool
}

type sessionUses struct {
	mu   sync.Mutex
	open map[*sessionUse]struct{}
}

// useSession makes ctx end with the session. Call done when the request is.
func (e *Edge) useSession(ctx context.Context, rt *httpRoute, c api.SessionClaims) (_ context.Context, u *sessionUse, done func()) {
	ctx, cancel := context.WithCancel(ctx)
	u = &sessionUse{rt: rt, claims: c, cancel: cancel}
	e.sessions.mu.Lock()
	if e.sessions.open == nil {
		e.sessions.open = map[*sessionUse]struct{}{}
	}
	e.sessions.open[u] = struct{}{}
	e.sessions.mu.Unlock()
	// It may have ended since the request was let in. A later end finds u.
	if e.sessionEnded(rt, c) {
		u.end()
	}
	return ctx, u, func() {
		cancel()
		e.sessions.mu.Lock()
		delete(e.sessions.open, u)
		e.sessions.mu.Unlock()
	}
}

func (u *sessionUse) end() {
	u.ended.Store(true)
	u.cancel()
}

// sessionEnded says whether a session was signed out, or began with a PIN
// that has changed.
func (e *Edge) sessionEnded(rt *httpRoute, c api.SessionClaims) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.sessRevoked[c.SID] || e.engines[rt.Org].OldPIN(rt.Name, c.Subject)
}

// endSessionUses cuts the open requests of sessions that have ended.
func (e *Edge) endSessionUses() {
	e.sessions.mu.Lock()
	open := make([]*sessionUse, 0, len(e.sessions.open))
	for u := range e.sessions.open {
		open = append(open, u)
	}
	e.sessions.mu.Unlock()
	n := 0
	for _, u := range open {
		if !u.ended.Load() && e.sessionEnded(u.rt, u.claims) {
			u.end()
			n++
		}
	}
	if n > 0 {
		e.log.Info("open requests closed: signed out", "requests", n)
	}
}

type sessionUseKey struct{}

// signedOut says whether a request failed because its session ended.
func signedOut(ctx context.Context) bool {
	u, ok := ctx.Value(sessionUseKey{}).(*sessionUse)
	return ok && u.ended.Load()
}

const forgetCookiesMax = 150 // headers that one answer may have for this

// forgetApp has the browser drop what an app keeps in it: the cookies it sent
// along, and the storage and cache of this hostname. "cookies" is not in
// Clear-Site-Data, because that would also sign the user out of every other
// website under the same domain. For the same reason, cookies for a whole
// parent domain stay.
func forgetApp(w http.ResponseWriter, req *http.Request, host string) {
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	w.Header().Set("Cache-Control", "no-store")
	// The browser does not say which path a cookie is for, but it is one
	// that this request is under.
	paths := []string{"/"}
	for i, c := range req.URL.Path {
		if c == '/' && i > 0 && len(paths) < 8 {
			paths = append(paths, req.URL.Path[:i], req.URL.Path[:i+1])
		}
	}
	if p := req.URL.Path; len(p) > 1 && !strings.HasSuffix(p, "/") {
		paths = append(paths, p)
	}
	n := 0
	seen := map[string]bool{sessionCookie: true}
	for _, c := range req.Cookies() {
		if seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		for _, p := range paths {
			for _, domain := range []string{"", host} {
				if n >= forgetCookiesMax {
					return
				}
				if strings.HasPrefix(c.Name, "__Host-") && (p != "/" || domain != "") {
					continue // cannot exist
				}
				http.SetCookie(w, &http.Cookie{Name: c.Name, Path: p, Domain: domain, MaxAge: -1, Secure: true, HttpOnly: true})
				n++
			}
		}
	}
}
