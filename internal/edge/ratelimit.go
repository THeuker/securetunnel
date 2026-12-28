package edge

import (
	"crypto/sha256"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/page"
)

const (
	// defaultSignInLimit is for an address, as nobody is known yet. A
	// sign-in is about three requests, and an office shares one address.
	defaultSignInLimit = 600
	// guessLimit is how many different wrong service tokens an address may
	// send an organization in a minute.
	guessLimit = 30
	// guessMemory is how long a wrong token is remembered, so that a script
	// that keeps sending an old one counts once, and does not shut out the
	// others at its address.
	guessMemory = 10 * time.Minute
	limiterMax  = 100000 // visitors remembered

	reasonLimit   = "Too many requests"
	reasonSignIns = "Too many sign-in attempts"
	reasonGuesses = "Too many wrong service tokens"
)

type limitKey struct {
	kind byte // 'r' requests, 's' sign-ins, 'g' guesses, 'w' a wrong token
	on   string
	who  string
}

// limiter allows each key a number of requests per minute: that many at
// once, and then as fast as they come back. It remembers one time per key,
// at which the key has everything back (GCRA). Each edge counts for itself.
type limiter struct {
	mu    sync.Mutex
	full  map[limitKey]time.Time
	swept time.Time
}

// take counts a request, or returns how long to wait. A limit of 0 or less
// is no limit.
func (l *limiter) take(k limitKey, perMinute int, now time.Time) time.Duration {
	if perMinute <= 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	next, wait := l.next(k, perMinute, now)
	if wait <= 0 {
		l.set(k, next, now)
	}
	return wait
}

// peek is take without counting.
func (l *limiter) peek(k limitKey, perMinute int, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, wait := l.next(k, perMinute, now)
	return wait
}

func (l *limiter) next(k limitKey, perMinute int, now time.Time) (time.Time, time.Duration) {
	next := l.full[k]
	if next.Before(now) {
		next = now
	}
	next = next.Add(time.Minute / time.Duration(perMinute))
	return next, max(0, next.Sub(now)-time.Minute)
}

// set needs l.mu held. With too many visitors to remember, new ones are let
// through: refusing them would shut out everyone else.
func (l *limiter) set(k limitKey, t, now time.Time) {
	if l.full == nil {
		l.full = map[limitKey]time.Time{}
	}
	since := now.Sub(l.swept)
	if since > time.Minute || len(l.full) >= limiterMax && since > time.Second {
		l.swept = now
		for k, t := range l.full {
			if !t.After(now) {
				delete(l.full, k)
			}
		}
	}
	if _, known := l.full[k]; known || len(l.full) < limiterMax {
		l.full[k] = t
	}
}

// guess limits service tokens: wrong ones count, and past the limit the
// address cannot use right ones either, or guessing would go on unnoticed.
func (l *limiter) guess(org string, ip netip.Addr, secret string, right bool, now time.Time) time.Duration {
	k := limitKey{'g', org, addressKey(ip)}
	if right {
		return l.peek(k, guessLimit, now)
	}
	sum := sha256.Sum256([]byte(secret))
	seen := limitKey{'w', org, k.who + " " + string(sum[:])}
	l.mu.Lock()
	known := l.full[seen].After(now)
	l.mu.Unlock()
	if known {
		return 0
	}
	wait := l.take(k, guessLimit, now)
	if wait == 0 {
		l.mu.Lock()
		l.set(seen, now.Add(guessMemory), now)
		l.mu.Unlock()
	}
	return wait
}

// addressKey is what counts as one address. An IPv6 user has a whole /64.
func addressKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// overLimit counts a request on a route. who is the signed-in user or the
// service token, and empty for a visitor known only by address.
func (e *Edge) overLimit(r *Route, who string, ip netip.Addr) time.Duration {
	limit := r.RateLimit
	if limit == 0 {
		limit = api.DefaultRateLimit
	}
	if who == "" {
		who = "address " + addressKey(ip)
	}
	return e.limits.take(limitKey{'r', r.key(), who}, limit, time.Now())
}

// overSignIn counts a step of signing in.
func (e *Edge) overSignIn(remote string) time.Duration {
	limit := e.cfg.SignInLimit
	if limit == 0 {
		limit = defaultSignInLimit
	}
	ap, _ := addrOf(remote)
	return e.limits.take(limitKey{'s', "", addressKey(ap.Addr())}, limit, time.Now())
}

func retryAfter(h http.Header, wait time.Duration) {
	h.Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
}

// tooMany answers a request over a limit.
func (e *Edge) tooMany(w http.ResponseWriter, req *http.Request, rt *httpRoute, wait time.Duration, reason string) {
	if rt != nil {
		visitOf(req.Context()).refused(reason)
		e.counters.countDenied(rt.Org, rt.Name)
	}
	retryAfter(w.Header(), wait)
	page.Error(w, req, http.StatusTooManyRequests, "Too many requests - 429",
		"You sent more requests than "+strings.ToLower(hostOnly(req.Host))+" allows. Wait a moment and try again.", strings.ToLower(reason))
}

// signInRoute is the route a sign-in is for, if the request says so.
func (e *Edge) signInRoute(req *http.Request) *httpRoute {
	u, err := url.Parse(req.URL.Query().Get("rd"))
	if err != nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.routes[strings.ToLower(u.Hostname())]
}

// serveSignIn passes a request for the login or console host on to the
// control plane.
func (e *Edge) serveSignIn(w http.ResponseWriter, req *http.Request, console bool) {
	signIn := !strings.HasPrefix(req.URL.Path, "/o/") // the keys apps check identities with
	if console {
		switch req.URL.Path {
		case "/login", "/login/org", "/callback", "/api/cli/token", "/setup/api/session", "/setup/login":
			signIn = true
		default:
			signIn = false
		}
	}
	if !signIn {
		e.cfg.Auth.ServeAuth(w, req)
		return
	}
	wait := e.overSignIn(req.RemoteAddr)
	if wait == 0 {
		e.cfg.Auth.ServeAuth(w, req)
		return
	}
	// The access log shows it with the service they came for.
	rt := e.signInRoute(req)
	if rt == nil {
		e.tooMany(w, req, nil, wait, reasonSignIns)
		return
	}
	v, start := &visit{}, time.Now()
	e.tooMany(w, req.WithContext(withVisit(req.Context(), v)), rt, wait, reasonSignIns)
	e.logVisit(rt, v, req, http.StatusTooManyRequests, start)
}
