package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/page"
)

type httpRoute struct {
	Route
	proxy *httputil.ReverseProxy
}

func (e *Edge) newHTTPRoute(r Route) *httpRoute {
	if r.Type == "tcp" {
		return &httpRoute{Route: r} // streams, see serveStream
	}
	target := &url.URL{Scheme: r.Scheme, Host: r.Target}
	tr := &http.Transport{
		// Every upstream connection is a stream through a connector of the
		// route's site; the address net/http asks for is ignored.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := e.reg.dial(ctx, siteKey(r.Org, r.Site), r.Name, r.Target)
			if err != nil {
				return nil, &reachError{err}
			}
			return c, nil
		},
		ForceAttemptHTTP2:     r.Scheme == "https",
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // apps see the public hostname
			pr.SetXForwarded()
			// Identity headers are only ever set by the edge.
			for k := range pr.Out.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-st-") {
					pr.Out.Header.Del(k)
				}
			}
			// No app sees a service token, also not a public one that never
			// checks it.
			takeServiceToken(pr.Out.Header)
			if tok, ok := pr.In.Context().Value(identityCtxKey{}).(string); ok {
				pr.Out.Header.Set(IdentityHeader, tok)
			}
		},
		Transport: newUpstream(tr, r),
		ModifyResponse: func(resp *http.Response) error {
			if v := visitOf(resp.Request.Context()); resp.StatusCode == http.StatusSwitchingProtocols && v.upgraded != nil {
				v.upgraded()
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			host := strings.ToLower(hostOnly(req.Host))
			status, title, why := http.StatusBadGateway, "Not available - 502 bad gateway", host+" does not answer right now. Try again in a few minutes."
			switch {
			case errors.Is(err, ErrNoConnector):
				status, title, why = http.StatusServiceUnavailable, "Not available - 503 service unavailable", host+" is offline right now. Try again in a few minutes."
			case errors.Is(err, context.Canceled):
				return // client went away
			}
			visitOf(req.Context()).failed(failure(err))
			e.log.Warn("proxy error", "route", r.displayName(), "host", req.Host, "err", err)
			page.Error(w, req, status, title, why, http.StatusText(status))
		},
	}
	return &httpRoute{Route: r, proxy: rp}
}

// upstream keeps connections to an app open between requests. An app closes
// them after some seconds without telling in advance, and a request sent at
// that moment is lost. The transport repeats a lost GET by itself, but must
// not repeat a form or an API call, which the app may have seen. So those
// only use a connection that was used within the last second.
type upstream struct {
	repeatable, once *http.Transport
	upgrade          *http.Transport // for WebSockets, which need HTTP/1.1
}

func newUpstream(tr *http.Transport, r Route) *upstream {
	if r.Scheme == "https" {
		d := newTLSDialer(r, tr.DialContext)
		tr.DialTLSContext = d.dial("h2", "http/1.1")
		up := tr.Clone()
		up.DialTLSContext = d.dial("http/1.1")
		up.ForceAttemptHTTP2 = false
		once := tr.Clone()
		once.IdleConnTimeout = time.Second
		return &upstream{repeatable: tr, once: once, upgrade: up}
	}
	once := tr.Clone()
	once.IdleConnTimeout = time.Second
	return &upstream{repeatable: tr, once: once, upgrade: tr}
}

func (u *upstream) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Upgrade") != "" {
		return u.upgrade.RoundTrip(req)
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		if req.Body == nil || req.Body == http.NoBody {
			return u.repeatable.RoundTrip(req)
		}
	}
	return u.once.RoundTrip(req)
}

func (u *upstream) CloseIdleConnections() {
	u.repeatable.CloseIdleConnections()
	u.once.CloseIdleConnections()
	u.upgrade.CloseIdleConnections()
}

// HealthPath answers on every hostname, for load balancers in front of
// edges.
const HealthPath = "/.st/health"

// ServeHTTP routes a browser request by hostname.
func (e *Edge) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == HealthPath {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "ok\n")
		return
	}
	host := strings.ToLower(hostOnly(req.Host))
	e.mu.RLock()
	rt := e.routes[host]
	authHost, consoleHost := e.authHost, e.consoleHost
	e.mu.RUnlock()
	if ((authHost != "" && host == authHost) || (consoleHost != "" && host == consoleHost)) && e.cfg.Auth != nil {
		e.serveSignIn(w, req, host != authHost)
		return
	}
	if rt == nil {
		page.Error(w, req, http.StatusNotFound, "Unknown address - 404 not found", "There is no service at "+host+".", "unknown host")
		return
	}
	if rt.Type == "tcp" {
		e.serveStream(w, req, rt)
		return
	}
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	w = rec
	v, start, in := &visit{}, time.Now(), req
	req = req.WithContext(withVisit(req.Context(), v))
	defer func() {
		e.counters.countHTTP(rt.Org, rt.Name, rec.status)
		if v.upgraded != nil {
			e.logVisit(rt, v, in, rec.status, start)
		}
	}()
	v.upgraded = func() {
		e.logVisit(rt, v, in, http.StatusSwitchingProtocols, start)
		v.upgraded = nil // nothing more to note
	}
	if rt.Access == "sso" {
		var ok bool
		if req, ok = e.authorize(w, req, rt); !ok {
			return
		}
	} else if ap, _ := addrOf(req.RemoteAddr); !rt.allows(ap.Addr()) {
		e.log.Info("access denied: address not allowed", "route", rt.displayName(), "client", req.RemoteAddr)
		e.counters.countDenied(rt.Org, rt.Name)
		v.refused(reasonAddress)
		page.Write(w, http.StatusForbidden, page.NoAccess, host+" cannot be opened from this network.")
		return
	} else if wait := e.overLimit(&rt.Route, "", ap.Addr()); wait > 0 {
		e.tooMany(w, req, rt, wait, reasonLimit)
		return
	}
	v.outcome = api.AccessOpened
	rt.proxy.ServeHTTP(w, req)
}

// accessLog logs one line per request. The recorder unwraps, so WebSocket
// upgrades can still hijack the connection.
func (e *Edge) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, req)
		e.log.Info("http", "host", req.Host, "method", req.Method, "path", req.URL.Path,
			"status", rec.status, "proto", req.Proto, "client", req.RemoteAddr,
			"duration", time.Since(start).Round(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
