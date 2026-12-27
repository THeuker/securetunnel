package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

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
	serverName := r.ServerName
	if serverName == "" {
		serverName = hostOnly(r.Target)
	}
	tr := &http.Transport{
		// Every upstream connection is a stream through a connector of the
		// route's site; the address net/http asks for is ignored.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return e.reg.dial(ctx, siteKey(r.Org, r.Site), r.Name, r.Target)
		},
		TLSClientConfig:       &tls.Config{ServerName: serverName, InsecureSkipVerify: r.InsecureSkipVerify},
		ForceAttemptHTTP2:     r.Scheme == "https",
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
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
		Transport: tr,
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			host := strings.ToLower(hostOnly(req.Host))
			status, title, why := http.StatusBadGateway, "Not available - 502 bad gateway", host+" does not answer right now. Try again in a few minutes."
			switch {
			case errors.Is(err, ErrNoConnector):
				status, title, why = http.StatusServiceUnavailable, "Not available - 503 service unavailable", host+" is offline right now. Try again in a few minutes."
			case errors.Is(err, context.Canceled):
				return // client went away
			}
			e.log.Warn("proxy error", "route", r.displayName(), "host", req.Host, "err", err)
			page.Error(w, req, status, title, why, http.StatusText(status))
		},
	}
	return &httpRoute{Route: r, proxy: rp}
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
		e.cfg.Auth.ServeAuth(w, req)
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
	defer func() { e.counters.countHTTP(rt.Org, rt.Name, rec.status) }()
	if rt.Access == "sso" {
		var ok bool
		if req, ok = e.authorize(w, req, rt); !ok {
			return
		}
	} else if ap, _ := addrOf(req.RemoteAddr); !rt.allows(ap.Addr()) {
		e.log.Info("access denied: address not allowed", "route", rt.displayName(), "client", req.RemoteAddr)
		e.counters.countDenied(rt.Org, rt.Name)
		page.Write(w, http.StatusForbidden, page.NoAccess, host+" cannot be opened from this network.")
		return
	}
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
