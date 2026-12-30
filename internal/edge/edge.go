// Package edge is the public entry point. It terminates TLS, routes requests
// by hostname, accepts connector tunnels, and proxies HTTP, WebSocket and TCP
// traffic through them.
package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/quic-go/quic-go"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// Addrs are the addresses the edge actually bound, useful with ":0".
type Addrs struct {
	HTTPS string
	QUIC  string // empty when QUIC is off
	HTTP  string
	TCP   map[string]string // route name ("org/name" outside the default org) -> address
	UDP   map[string]string
}

// Edge serves browsers and connectors.
type Edge struct {
	cfg      Config
	log      *slog.Logger
	reg      *registry
	counters counters

	connectorCAs *x509.CertPool
	browserTLS   *tls.Config
	tunnelTLS    *tls.Config
	magic        *certmagic.Config
	magicCache   *certmagic.Cache

	mu          sync.RWMutex
	started     bool
	ctx         context.Context         // from Start, for TCP routes and ACME
	routes      map[string]*httpRoute   // by hostname
	tcp         map[string]*portRoute   // routes with a TCP or UDP port, by route key
	pending     []Route                 // routes to apply when Start runs
	revoked     map[string]bool         // hex serials
	version     int64                   // last applied control plane config
	managed     map[string]*managedHost // hostnames handed to ACME
	authURL     string                  // login host base URL, from the control plane
	authHost    string
	consoleHost string                    // admin console, also served by the control plane
	sessRevoked map[string]bool           // revoked session IDs
	idKeys      map[string]identityKey    // by org
	trusted     trustedNets               // proxies allowed to report the client address
	engines     map[string]*policy.Engine // by org; nil means its policies failed to compile
	svcTokens   map[string]serviceToken   // by hex SHA-256 of the secret
	uses        tokenUses
	access      accessEvents // see reportAccess
	limits      limiter
	streams     map[*stream]struct{} // open TCP streams behind sign-in
	sessions    sessionUses          // open requests of signed-in users
	browsers    sync.Map             // net.Conn to its *browserConn
	siteConns   sync.Map             // site key to its *siteConns
	addrs       Addrs
	closers     []func() error
	stopTaking  []func() error // closes listeners, see Drain
	httpsSrv    *http.Server
	running     atomic.Int64 // requests under way
	draining    atomic.Bool
	configured  atomic.Bool // it has had a config from the control plane
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

type identityKey struct {
	kid string
	key *ecdsa.PrivateKey
}

type portRoute struct {
	route Route
	ln    io.Closer
}

// New validates cfg and prepares TLS. It does not bind any ports.
func New(cfg Config, log *slog.Logger) (*Edge, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	e := &Edge{
		cfg: cfg, log: log, reg: newRegistry(),
		routes: map[string]*httpRoute{}, tcp: map[string]*portRoute{},
		revoked: map[string]bool{}, managed: map[string]*managedHost{}, version: -1,
		sessRevoked: map[string]bool{}, idKeys: map[string]identityKey{},
		streams: map[*stream]struct{}{}, pending: cfg.Routes,
	}
	e.reg.moved = func(en *entry) {
		e.toSite(en.key).moves.Add(1)
		go e.leaveIdle(en.key, en.sess.Done())
	}
	e.trusted, _ = parseTrusted(cfg.TrustedProxies) // checked by Validate

	if cfg.ConnectorCAPool != nil {
		e.connectorCAs = cfg.ConnectorCAPool
	} else {
		caPEM, err := os.ReadFile(cfg.ConnectorCA)
		if err != nil {
			return nil, fmt.Errorf("connector_ca: %w", err)
		}
		e.connectorCAs = x509.NewCertPool()
		if !e.connectorCAs.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("connector_ca %s: no certificates", cfg.ConnectorCA)
		}
	}

	var getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	switch cfg.TLS.Mode {
	case "internal":
		getCert = cfg.GetCertificate
		e.browserTLS = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: getCert,
			NextProtos:     []string{"h2", "http/1.1"},
		}
	case "files":
		cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("tls certificate: %w", err)
		}
		getCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
		e.browserTLS = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: getCert,
			NextProtos:     []string{"h2", "http/1.1"},
		}
	case "acme":
		storage := cfg.CertStorage
		if storage == nil {
			storage = &certmagic.FileStorage{Path: cfg.TLS.ACME.Storage}
		}
		// Its own cache, not the package's: a server that resets starts
		// a new edge in the same process, without the old certificates.
		cache := certmagic.NewCache(certmagic.CacheOptions{
			GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return e.magic, nil },
		})
		e.magic, e.magicCache = certmagic.New(cache, certmagic.Config{Storage: storage}), cache
		e.magic.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(e.magic, certmagic.ACMEIssuer{
			CA: cfg.TLS.ACME.CA, Email: cfg.TLS.ACME.Email, Agreed: true,
			// The authority asks on 80 and 443; what arrives there gets to
			// these ports, where this edge answers itself.
			AltHTTPPort: portOf(cfg.Listen.HTTP), AltTLSALPNPort: portOf(cfg.Listen.HTTPS),
			TrustedRoots: cfg.TLS.ACME.Roots,
		})}
		e.addCloser(func() error { cache.Stop(); return nil })
		e.browserTLS = e.magic.TLSConfig()
		e.browserTLS.MinVersion = tls.VersionTLS12
		e.browserTLS.NextProtos = append([]string{"h2", "http/1.1"}, e.browserTLS.NextProtos...)
		getCert = e.magic.GetCertificate
	}
	e.tunnelTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: tunnel.KeyExchange(),
		GetCertificate:   getCert,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        e.connectorCAs,
		NextProtos:       []string{tunnel.ALPN},
	}
	return e, nil
}

// Start binds all listeners and serves in the background.
func (e *Edge) Start(ctx context.Context) error {
	e.mu.Lock()
	e.ctx = ctx
	e.mu.Unlock()
	if err := e.startHTTPS(); err != nil {
		e.Close()
		return err
	}
	if err := e.startQUIC(ctx); err != nil {
		e.Close()
		return err
	}
	if err := e.startHTTP(); err != nil {
		e.Close()
		return err
	}
	if e.magic != nil && e.cfg.Hostname != "" {
		e.manage(ctx, []string{e.cfg.Hostname})
	}
	if e.magic != nil && e.cfg.SharedHostname != "" && e.cfg.SharedHostname != e.cfg.Hostname {
		e.manage(ctx, []string{e.cfg.SharedHostname})
	}
	if e.cfg.Auth != nil {
		stop := make(chan struct{})
		e.addCloser(func() error { close(stop); return nil })
		e.wg.Add(3)
		go e.reportTokenUse(stop)
		go e.reportAccess(stop)
		go func() {
			defer e.wg.Done()
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					e.recheckStreams()
				}
			}
		}()
	}
	e.mu.Lock()
	e.started = true
	pending := e.pending
	e.mu.Unlock()
	// Static routes must all come up; pushed routes are applied best effort.
	if err := e.setRoutes(pending, true); err != nil {
		e.Close()
		return err
	}
	return nil
}

// Apply installs a config snapshot from the control plane: routes, ports and revoked certificates. Older or repeated versions are ignored.
// A route whose port cannot be bound is logged and skipped. An invalid
// snapshot is rejected whole and the edge keeps serving the previous one.
func (e *Edge) Apply(cfg api.EdgeConfig) error {
	e.mu.Lock()
	if cfg.Version <= e.version {
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()

	routes := make([]Route, 0, len(cfg.Routes)+len(cfg.UDPRoutes))
	for _, r := range slices.Concat(cfg.Routes, cfg.UDPRoutes) {
		rt := Route{
			Name: r.Name, Org: r.Org, Type: r.Type, Hostname: r.Hostname, Site: r.Site, Target: r.Target,
			Scheme: r.Scheme, ServerName: r.ServerName, InsecureSkipVerify: r.InsecureSkipVerify,
		}
		if r.ListenPort != 0 {
			rt.Listen = net.JoinHostPort(e.cfg.Listen.TCPHost, fmt.Sprint(r.ListenPort))
		}
		rt.Access, rt.AllowEmails, rt.AllowDomains, rt.AllowGroups, rt.PolicyOnly = r.Access, r.AllowEmails, r.AllowDomains, r.AllowGroups, r.PolicyOnly
		rt.AllowIPs, rt.RateLimit, rt.ShareConnections = r.AllowIPs, r.RateLimit, r.ShareConnections
		routes = append(routes, rt)
	}
	if err := validateRoutes(routes); err != nil {
		return fmt.Errorf("config version %d: %w", cfg.Version, err)
	}
	revoked := make(map[string]bool, len(cfg.RevokedSerials))
	for _, s := range cfg.RevokedSerials {
		revoked[s] = true
	}
	sessRevoked := make(map[string]bool, len(cfg.RevokedSessions))
	for _, s := range cfg.RevokedSessions {
		sessRevoked[s] = true
	}
	idKeys := map[string]identityKey{}
	for _, k := range cfg.IdentityKeys {
		pk, err := parseECKey(k.PrivateKey)
		if err != nil {
			return fmt.Errorf("config version %d: identity key %s: %w", cfg.Version, k.Kid, err)
		}
		idKeys[k.Org] = identityKey{kid: k.Kid, key: pk} // the newest key comes last
	}
	var authHost string
	if cfg.AuthURL != "" {
		u, err := url.Parse(cfg.AuthURL)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("config version %d: bad auth_url", cfg.Version)
		}
		authHost = strings.ToLower(u.Hostname())
	}
	var consoleHost string
	if cfg.ConsoleURL != "" {
		u, err := url.Parse(cfg.ConsoleURL)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("config version %d: bad console_url", cfg.Version)
		}
		consoleHost = strings.ToLower(u.Hostname())
	}
	engines := e.buildEngines(cfg.Routes, cfg.Policies)
	svcTokens := serviceTokens(cfg.ServiceTokens)
	e.mu.Lock()
	e.version = cfg.Version
	e.svcTokens = svcTokens
	e.revoked = revoked
	e.sessRevoked = sessRevoked
	e.engines = engines
	e.idKeys = idKeys
	e.authURL, e.authHost, e.consoleHost = cfg.AuthURL, authHost, consoleHost
	var manage []string
	for _, h := range []string{authHost, consoleHost} {
		if e.magic != nil && h != "" && e.managed[h] == nil {
			manage = append(manage, h)
		}
	}
	ctx := e.ctx
	e.mu.Unlock()
	if ctx != nil {
		e.manage(ctx, manage)
	}
	if err := e.setRoutes(routes, false); err != nil {
		e.log.Error("apply routes", "err", err)
	}
	e.configured.Store(true)
	e.recheckStreams()
	e.endSessionUses()
	if n := e.reg.closeWhere(func(en *entry) bool { return revoked[en.serial] }); n > 0 {
		e.log.Warn("dropped tunnels of revoked connectors", "tunnels", n)
	}
	e.log.Info("applied config", "version", cfg.Version, "routes", len(routes), "revoked_certificates", len(revoked))
	return nil
}

// buildEngines compiles each organization's policies with its resources.
// An organization whose set does not compile gets a nil engine, and its SSO
// resources refuse everyone until a good config arrives.
func (e *Edge) buildEngines(resources []api.Resource, policies []api.Policy) map[string]*policy.Engine {
	byOrg := map[string][]api.Resource{}
	for _, r := range resources {
		byOrg[r.Org] = append(byOrg[r.Org], r)
	}
	polByOrg := map[string][]api.Policy{}
	for _, p := range policies {
		polByOrg[p.Org] = append(polByOrg[p.Org], p)
	}
	out := map[string]*policy.Engine{}
	for org, rs := range byOrg {
		eng, err := policy.Build(rs, polByOrg[org])
		if err != nil {
			e.log.Error("policies do not compile; denying the organization's sso resources", "org", org, "err", err)
		}
		out[org] = eng
	}
	return out
}

// ConfigVersion is the last control plane config version applied, or -1.
func (e *Edge) ConfigVersion() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.version
}

// setRoutes swaps in a new route set. Unchanged routes keep their proxy (and
// its idle upstream streams) and their TCP listener.
func (e *Edge) setRoutes(routes []Route, strict bool) error {
	e.mu.Lock()
	if !e.started {
		e.pending = routes
		e.mu.Unlock()
		return nil
	}
	ctx := e.ctx
	httpRoutes := make(map[string]*httpRoute, len(routes))
	want := map[string]Route{}
	var newHosts []string
	for _, r := range routes {
		switch {
		case r.Hostname != "": // http, and tcp behind sign-in
			if old := e.routes[r.Hostname]; old != nil && reflect.DeepEqual(old.Route, r) {
				httpRoutes[r.Hostname] = old
			} else {
				httpRoutes[r.Hostname] = e.newHTTPRoute(r)
			}
			if e.magic != nil && e.managed[r.Hostname] == nil {
				newHosts = append(newHosts, r.Hostname)
			}
		case r.Type == "tcp", r.Type == "udp":
			want[r.key()] = r
		}
	}
	e.routes = httpRoutes
	var stop []*portRoute
	var start []Route
	for k, tr := range e.tcp {
		if r, ok := want[k]; !ok || !reflect.DeepEqual(r, tr.route) {
			stop = append(stop, tr)
			delete(e.tcp, k)
			delete(e.addrs.TCP, tr.route.displayName())
			delete(e.addrs.UDP, tr.route.displayName())
		}
	}
	for k, r := range want {
		if _, ok := e.tcp[k]; !ok {
			start = append(start, r)
		}
	}
	e.mu.Unlock()

	for _, tr := range stop {
		tr.ln.Close()
	}
	var errs []error
	for _, r := range start {
		listen := e.startTCPRoute
		if r.Type == "udp" {
			listen = e.startUDPRoute
		}
		if err := listen(ctx, r); err != nil {
			e.log.Error(r.Type+" route not started", "route", r.displayName(), "err", err)
			errs = append(errs, err)
		}
	}
	e.manage(ctx, newHosts)
	if strict {
		return errors.Join(errs...)
	}
	return nil
}

// Run starts the edge and serves until ctx is cancelled.
func (e *Edge) Run(ctx context.Context) error {
	if err := e.Start(ctx); err != nil {
		return err
	}
	a := e.Addrs()
	e.log.Info("edge listening", "https", a.HTTPS, "quic", a.QUIC, "http", a.HTTP)
	<-ctx.Done()
	e.Drain()
	e.Close()
	return nil
}

// Addrs returns the bound addresses.
func (e *Edge) Addrs() Addrs {
	e.mu.Lock()
	defer e.mu.Unlock()
	a := e.addrs
	a.TCP, a.UDP = map[string]string{}, map[string]string{}
	maps.Copy(a.TCP, e.addrs.TCP)
	maps.Copy(a.UDP, e.addrs.UDP)
	return a
}

// Connectors lists the live tunnels for an organization's site.
func (e *Edge) Connectors(org, site string) []ConnectorInfo { return e.reg.list(siteKey(org, site)) }

// Close stops all listeners and tunnels.
func (e *Edge) Close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		closers := e.closers
		e.mu.Unlock()
		for _, c := range closers {
			_ = c()
		}
		e.reg.closeAll()
		e.wg.Wait()
	})
}

func (e *Edge) addCloser(f func() error) {
	e.mu.Lock()
	e.closers = append(e.closers, f)
	e.mu.Unlock()
}

func (e *Edge) startHTTPS() error {
	ln, err := e.listen(e.cfg.Listen.HTTPS)
	if err != nil {
		return fmt.Errorf("listen https: %w", err)
	}
	outer := &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Contains(h.SupportedProtos, tunnel.ALPN) {
				return e.tunnelTLS, nil
			}
			return e.browserTLS, nil
		},
	}
	srv := &http.Server{
		Handler:           e.realClient(e.accessLog(e.countRunning(e))),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ConnContext:       e.connContext,
		ConnState:         e.connState,
		ErrorLog:          slog.NewLogLogger(e.log.Handler(), slog.LevelDebug),
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			tunnel.ALPN: func(_ *http.Server, c *tls.Conn, _ http.Handler) { e.serveTunnelTLS(c) },
		},
	}
	// A non-nil TLSNextProto turns off HTTP/2 unless it is asked for.
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)

	e.mu.Lock()
	e.addrs.HTTPS = ln.Addr().String()
	e.httpsSrv = srv
	e.mu.Unlock()
	e.addCloser(srv.Close)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		if err := srv.Serve(tls.NewListener(ln, outer)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			e.log.Error("https server stopped", "err", err)
		}
	}()
	return nil
}

func (e *Edge) startQUIC(ctx context.Context) error {
	addr := e.cfg.Listen.QUIC
	if addr == "off" {
		return nil
	}
	if addr == "" {
		// Same port as HTTPS, so connectors need only one address.
		host, port, _ := net.SplitHostPort(e.Addrs().HTTPS)
		if h, _, err := net.SplitHostPort(e.cfg.Listen.HTTPS); err == nil && h == "" {
			host = ""
		}
		addr = net.JoinHostPort(host, port)
	}
	ln, err := quic.ListenAddr(addr, e.tunnelTLS, tunnel.QUICConfig())
	// After a reset, the edge before this one lets go of the port once its
	// tunnels have said goodbye.
	for i := 0; err != nil && i < 20 && sleep(ctx, 150*time.Millisecond); i++ {
		ln, err = quic.ListenAddr(addr, e.tunnelTLS, tunnel.QUICConfig())
	}
	if err != nil {
		return fmt.Errorf("listen quic: %w", err)
	}
	e.mu.Lock()
	e.addrs.QUIC = ln.Addr().String()
	e.stopTaking = append(e.stopTaking, ln.Close) // open tunnels go on
	e.mu.Unlock()
	e.addCloser(ln.Close)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go e.serveTunnel(tunnel.NewQUICSession(conn), conn.ConnectionState().TLS)
		}
	}()
	return nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (e *Edge) startHTTP() error {
	if e.cfg.Listen.HTTP == "" {
		return nil
	}
	ln, err := e.listen(e.cfg.Listen.HTTP)
	if err != nil {
		return fmt.Errorf("listen http: %w", err)
	}
	_, httpsPort, _ := net.SplitHostPort(e.Addrs().HTTPS)
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		if httpsPort != "443" {
			host = net.JoinHostPort(host, httpsPort)
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
	if e.magic != nil {
		if iss, ok := e.magic.Issuers[0].(*certmagic.ACMEIssuer); ok {
			h = iss.HTTPChallengeHandler(h)
		}
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	e.mu.Lock()
	e.addrs.HTTP = ln.Addr().String()
	e.stopTaking = append(e.stopTaking, srv.Close)
	e.mu.Unlock()
	e.addCloser(srv.Close)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		_ = srv.Serve(ln)
	}()
	return nil
}

func (e *Edge) startTCPRoute(ctx context.Context, r Route) error {
	ln, err := e.listen(r.Listen)
	if err != nil {
		return fmt.Errorf("route %s: listen: %w", r.Name, err)
	}
	e.mu.Lock()
	if e.addrs.TCP == nil {
		e.addrs.TCP = map[string]string{}
	}
	e.addrs.TCP[r.displayName()] = ln.Addr().String()
	e.tcp[r.key()] = &portRoute{route: r, ln: ln}
	e.mu.Unlock()
	e.addCloser(ln.Close)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if pc, ok := c.(*proxyConn); ok {
					if err := pc.handshake(); err != nil {
						e.log.Warn("tcp route connection rejected", "route", r.displayName(), "err", err)
						return
					}
				}
				if ap, _ := addrOf(c.RemoteAddr().String()); !r.allows(ap.Addr()) {
					e.log.Info("tcp route connection refused: address not allowed", "route", r.displayName(), "client", c.RemoteAddr().String())
					e.noteAccess(r, &visit{outcome: api.AccessRefused, reason: reasonAddress}, c.RemoteAddr().String(), "", "", 0, time.Now())
					c.Close()
					return
				}
				ap, _ := addrOf(c.RemoteAddr().String())
				if e.overLimit(&r, "", ap.Addr()) > 0 {
					e.noteAccess(r, &visit{outcome: api.AccessRefused, reason: reasonLimit}, c.RemoteAddr().String(), "", "", 0, time.Now())
					c.Close()
					return
				}
				start := time.Now()
				dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
				st, err := e.reg.dial(dctx, siteKey(r.Org, r.Site), r.Name, r.Target)
				cancel()
				if err != nil {
					e.log.Warn("tcp route dial failed", "route", r.displayName(), "client", c.RemoteAddr().String(), "err", err)
					e.noteAccess(r, &visit{outcome: api.AccessFailed, reason: failure(err)}, c.RemoteAddr().String(), "", "", 0, start)
					c.Close()
					return
				}
				e.noteAccess(r, &visit{outcome: api.AccessOpened}, c.RemoteAddr().String(), "", "", 0, start)
				start = time.Now()
				tunnel.Pipe(c, st)
				e.log.Info("tcp", "route", r.displayName(), "client", c.RemoteAddr().String(), "duration", time.Since(start).Round(time.Millisecond))
			}()
		}
	}()
	return nil
}

// serveTunnelTLS handles a connector that came in over TLS on the HTTPS port.
// It must block: net/http closes the connection when it returns.
func (e *Edge) serveTunnelTLS(c *tls.Conn) {
	_ = c.SetDeadline(time.Time{})
	sess, err := tunnel.NewMuxServer(c)
	if err != nil {
		e.log.Warn("tunnel setup failed", "remote", c.RemoteAddr().String(), "err", err)
		return
	}
	e.serveTunnel(sess, c.ConnectionState())
}

func (e *Edge) serveTunnel(sess tunnel.Session, state tls.ConnectionState) {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		e.log.Warn("tunnel without verified client certificate", "remote", sess.RemoteAddr().String())
		sess.Close()
		return
	}
	cert := state.VerifiedChains[0][0]
	id, err := pki.ParseIdentity(cert)
	if err == nil && id.Kind != pki.KindConnector {
		err = fmt.Errorf("certificate is for an %s, not a connector", id.Kind)
	}
	if err != nil {
		e.log.Warn("tunnel rejected", "remote", sess.RemoteAddr().String(), "err", err)
		sess.Close()
		return
	}
	serial := pki.SerialHex(cert)
	e.mu.Lock()
	revoked := e.revoked[serial]
	e.mu.Unlock()
	if revoked {
		e.log.Warn("tunnel rejected: certificate revoked", "connector", id.String(), "remote", sess.RemoteAddr().String())
		sess.Close()
		return
	}
	key := siteKey(id.Org, id.Site)
	en := &entry{
		info:   ConnectorInfo{Org: id.Org, Site: id.Site, Name: id.Name, Transport: sess.Transport(), Remote: sess.RemoteAddr().String(), Since: time.Now()},
		sess:   sess,
		key:    key,
		serial: serial,
	}
	e.reg.add(en)
	// A revocation may have landed between the check and add.
	e.mu.Lock()
	revoked = e.revoked[serial]
	e.mu.Unlock()
	if revoked {
		sess.Close()
	}
	e.log.Info("connector online", "connector", id.String(), "transport", sess.Transport(), "key_exchange", state.CurveID.String(), "remote", en.info.Remote, "tunnels", len(e.reg.list(key)))
	go func() {
		// A connector only opens a stream to say that it takes no more on
		// this tunnel. This is also how a session over TCP tells at once that
		// the other side hung up: by itself it only ends when it has heard
		// nothing for 30 seconds.
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				sess.Close()
				return
			}
			st.Close()
			e.reg.retire(en)
		}
	}()
	<-sess.Done()
	e.reg.remove(en)
	e.log.Info("connector offline", "connector", id.String(), "transport", sess.Transport(), "uptime", time.Since(en.info.Since).Round(time.Second))
}

// portOf is the port of a listen address, or 0.
func portOf(listen string) int {
	_, p, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

func siteKey(org, site string) string { return org + "/" + site }

// displayName is the route's name in logs and Addrs: bare in the default org.
func (r Route) displayName() string {
	if r.Org == "" || r.Org == pki.DefaultOrg {
		return r.Name
	}
	return r.Org + "/" + r.Name
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
