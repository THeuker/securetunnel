// Package edge is the public entry point. It terminates TLS, routes requests
// by hostname, accepts connector tunnels, and proxies HTTP, WebSocket and TCP
// traffic through them.
package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/quic-go/quic-go"

	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// Addrs are the addresses the edge actually bound, useful with ":0".
type Addrs struct {
	HTTPS string
	QUIC  string // empty when QUIC is off
	HTTP  string
	TCP   map[string]string // route name -> address
}

// Edge serves browsers and connectors.
type Edge struct {
	cfg Config
	log *slog.Logger
	reg *registry

	connectorCAs *x509.CertPool
	browserTLS   *tls.Config
	tunnelTLS    *tls.Config
	magic        *certmagic.Config

	routes map[string]*httpRoute // by hostname

	mu        sync.Mutex
	addrs     Addrs
	closers   []func() error
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// New validates cfg and prepares TLS. It does not bind any ports.
func New(cfg Config, log *slog.Logger) (*Edge, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	e := &Edge{cfg: cfg, log: log, reg: newRegistry(), routes: map[string]*httpRoute{}}

	caPEM, err := os.ReadFile(cfg.ConnectorCA)
	if err != nil {
		return nil, fmt.Errorf("connector_ca: %w", err)
	}
	e.connectorCAs = x509.NewCertPool()
	if !e.connectorCAs.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("connector_ca %s: no certificates", cfg.ConnectorCA)
	}

	var getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	switch cfg.TLS.Mode {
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
		certmagic.DefaultACME.Email = cfg.TLS.ACME.Email
		certmagic.DefaultACME.Agreed = true
		if cfg.TLS.ACME.CA != "" {
			certmagic.DefaultACME.CA = cfg.TLS.ACME.CA
		}
		certmagic.Default.Storage = &certmagic.FileStorage{Path: cfg.TLS.ACME.Storage}
		e.magic = certmagic.NewDefault()
		e.browserTLS = e.magic.TLSConfig()
		e.browserTLS.MinVersion = tls.VersionTLS12
		e.browserTLS.NextProtos = append([]string{"h2", "http/1.1"}, e.browserTLS.NextProtos...)
		getCert = e.magic.GetCertificate
	}
	e.tunnelTLS = &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: getCert,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      e.connectorCAs,
		NextProtos:     []string{tunnel.ALPN},
	}

	for _, r := range cfg.Routes {
		if r.Type == "http" {
			e.routes[r.Hostname] = e.newHTTPRoute(r)
		}
	}
	return e, nil
}

// Start binds all listeners and serves in the background.
func (e *Edge) Start(ctx context.Context) error {
	if e.magic != nil {
		names := []string{}
		if e.cfg.Hostname != "" {
			names = append(names, e.cfg.Hostname)
		}
		for h := range e.routes {
			names = append(names, h)
		}
		if err := e.magic.ManageAsync(ctx, names); err != nil {
			return fmt.Errorf("acme: %w", err)
		}
	}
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
	for _, r := range e.cfg.Routes {
		if r.Type == "tcp" {
			if err := e.startTCPRoute(ctx, r); err != nil {
				e.Close()
				return err
			}
		}
	}
	return nil
}

// Run starts the edge and serves until ctx is cancelled.
func (e *Edge) Run(ctx context.Context) error {
	if err := e.Start(ctx); err != nil {
		return err
	}
	a := e.Addrs()
	e.log.Info("edge listening", "https", a.HTTPS, "quic", a.QUIC, "http", a.HTTP, "routes", len(e.cfg.Routes))
	<-ctx.Done()
	e.Close()
	return nil
}

// Addrs returns the bound addresses.
func (e *Edge) Addrs() Addrs {
	e.mu.Lock()
	defer e.mu.Unlock()
	a := e.addrs
	a.TCP = map[string]string{}
	for k, v := range e.addrs.TCP {
		a.TCP[k] = v
	}
	return a
}

// Connectors lists the live tunnels for site.
func (e *Edge) Connectors(site string) []ConnectorInfo { return e.reg.list(site) }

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
	ln, err := net.Listen("tcp", e.cfg.Listen.HTTPS)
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
		Handler:           e.accessLog(e),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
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
	if err != nil {
		return fmt.Errorf("listen quic: %w", err)
	}
	e.mu.Lock()
	e.addrs.QUIC = ln.Addr().String()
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

func (e *Edge) startHTTP() error {
	if e.cfg.Listen.HTTP == "" {
		return nil
	}
	ln, err := net.Listen("tcp", e.cfg.Listen.HTTP)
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
	ln, err := net.Listen("tcp", r.Listen)
	if err != nil {
		return fmt.Errorf("route %s: listen: %w", r.Name, err)
	}
	e.mu.Lock()
	if e.addrs.TCP == nil {
		e.addrs.TCP = map[string]string{}
	}
	e.addrs.TCP[r.Name] = ln.Addr().String()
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
				dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
				st, err := e.reg.dial(dctx, r.Site, r.Name, r.Target)
				cancel()
				if err != nil {
					e.log.Warn("tcp route dial failed", "route", r.Name, "client", c.RemoteAddr().String(), "err", err)
					c.Close()
					return
				}
				start := time.Now()
				tunnel.Pipe(c, st)
				e.log.Info("tcp", "route", r.Name, "client", c.RemoteAddr().String(), "duration", time.Since(start).Round(time.Millisecond))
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
	site, name, err := pki.ConnectorIdentity(state.VerifiedChains[0][0])
	if err != nil {
		e.log.Warn("tunnel rejected", "remote", sess.RemoteAddr().String(), "err", err)
		sess.Close()
		return
	}
	en := &entry{
		info: ConnectorInfo{Site: site, Name: name, Transport: sess.Transport(), Remote: sess.RemoteAddr().String(), Since: time.Now()},
		sess: sess,
	}
	e.reg.add(en)
	e.log.Info("connector online", "site", site, "connector", name, "transport", sess.Transport(), "remote", en.info.Remote, "tunnels", len(e.reg.list(site)))
	<-sess.Done()
	e.reg.remove(en)
	e.log.Info("connector offline", "site", site, "connector", name, "transport", sess.Transport(), "uptime", time.Since(en.info.Since).Round(time.Second))
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
