// Package controlplane owns SecureTunnel's state and hands out identity and
// config. It serves an admin API (bearer tokens) and a machine API (one-time
// enrollment tokens, then mutual TLS) on one HTTPS port. Edges and connectors
// long-poll it for config; it is never on the request path.
package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/notify"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/store"
	"github.com/THeuker/securetunnel/internal/version"
)

// Config is the control plane's configuration.
type Config struct {
	// Domain gives every address below a default: console, auth, edge and
	// api under it, and <org>.<domain> for organizations' hostnames. One
	// wildcard DNS record covers them all.
	Domain string `yaml:"domain"`
	// DataDir holds the database and the bootstrap admin token.
	DataDir string `yaml:"data_dir"`
	// Listen is the HTTPS address of the API.
	Listen string `yaml:"listen"`
	// Hostnames go on the API's server certificate, signed by the internal CA.
	Hostnames []string `yaml:"hostnames"`
	// EdgeAddress is the host:port connectors are told to dial.
	EdgeAddress string `yaml:"edge_address"`
	// CertLifetime is the lifetime of connector and edge client certificates.
	CertLifetime time.Duration `yaml:"cert_lifetime"`
	// TokenLifetime is how long an enrollment token stays valid.
	TokenLifetime time.Duration `yaml:"token_lifetime"`
	// EmbeddedEdge says that an edge runs in this process, at EdgeAddress.
	EmbeddedEdge bool `yaml:"-"`
	// EdgeSettings are how that edge gets its certificates, for the others.
	EdgeSettings api.EdgeSettings `yaml:"-"`
	// CertStorage is where it keeps them. Other edges share it. By default
	// it is in the data directory.
	CertStorage string `yaml:"-"`
	// AuthURL is the public base URL of the login host, e.g.
	// https://auth.example.com. Edges serve it; it must resolve to them.
	// Needed for resources with access "sso".
	AuthURL string `yaml:"auth_url"`
	// ConsoleURL is the public base URL of the admin console, e.g.
	// https://console.example.com. Edges serve it like the login host. Needed
	// for admins to sign in with an identity provider.
	ConsoleURL string `yaml:"console_url"`
	// SessionLifetime is how long a sign-in lasts.
	SessionLifetime time.Duration `yaml:"session_lifetime"`
	// DefaultDomain gives every organization hostnames without DNS
	// verification: anything under <org>.<default_domain>. Point a
	// wildcard DNS record for it at the edges.
	DefaultDomain string `yaml:"default_domain"`
	// AllowUnverifiedHostnames lets resources use any hostname. Only for
	// installs with a single organization: it lets one organization take
	// hostnames under another's domain.
	AllowUnverifiedHostnames bool `yaml:"allow_unverified_hostnames"`
	// Alerts sets when alerts open.
	Alerts AlertConfig `yaml:"alerts"`
	// AccessLogDays is how long the access log is kept, 30 days by default.
	// -1 keeps none: it says who used what, and from which address.
	AccessLogDays int `yaml:"access_log_days"`
	// SMTP is the mail server for email notifications and guests' codes; without it there
	// are none.
	SMTP *notify.SMTP `yaml:"smtp"`
	// MetricsListen serves Prometheus metrics on this address, without
	// sign-in, such as 127.0.0.1:9100. Off when empty.
	MetricsListen string `yaml:"metrics_listen"`
	// AllowPrivateIdentityProviders lets organizations use an identity
	// provider on a private or local address, such as a Keycloak in the
	// same network. Off, the control plane refuses to connect to one: an
	// organization's admin chooses the address, and could otherwise make
	// it reach into the provider's network. The provider's own identity
	// provider may always be private.
	AllowPrivateIdentityProviders bool `yaml:"allow_private_identity_providers"`
	// AllowPrivateWebhooks lets organization webhooks reach private and
	// local addresses. Tests set it.
	AllowPrivateWebhooks bool `yaml:"-"`
	// MaxPollWait shortens agents' long polls, so they report more often.
	// Tests set it.
	MaxPollWait time.Duration `yaml:"-"`
	// HTTPClient talks to identity providers. Tests swap it.
	HTTPClient *http.Client `yaml:"-"`
	// Resolver looks up the DNS records of domains. Tests swap it.
	Resolver DNSResolver `yaml:"-"`
	// DomainCheckInterval is the pause between looks at domains whose
	// ownership is not settled after a start. Tests shorten it.
	DomainCheckInterval time.Duration `yaml:"-"`
}

// FillFromDomain sets the addresses that are empty from Domain.
func (c *Config) FillFromDomain() error {
	c.Domain = strings.ToLower(strings.Trim(strings.TrimSpace(c.Domain), "."))
	if !validDomain(c.Domain, 2) {
		return fmt.Errorf("domain %q is not a valid DNS name, such as st.example.com", c.Domain)
	}
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	if len(c.Hostnames) == 0 {
		c.Hostnames = []string{"api." + c.Domain, "localhost", "127.0.0.1"}
	}
	def(&c.EdgeAddress, "edge."+c.Domain+":443")
	def(&c.AuthURL, "https://auth."+c.Domain)
	def(&c.ConsoleURL, "https://console."+c.Domain)
	def(&c.DefaultDomain, c.Domain)
	return nil
}

func (c *Config) setDefaults() error {
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	if c.Listen == "" {
		c.Listen = ":9443"
	}
	if len(c.Hostnames) == 0 {
		c.Hostnames = []string{"localhost", "127.0.0.1"}
	}
	if c.EdgeAddress == "" {
		return errors.New("edge_address is required: the host:port connectors dial")
	}
	if c.CertStorage == "" {
		c.CertStorage = filepath.Join(c.DataDir, "certs")
	}
	if c.CertLifetime <= 0 {
		c.CertLifetime = 24 * time.Hour
	}
	if c.TokenLifetime <= 0 {
		c.TokenLifetime = time.Hour
	}
	if c.SessionLifetime <= 0 {
		c.SessionLifetime = 12 * time.Hour
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	if c.Resolver == nil {
		c.Resolver = freshResolver{net.DefaultResolver}
	}
	if c.DomainCheckInterval <= 0 {
		c.DomainCheckInterval = 10 * time.Second
	}
	c.Alerts.setDefaults()
	if c.SMTP != nil {
		if err := c.SMTP.Setup(); err != nil {
			return err
		}
	}
	c.DefaultDomain = strings.ToLower(strings.Trim(c.DefaultDomain, "."))
	if c.DefaultDomain != "" && !validDomain(c.DefaultDomain, 1) {
		return fmt.Errorf("default_domain %q is not a valid DNS name", c.DefaultDomain)
	}
	if c.ConsoleURL != "" {
		c.ConsoleURL = strings.TrimRight(c.ConsoleURL, "/")
		u, err := url.Parse(c.ConsoleURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" {
			return fmt.Errorf("console_url %q: want https://host[:port] with no path", c.ConsoleURL)
		}
		if a, err := url.Parse(strings.TrimRight(c.AuthURL, "/")); err == nil && c.AuthURL != "" && strings.EqualFold(a.Hostname(), u.Hostname()) {
			return errors.New("console_url and auth_url need different hostnames")
		}
	}
	if c.AuthURL != "" {
		c.AuthURL = strings.TrimRight(c.AuthURL, "/")
		u, err := url.Parse(c.AuthURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" {
			return fmt.Errorf("auth_url %q: want https://host[:port] with no path", c.AuthURL)
		}
	}
	return nil
}

// Server is a running control plane.
type Server struct {
	domainMu     sync.Mutex // serializes domain verification and deletion
	domainChecks sync.WaitGroup
	resetMu      sync.Mutex // one reset request at a time
	cfg          Config
	log          *slog.Logger
	store        *store.Store
	ca           *pki.CA
	signKey      ed25519.PrivateKey
	caPool       *x509.CertPool
	notify       *notifier
	// builtin is the edge running in this process, once WatchEdgeConfig
	// has started.
	builtin builtinEdge

	authMux *http.ServeMux
	// consoleMux serves the console host, consoleHost its name.
	consoleMux  *http.ServeMux
	consoleHost string
	providers   providerCache
	isSetUp     atomic.Bool // staff can sign in; never goes back
	localEdge   atomic.Pointer[LocalEdge]
	guarded     *http.Client // for identity providers organizations enter
	stop        chan struct{}
	alerts      alerter
	sender      *notify.Sender
	certs       certStorage
	metrics     *http.Server

	httpSrv      *http.Server
	mu           sync.Mutex
	addr         string
	metricsAddr  string
	extraMetrics []func(io.Writer)
	// AdminTokenFile is where the bootstrap admin token was written, if it
	// was created on this start.
	AdminTokenFile string
}

// Open loads or initializes state in cfg.DataDir.
func Open(cfg Config, log *slog.Logger) (*Server, error) {
	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(DatabasePath(cfg.DataDir))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	s := &Server{cfg: cfg, log: log, store: st, authMux: http.NewServeMux(), consoleMux: http.NewServeMux(), stop: make(chan struct{}),
		providers: providerCache{m: map[string]cachedProvider{}}, guarded: notify.GuardedClient(15 * time.Second)}
	s.certs.files.Path = cfg.CertStorage
	s.authRoutes(s.authMux)
	s.consoleRoutes(s.consoleMux)
	if cfg.ConsoleURL != "" {
		u, _ := url.Parse(cfg.ConsoleURL)
		s.consoleHost = strings.ToLower(u.Hostname())
	}
	ctx := context.Background()
	if err := s.loadOrCreateKeys(ctx); err != nil {
		st.Close()
		return nil, err
	}
	if err := s.bootstrapAdminToken(ctx); err != nil {
		st.Close()
		return nil, err
	}
	v, err := st.ConfigVersion(ctx)
	if err != nil {
		st.Close()
		return nil, err
	}
	s.notify = newNotifier(v)
	s.sender = notify.NewSender(cfg.SMTP, cfg.AllowPrivateWebhooks)
	return s, nil
}

// loadOrCreateKeys loads the CA and the config signing key, creating them on
// first start. They are stored in the database; a KMS or HSM is phase 2.
func (s *Server) loadOrCreateKeys(ctx context.Context) error {
	caCert, err := s.store.GetMeta(ctx, "ca_cert")
	switch {
	case errors.Is(err, store.ErrNotFound):
		ca, err := pki.NewCA("SecureTunnel CA")
		if err != nil {
			return err
		}
		keyPEM, err := ca.KeyPEM()
		if err != nil {
			return err
		}
		if err := s.store.SetMeta(ctx, "ca_cert", string(ca.CertPEM)); err != nil {
			return err
		}
		if err := s.store.SetMeta(ctx, "ca_key", string(keyPEM)); err != nil {
			return err
		}
		s.ca = ca
		s.log.Info("created certificate authority")
	case err != nil:
		return err
	default:
		caKey, err := s.store.GetMeta(ctx, "ca_key")
		if err != nil {
			return err
		}
		if s.ca, err = pki.ParseCA([]byte(caCert), []byte(caKey)); err != nil {
			return err
		}
	}
	s.caPool = x509.NewCertPool()
	s.caPool.AddCert(s.ca.Cert)

	seed, err := s.store.GetMeta(ctx, "signing_seed")
	switch {
	case errors.Is(err, store.ErrNotFound):
		b := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		if err := s.store.SetMeta(ctx, "signing_seed", base64.StdEncoding.EncodeToString(b)); err != nil {
			return err
		}
		s.signKey = ed25519.NewKeyFromSeed(b)
	case err != nil:
		return err
	default:
		b, err := base64.StdEncoding.DecodeString(seed)
		if err != nil || len(b) != ed25519.SeedSize {
			return errors.New("stored signing key is corrupt")
		}
		s.signKey = ed25519.NewKeyFromSeed(b)
	}
	return nil
}

// adminTokenFile, in the data directory, holds the bootstrap token.
const adminTokenFile = "admin-token"

// bootstrapAdminToken creates the first admin API token on first start and
// writes it to a file only the owner can read.
func (s *Server) bootstrapAdminToken(ctx context.Context) error {
	done, err := s.store.GetMeta(ctx, "bootstrapped")
	if err == nil && done == "1" {
		return nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	tok, err := s.store.CreateAPIToken(ctx, "bootstrap-admin")
	if err != nil {
		return err
	}
	path := filepath.Join(s.cfg.DataDir, adminTokenFile)
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return err
	}
	s.AdminTokenFile = path
	s.log.Info("created bootstrap admin API token", "file", path)
	return s.store.SetMeta(ctx, "bootstrapped", "1")
}

// CAPEM is the CA certificate that signs connector and edge certificates and
// the API's own server certificate.
func (s *Server) CAPEM() []byte { return s.ca.CertPEM }

// EdgeHostname is the host connectors dial, from edge_address: the name
// the built-in edge has a certificate for.
func (s *Server) EdgeHostname() string {
	if h, _, err := net.SplitHostPort(s.cfg.EdgeAddress); err == nil {
		return h
	}
	return s.cfg.EdgeAddress
}

// apiURL is the address agents enroll against: the first hostname on the
// API certificate and the listen port, or "" when no hostname is set.
func (s *Server) apiURL() string {
	if len(s.cfg.Hostnames) == 0 {
		return ""
	}
	_, port, err := net.SplitHostPort(s.Addr())
	if err != nil || port == "" || port == "0" {
		return ""
	}
	return "https://" + net.JoinHostPort(s.cfg.Hostnames[0], port)
}

// CAPin is the SHA-256 of the CA certificate, given to enrolling agents.
func (s *Server) CAPin() string {
	h := sha256.Sum256(s.ca.Cert.Raw)
	return hex.EncodeToString(h[:])
}

// CAPool trusts the control plane's CA.
func (s *Server) CAPool() *x509.CertPool { return s.caPool }

// InternalCertificates returns a GetCertificate function that issues server
// certificates from the internal CA on demand, by SNI name. It is for an
// embedded edge in development and tests (tls.mode internal); browsers do
// not trust these certificates.
func (s *Server) InternalCertificates() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var mu sync.Mutex
	cache := map[string]*tls.Certificate{}
	return func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := strings.ToLower(h.ServerName)
		if name == "" {
			name = "localhost"
		}
		mu.Lock()
		defer mu.Unlock()
		if c := cache[name]; c != nil && time.Until(c.Leaf.NotAfter) > 24*time.Hour {
			return c, nil
		}
		if len(cache) >= 1000 {
			clear(cache)
		}
		certPEM, keyPEM, err := s.ca.IssueServer([]string{name}, 30*24*time.Hour)
		if err != nil {
			return nil, err
		}
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		cache[name] = &c
		return &c, nil
	}
}

// SigningPublicKey verifies signed allowlists.
func (s *Server) SigningPublicKey() ed25519.PublicKey { return s.signKey.Public().(ed25519.PublicKey) }

// Addr is the bound API address after Start.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Start binds the API port and serves in the background.
func (s *Server) Start() error {
	s.warnInvalidPolicies()
	go s.warnPrivateProviders()
	certPEM, keyPEM, err := s.ca.IssueServer(s.cfg.Hostnames, 30*24*time.Hour)
	if err != nil {
		return err
	}
	// Send the CA with the leaf: enrolling agents check it against the pin
	// printed with their token.
	cert, err := tls.X509KeyPair(append(certPEM, s.ca.CertPEM...), keyPEM)
	if err != nil {
		return err
	}
	tc := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		// Machines present client certificates; admins use bearer tokens.
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  s.caPool,
	}
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen control plane: %w", err)
	}
	s.mu.Lock()
	s.addr = ln.Addr().String()
	s.mu.Unlock()
	s.httpSrv = &http.Server{
		Handler:           s.byHost(s.routes()),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	go func() {
		if err := s.httpSrv.Serve(tls.NewListener(ln, tc)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("control plane API stopped", "err", err)
		}
	}()
	go s.purgeLoop()
	s.startAlerts()
	s.startDomainChecks()
	if err := s.startMetrics(); err != nil {
		return err
	}
	s.log.Info("control plane listening", "addr", s.addr)
	return nil
}

// byHost sends requests for the console host, which remote edges proxy
// here with their Host header, to the console.
func (s *Server) byHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isConsole(r) {
			s.consoleMux.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isConsole(r *http.Request) bool {
	return s.consoleHost != "" && strings.EqualFold(hostOnly(r.Host), s.consoleHost)
}

func (s *Server) purgeLoop() {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.store.PurgeExpired(context.Background()); err != nil {
			s.log.Warn("purge expired records", "err", err)
		}
		if err := s.store.PurgeAccess(context.Background(), time.Now().AddDate(0, 0, -s.accessLogDays()), 0); err != nil {
			s.log.Warn("purge the access log", "err", err)
		}
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
	}
}

// Close stops the API and closes the database.
func (s *Server) Close() error {
	close(s.stop)
	if s.httpSrv != nil {
		s.httpSrv.Close()
	}
	if s.metrics != nil {
		s.metrics.Close()
	}
	s.certs.close()
	s.alerts.wg.Wait()
	s.domainChecks.Wait()
	return s.store.Close()
}

// changed records a config-affecting change and wakes long-polls.
func (s *Server) changed(ctx context.Context) {
	v, err := s.store.BumpConfigVersion(ctx)
	if err != nil {
		s.log.Error("bump config version", "err", err)
		return
	}
	s.notify.publish(v)
}

// LocalEdge is what the control plane asks the edge in its own process.
type LocalEdge interface {
	// Check tries a resource's target through a connector.
	Check(context.Context, api.Resource) api.ResourceCheck
	// Tunnels counts a site's open tunnels to this edge by connector.
	Tunnels(org, site string) map[string]int
	// EnsureCertificate says whether the edge has a certificate for host,
	// which now leads to it. If not, it asks for one soon.
	EnsureCertificate(host string) bool
	// HasCertificate only says whether it has one.
	HasCertificate(host string) bool
}

// SetLocalEdge tells the server about the edge in its own process.
func (s *Server) SetLocalEdge(e LocalEdge) { s.localEdge.Store(&e) }

// EdgeConfig builds the current edge config snapshot.
func (s *Server) EdgeConfig(ctx context.Context) (api.EdgeConfig, error) {
	v, err := s.store.ConfigVersion(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	routes, err := s.store.AllResources(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	if routes, err = s.withoutLapsed(ctx, routes); err != nil {
		return api.EdgeConfig{}, err
	}
	revoked, err := s.store.RevokedSerials(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	sessions, err := s.store.RevokedSessions(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	orgs, err := s.store.ListOrgs(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	for _, o := range orgs {
		if _, _, err := s.store.IdentityKey(ctx, o.ID); err != nil {
			return api.EdgeConfig{}, err
		}
	}
	keys, err := s.store.AllIdentityKeys(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	policies, err := s.store.AllPolicies(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	tokens, err := s.store.AllServiceTokens(ctx)
	if err != nil {
		return api.EdgeConfig{}, err
	}
	// Behind sign-in, allowed addresses travel as policies: edges before
	// v0.1.6 refuse a config with them on such a route.
	policies = append(policies, policy.AddressRules(routes)...)
	for i := range routes {
		routes[i].Label = "" // only the console shows it
		if routes[i].Access == "sso" {
			routes[i].AllowIPs = nil
		}
	}
	var udp []api.Resource
	routes = slices.DeleteFunc(routes, func(r api.Resource) bool {
		if r.Type == "udp" {
			udp = append(udp, r)
		}
		return r.Type == "udp"
	})
	return api.EdgeConfig{Version: v, Routes: routes, UDPRoutes: udp, RevokedSerials: revoked, AuthURL: s.cfg.AuthURL, ConsoleURL: s.cfg.ConsoleURL,
		RevokedSessions: sessions, IdentityKeys: keys, Policies: policies, ServiceTokens: tokens}, nil
}

// warnInvalidPolicies logs enabled policies that no longer validate, such
// as ones written before service tokens that read user attributes without
// "principal is User". Edges deny their organization's SSO resources until
// they are fixed.
func (s *Server) warnInvalidPolicies() {
	list, err := s.store.AllPolicies(context.Background())
	if err != nil {
		s.log.Error("check policies", "err", err)
		return
	}
	for _, p := range list {
		if _, err := policy.Parse(p.Name, p.Text); err != nil {
			s.log.Error("invalid policy: its organization's SSO resources deny every request until it is fixed or turned off",
				"org", p.Org, "policy", p.Name, "err", err)
		}
	}
}

// ServiceTokensUsed records edges' reports of service token use. An
// embedded edge calls it directly.
func (s *Server) ServiceTokensUsed(ctx context.Context, used []api.ServiceTokenUse) error {
	return s.store.ServiceTokensUsed(ctx, used)
}

// AccessLog records edges' reports of who used which resource. An embedded
// edge calls it directly.
func (s *Server) AccessLog(ctx context.Context, events []api.AccessEvent) error {
	if s.accessLogDays() == 0 {
		return nil
	}
	return s.store.AddAccess(ctx, events)
}

// accessLogDays is how many days of the access log are kept; 0 is none.
func (s *Server) accessLogDays() int {
	switch d := s.cfg.AccessLogDays; {
	case d < 0:
		return 0
	case d == 0:
		return 30
	default:
		return d
	}
}

// WatchEdgeConfig calls apply with the current edge config and again after
// every change, until ctx ends. An edge embedded in the same process uses it
// instead of the HTTP long-poll. It also lists that edge on the Edges page
// as the built-in edge, with what it applied and, if probe is set, whether
// probe says it is healthy.
func (s *Server) WatchEdgeConfig(ctx context.Context, apply func(api.EdgeConfig) error, probe func(context.Context) error) {
	s.builtin.start(probe)
	defer s.builtin.stop()
	var last int64 = -1
	for ctx.Err() == nil {
		cfg, err := s.EdgeConfig(ctx)
		if err != nil {
			s.log.Error("build edge config", "err", err)
			time.Sleep(time.Second)
			continue
		}
		if cfg.Version != last {
			err := apply(cfg)
			if err != nil {
				s.log.Error("embedded edge rejected config", "err", err)
			}
			s.builtin.applied(cfg.Version, err)
			last = cfg.Version
		}
		s.notify.wait(ctx, last, time.Hour)
	}
}

// builtinEdge is what the control plane knows about its own edge.
type builtinEdge struct {
	mu      sync.Mutex
	running bool
	since   time.Time
	probe   func(context.Context) error
	version *int64 // config version applied
	err     string // why it rejected a later one
	lastOK  time.Time
}

func (b *builtinEdge) start(probe func(context.Context) error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.running, b.since, b.probe = true, time.Now().UTC(), probe
}

func (b *builtinEdge) isRunning() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.running
}

func (b *builtinEdge) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.running = false
}

func (b *builtinEdge) applied(v int64, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil {
		b.err = err.Error()
		return
	}
	b.version, b.err = &v, ""
}

// status describes the built-in edge, probing it now, or reports false if
// this control plane runs none.
func (b *builtinEdge) status(ctx context.Context, current int64) (api.Edge, bool) {
	b.mu.Lock()
	if !b.running {
		b.mu.Unlock()
		return api.Edge{}, false
	}
	probe := b.probe
	b.mu.Unlock()

	var perr error
	if probe != nil {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		perr = probe(pctx)
		cancel()
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if perr == nil {
		b.lastOK = time.Now().UTC()
	}
	e := api.Edge{Name: BuiltinEdgeName, Status: "active", CreatedAt: b.since, Builtin: true, Health: "healthy",
		AgentStatus: api.AgentStatus{Version: version.Get(), ConfigError: b.err}}
	if b.version != nil {
		v := *b.version
		e.ConfigVersion = &v
	}
	if !b.lastOK.IsZero() {
		t := b.lastOK
		e.LastSeen = &t
	}
	markCurrent(&e.AgentStatus, current)
	switch {
	case perr != nil:
		e.Health, e.HealthError = "unhealthy", perr.Error()
	case b.err != "":
		e.Health, e.HealthError = "unhealthy", "rejected the latest config"
	}
	return e, true
}

// --- notifier ---

// notifier wakes long-polls when the config version moves.
type notifier struct {
	mu      sync.Mutex
	version int64
	ch      chan struct{}
}

func newNotifier(v int64) *notifier { return &notifier{version: v, ch: make(chan struct{})} }

// current is the latest config version.
func (n *notifier) current() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.version
}

func (n *notifier) publish(v int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if v > n.version {
		n.version = v
		close(n.ch)
		n.ch = make(chan struct{})
	}
}

// wait returns once the version is newer than after, ctx ends, or timeout.
func (n *notifier) wait(ctx context.Context, after int64, timeout time.Duration) int64 {
	n.mu.Lock()
	if n.version > after {
		v := n.version
		n.mu.Unlock()
		return v
	}
	ch := n.ch
	n.mu.Unlock()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
	case <-ctx.Done():
	case <-t.C:
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.version
}

// --- JSON helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, api.Error{Error: msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

// storeErr maps store errors to HTTP status codes.
func storeErr(w http.ResponseWriter, err error, what string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, what+" not found")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, what+" already exists or conflicts with an existing one")
	default:
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}
