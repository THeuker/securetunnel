package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
)

// cpEnv is a control plane on loopback, optionally with an embedded edge.
type cpEnv struct {
	stop  func() // stops the edge and the control plane
	t     *testing.T
	srv   *controlplane.Server
	url   string
	token string
	admin *http.Client
	edge  *edge.Edge
	dns   *fakeDNS
}

// fakeDNS answers TXT lookups for domain verification.
type fakeDNS struct {
	mu  sync.Mutex
	txt map[string][]string
	ips map[string]string // "*.name" is a wildcard record
}

func (f *fakeDNS) point(name, ip string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ips[name] = ip
}

func (f *fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	host = strings.TrimSuffix(host, ".")
	for name := host; ; {
		if ip := f.ips[name]; ip == "broken" {
			return nil, &net.DNSError{Err: "server misbehaving", Name: host}
		} else if ip != "" {
			var out []netip.Addr // several with commas
			for _, a := range strings.Split(ip, ",") {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
		_, parent, ok := strings.Cut(strings.TrimPrefix(name, "*."), ".")
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		name = "*." + parent
	}
}

func (f *fakeDNS) set(name string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.txt[name] = values
}

func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.txt[name]; ok {
		if len(v) == 1 && v[0] == "broken" {
			return nil, &net.DNSError{Err: "server misbehaving", Name: name}
		}
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func newCP(t *testing.T, embeddedEdge bool) *cpEnv {
	return newCPWith(t, embeddedEdge, nil)
}

// sso configures sign-in: the login host is auth.test on edgePort, where the
// embedded edge (if any) listens, and identity providers are reached with
// idpClient.
type ssoOpts struct {
	edgePort       int
	idpClient      *http.Client
	trustedProxies []string
	console        bool // serve the console at console.test on edgePort
}

func newCPWith(t *testing.T, embeddedEdge bool, sso *ssoOpts) *cpEnv {
	t.Helper()
	return newCPFull(t, embeddedEdge, sso, nil)
}

// newCPFull also lets the test change the config before the server opens.
func newCPFull(t *testing.T, embeddedEdge bool, sso *ssoOpts, configure func(*controlplane.Config)) *cpEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := controlplane.Config{
		DataDir:     dir,
		Listen:      "127.0.0.1:0",
		Hostnames:   []string{"localhost", "127.0.0.1"},
		EdgeAddress: "localhost:1", // tests point connectors at the real port
		// Test hostnames are <name>.<org>.test.
		DefaultDomain:       "test",
		DomainCheckInterval: 100 * time.Millisecond,
		Resolver:            &fakeDNS{txt: map[string][]string{}, ips: map[string]string{"localhost": "127.0.0.1"}},
	}
	edgeHTTPS := "127.0.0.1:0"
	var trusted []string
	if sso != nil {
		trusted = sso.trustedProxies
		cfg.AuthURL = fmt.Sprintf("https://auth.test:%d", sso.edgePort)
		cfg.HTTPClient = sso.idpClient
		cfg.AllowPrivateIdentityProviders = true // the fake one is on 127.0.0.1
		if sso.console {
			cfg.ConsoleURL = fmt.Sprintf("https://console.test:%d", sso.edgePort)
		}
		edgeHTTPS = fmt.Sprintf("127.0.0.1:%d", sso.edgePort)
	}
	if configure != nil {
		configure(&cfg)
	}
	srv, err := controlplane.Open(cfg, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() { srv.Close() }
	var once sync.Once
	stopAll := func() { once.Do(func() { stop() }) }
	t.Cleanup(stopAll)
	tok, err := os.ReadFile(filepath.Join(cfg.DataDir, "admin-token"))
	if err != nil {
		t.Fatal(err)
	}
	c := &cpEnv{
		t:     t,
		srv:   srv,
		stop:  stopAll,
		url:   "https://" + srv.Addr(),
		token: strings.TrimSpace(string(tok)),
		dns:   cfg.Resolver.(*fakeDNS),
		admin: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: agent.PinnedTLSConfig(srv.CAPin(), "127.0.0.1"),
		}},
	}
	if embeddedEdge {
		e, err := edge.New(edge.Config{
			Listen:            edge.Listen{HTTPS: edgeHTTPS, QUIC: "127.0.0.1:0", TCPHost: "127.0.0.1"},
			TLS:               edge.TLS{Mode: "internal"},
			ConnectorCAPool:   srv.CAPool(),
			GetCertificate:    srv.InternalCertificates(),
			Auth:              srv,
			SessionKey:        srv.SigningPublicKey(),
			TrustedProxies:    trusted,
			TokenUseInterval:  200 * time.Millisecond,
			AccessLogInterval: 200 * time.Millisecond,
		}, testLogger(t))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := e.Start(ctx); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			srv.SetLocalEdge(e)
			srv.WatchEdgeConfig(ctx, e.Apply, func(ctx context.Context) error { return edge.Probe(ctx, e.Addrs().HTTPS, srv.EdgeHostname()) })
			close(done)
		}()
		stop = func() { cancel(); <-done; e.Close(); srv.Close() }
		c.edge = e
	}
	return c
}

// call makes an admin API call and decodes the response into out.
func (c *cpEnv) call(method, path string, body, out any) int {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.url+path, r)
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.admin.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	} else if e, ok := out.(*api.Error); ok {
		_ = json.Unmarshal(b, e) // the reason for a failure
	}
	return resp.StatusCode
}

func (c *cpEnv) mustCall(method, path string, body, out any, want int) {
	c.t.Helper()
	if got := c.call(method, path, body, out); got != want {
		c.t.Fatalf("%s %s: status %d, want %d", method, path, got, want)
	}
}

func (c *cpEnv) connectorToken(org, site, name string) api.EnrollmentToken {
	c.t.Helper()
	var tok api.EnrollmentToken
	c.mustCall("POST", "/v1/orgs/"+org+"/sites/"+site+"/enrollment-tokens", api.CreateEnrollmentToken{Name: name}, &tok, 201)
	if tok.CAPin != c.srv.CAPin() {
		c.t.Fatalf("token CA pin %q, want %q", tok.CAPin, c.srv.CAPin())
	}
	return tok
}

// enrollConnector enrolls and runs a connector against edgeAddrs (https,
// quic) and returns it with a function that stops it.
func (c *cpEnv) enrollConnector(org, site, name string, e *edge.Edge) (*connector.Connector, func()) {
	c.t.Helper()
	tok := c.connectorToken(org, site, name)
	dir := c.t.TempDir()
	st, err := agent.Enroll(context.Background(), c.url, tok.Token, tok.CAPin, dir)
	if err != nil {
		c.t.Fatal(err)
	}
	if st.Org != org || st.Site != site || st.Name != name {
		c.t.Fatalf("enrolled as %+v", st)
	}
	connectorDirs.Store(c.t.Name()+"/"+org+"/"+site+"/"+name, dir)
	conn, stop := c.runConnector(dir, e)
	eventually(c.t, "connector "+name+" online", func() bool { return len(e.Connectors(org, site)) > 0 })
	return conn, stop
}

// connectorDirs remembers each enrolled connector's state, by test and name.
var connectorDirs sync.Map

// restartConnector runs an enrolled connector again from its state, without
// waiting for it to be accepted.
func (c *cpEnv) restartConnector(org, site, name string, e *edge.Edge) (*connector.Connector, func()) {
	c.t.Helper()
	dir, ok := connectorDirs.Load(c.t.Name()[:strings.Index(c.t.Name()+"/", "/")] + "/" + org + "/" + site + "/" + name)
	if !ok {
		c.t.Fatalf("no connector %s/%s/%s", org, site, name)
	}
	return c.runConnector(dir.(string), e)
}

func (c *cpEnv) runConnector(dir string, e *edge.Edge) (*connector.Connector, func()) {
	c.t.Helper()
	conn, err := connector.New(connector.Config{
		StateDir:    dir,
		Edge:        e.Addrs().HTTPS,
		EdgeQUIC:    e.Addrs().QUIC,
		ServerName:  "localhost",
		QUICTimeout: 500 * time.Millisecond,
		Connections: 1,
	}, testLogger(c.t))
	if err != nil {
		c.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = conn.Run(ctx); close(done) }()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done }) }
	c.t.Cleanup(stop)
	return conn, stop
}

// browser is an HTTPS client that trusts the control plane CA and sends
// every request to the edge.
func (c *cpEnv) browser(e *edge.Edge) *http.Client {
	addr := e.Addrs().HTTPS
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: c.srv.CAPool()},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func status(c *http.Client, url string) (int, string) {
	resp, err := c.Get(url)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestControlPlaneEndToEnd(t *testing.T) {
	cp := newCP(t, true)
	_, target := origin(t)

	// Admin auth.
	req, _ := http.NewRequest("GET", cp.url+"/v1/orgs", nil)
	if resp, err := cp.admin.Do(req); err != nil || resp.StatusCode != 401 {
		t.Fatalf("no token: %v %v", resp, err)
	}

	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme", Name: "Acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 409)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "Not Valid"}, nil, 400)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "dup", Hostname: "app.acme.test", Site: "home", Target: target, Access: "public"}, nil, 409)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "bad", Hostname: "x.acme.test", Site: "nowhere", Target: target, Access: "public"}, nil, 404)

	b := cp.browser(cp.edge)
	// Route is live before any connector: 503, not 404.
	eventually(t, "route pushed to edge", func() bool { c, _ := status(b, "https://app.acme.test/"); return c == 503 })

	conn, stop := cp.enrollConnector("acme", "home", "c1", cp.edge)
	eventually(t, "request through enrolled connector", func() bool {
		c, body := status(b, "https://app.acme.test/")
		return c == 200 && strings.HasPrefix(body, "hello host=app.acme.test")
	})
	if conn.AllowlistVersion() < 0 {
		t.Fatal("connector has no signed allowlist")
	}

	t.Run("token is single use", func(t *testing.T) {
		tok := cp.connectorToken("acme", "home", "c2")
		if _, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		_, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "401") {
			t.Fatalf("second use: %v", err)
		}
	})

	t.Run("wrong CA pin is refused before the token is sent", func(t *testing.T) {
		tok := cp.connectorToken("acme", "home", "c3")
		_, err := agent.Enroll(context.Background(), cp.url, tok.Token, strings.Repeat("0", 64), t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "pinned CA") {
			t.Fatalf("got %v", err)
		}
		// The token was not consumed.
		if _, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("resources are pushed live", func(t *testing.T) {
		_, target2 := origin(t)
		cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "wiki", Hostname: "wiki.acme.test", Site: "home", Target: target2, Access: "public"}, nil, 201)
		eventually(t, "new route and allowlist entry", func() bool { c, _ := status(b, "https://wiki.acme.test/"); return c == 200 })

		port := freePort(t)
		cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "ssh", Type: "tcp", Access: "public", ListenPort: port, Site: "home", Target: target2}, nil, 201)
		eventually(t, "tcp route", func() bool {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
			if err != nil {
				return false
			}
			defer c.Close()
			fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: tcp.test\r\n\r\n")
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			got, _ := io.ReadAll(c)
			return bytes.Contains(got, []byte("hello host=tcp.test"))
		})

		cp.mustCall("DELETE", "/v1/orgs/acme/resources/wiki", nil, nil, 204)
		eventually(t, "route removed", func() bool { c, _ := status(b, "https://wiki.acme.test/"); return c == 404 })
		cp.mustCall("DELETE", "/v1/orgs/acme/resources/ssh", nil, nil, 204)
		eventually(t, "tcp listener closed", func() bool {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
			if err != nil {
				return true
			}
			c.Close()
			return false
		})
	})

	t.Run("organizations are isolated", func(t *testing.T) {
		// globex has a site with the same name. Its route must not be
		// served by acme's connector for "home".
		cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
		cp.mustCall("POST", "/v1/orgs/globex/sites", api.Site{Name: "home"}, nil, 201)
		cp.mustCall("POST", "/v1/orgs/globex/resources", api.Resource{Name: "app", Hostname: "app.globex.test", Site: "home", Target: target, Access: "public"}, nil, 201)
		eventually(t, "globex route", func() bool { c, _ := status(b, "https://app.globex.test/"); return c == 503 })
		var list []api.Resource
		cp.mustCall("GET", "/v1/orgs/globex/resources", nil, &list, 200)
		if len(list) != 1 || list[0].Org != "globex" {
			t.Fatalf("globex sees %+v", list)
		}
	})

	t.Run("revocation drops the tunnel and blocks renewal", func(t *testing.T) {
		cp.mustCall("DELETE", "/v1/orgs/acme/sites/home/connectors/c1", nil, nil, 204)
		eventually(t, "tunnel dropped", func() bool { return len(cp.edge.Connectors("acme", "home")) == 0 })
		// It keeps trying to reconnect and keeps being refused.
		time.Sleep(1500 * time.Millisecond)
		if n := len(cp.edge.Connectors("acme", "home")); n != 0 {
			t.Fatalf("revoked connector reconnected: %d tunnels", n)
		}
		if c, _ := status(b, "https://app.acme.test/"); c != 503 {
			t.Fatalf("status %d, want 503", c)
		}
		stop()
	})

	var events []api.AuditEvent
	cp.mustCall("GET", "/v1/orgs/acme/audit", nil, &events, 200)
	want := map[string]bool{"org.create": false, "connector.enroll": false, "resource.create": false, "connector.revoke": false}
	for _, e := range events {
		if _, ok := want[e.Action]; ok {
			want[e.Action] = true
		}
		if e.Org != "acme" {
			t.Fatalf("acme audit log has an event of %q", e.Org)
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("audit log misses %s", k)
		}
	}
}

func TestRenewalAndRevokedRenewal(t *testing.T) {
	cp := newCP(t, false)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	tok := cp.connectorToken("acme", "home", "c1")
	dir := t.TempDir()
	if _, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, dir); err != nil {
		t.Fatal(err)
	}
	ag, err := agent.Load(dir, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	before := ag.Certificate().Leaf.SerialNumber
	if err := ag.Renew(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ag.Certificate().Leaf.SerialNumber.Cmp(before) == 0 {
		t.Fatal("serial did not change")
	}
	// The renewed files load.
	if _, err := agent.Load(dir, testLogger(t)); err != nil {
		t.Fatal(err)
	}
	// A connector may not read edge config.
	if _, _, err := ag.Poll(context.Background(), "/v1/edge/config", -1, 0); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("connector reading edge config: %v", err)
	}
	cp.mustCall("DELETE", "/v1/orgs/acme/sites/home/connectors/c1", nil, nil, 204)
	if err := ag.Renew(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("renew after revoke: %v", err)
	}

	// Re-enrolling the same name gives a working identity, but the old
	// certificate stays revoked: for the machine API and on edges.
	tok = cp.connectorToken("acme", "home", "c1")
	dir2 := t.TempDir()
	if _, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, dir2); err != nil {
		t.Fatal(err)
	}
	ag2, err := agent.Load(dir2, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := ag2.Renew(context.Background()); err != nil {
		t.Fatalf("re-enrolled connector cannot renew: %v", err)
	}
	if err := ag.Renew(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("old certificate renewed after re-enroll: %v", err)
	}
	cfg, err := cp.srv.EdgeConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oldSerial := ag.Certificate().Leaf.SerialNumber.Text(16)
	if !slices.Contains(cfg.RevokedSerials, oldSerial) {
		t.Fatalf("old serial %s not in edge revocation list %v", oldSerial, cfg.RevokedSerials)
	}
	if slices.Contains(cfg.RevokedSerials, ag2.Certificate().Leaf.SerialNumber.Text(16)) {
		t.Fatal("new certificate listed as revoked")
	}
}

// The edge in the control plane process is listed first, as healthy, with
// the config it applied. It cannot be revoked, and no edge may take its name.
func TestBuiltinEdgeListed(t *testing.T) {
	cp := newCP(t, true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	eventually(t, "built-in edge healthy and up to date", func() bool {
		var edges []api.Edge
		cp.mustCall("GET", "/v1/edges", nil, &edges, 200)
		if len(edges) != 1 {
			t.Fatalf("edges: %+v", edges)
		}
		e := edges[0]
		return e.Name == controlplane.BuiltinEdgeName && e.Builtin && e.Status == "active" && e.Health == "healthy" && e.HealthError == "" &&
			e.ConfigCurrent && e.ConfigVersion != nil && e.Version != "" && e.LastSeen != nil && !e.CreatedAt.IsZero()
	})
	cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: controlplane.BuiltinEdgeName}, nil, 400)
	cp.mustCall("DELETE", "/v1/edges/"+controlplane.BuiltinEdgeName, nil, nil, 404)

	// Without an edge in the process there is nothing to list.
	var edges []api.Edge
	newCP(t, false).mustCall("GET", "/v1/edges", nil, &edges, 200)
	if len(edges) != 0 {
		t.Fatalf("edges without a built-in edge: %+v", edges)
	}
}

func TestEnrolledRemoteEdge(t *testing.T) {
	cp := newCP(t, false)
	_, target := origin(t)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)

	var tok api.EnrollmentToken
	cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: "ams1"}, &tok, 201)
	dir := t.TempDir()
	if _, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, dir); err != nil {
		t.Fatal(err)
	}
	ag, err := agent.Load(dir, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	e, err := edge.New(edge.Config{
		Listen:          edge.Listen{HTTPS: "127.0.0.1:0", QUIC: "127.0.0.1:0"},
		TLS:             edge.TLS{Mode: "internal"},
		ConnectorCAPool: ag.CAPool(),
		GetCertificate:  cp.srv.InternalCertificates(),
	}, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		ag.Watch(ctx, "/v1/edge/config", "edge-config.json", func(b []byte) (int64, error) {
			var c api.EdgeConfig
			if err := json.Unmarshal(b, &c); err != nil {
				return 0, err
			}
			return c.Version, e.Apply(c)
		})
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done; e.Close() })

	cp.enrollConnector("acme", "home", "c1", e)
	b := cp.browser(e)
	eventually(t, "request through remote edge", func() bool { c, _ := status(b, "https://app.acme.test/"); return c == 200 })

	var edges []api.Edge
	cp.mustCall("GET", "/v1/edges", nil, &edges, 200)
	if len(edges) != 1 || edges[0].Name != "ams1" || edges[0].LastSeen == nil {
		t.Fatalf("edges: %+v", edges)
	}
	if _, err := os.Stat(dir + "/edge-config.json"); err != nil {
		t.Fatalf("edge did not cache its config: %v", err)
	}
}

// Someone removes a connector in the console and adds it again under the same
// name, so its container gets the old volume with a new token.
func TestRemovedConnectorEnrollsWithANewToken(t *testing.T) {
	cp := newCP(t, true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	ctx, dir := context.Background(), t.TempDir()
	start := func(tok api.EnrollmentToken) (bool, error) {
		return agent.EnsureEnrolled(ctx, dir, pki.KindConnector, cp.url, tok.Token, tok.CAPin)
	}
	first := cp.connectorToken("acme", "home", "box")
	if done, err := start(first); err != nil || !done {
		t.Fatalf("first start: %v %v", done, err)
	}
	// While it still works, a new token changes nothing and stays unused.
	second := cp.connectorToken("acme", "home", "box")
	if done, err := start(second); err != nil || done {
		t.Fatalf("a token too many: %v %v", done, err)
	}
	cp.mustCall("DELETE", "/v1/orgs/acme/sites/home/connectors/box", nil, nil, 204)
	if _, err := start(first); err == nil || !strings.Contains(err.Error(), "removed in the console") || !agent.Enrolled(dir) {
		t.Fatalf("removed, with its spent token: %v", err)
	}
	if done, err := start(second); err != nil || !done {
		t.Fatalf("removed, with a new token: %v %v", done, err)
	}
	cp.runConnector(dir, cp.edge)
	eventually(t, "the connector to be online", func() bool { return len(cp.edge.Connectors("acme", "home")) == 1 })
	if done, err := start(second); err != nil || done {
		t.Fatalf("a restart: %v %v", done, err)
	}
	// So does one that was off until its certificate expired.
	ca, err := pki.NewCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	off := t.TempDir()
	third, fourth := cp.connectorToken("acme", "home", "box-2"), cp.connectorToken("acme", "home", "box-2")
	if _, err := agent.EnsureEnrolled(ctx, off, pki.KindConnector, cp.url, third.Token, third.CAPin); err != nil {
		t.Fatal(err)
	}
	crt, key, err := ca.IssueConnector("acme", "home", "box-2", -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.WritePair(off, "cert", crt, key); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{"cert.crt": "cert.pem", "cert.key": "key.pem"} {
		if err := os.Rename(filepath.Join(off, from), filepath.Join(off, to)); err != nil {
			t.Fatal(err)
		}
	}
	if done, err := agent.EnsureEnrolled(ctx, off, pki.KindConnector, cp.url, fourth.Token, fourth.CAPin); err != nil || !done {
		t.Fatalf("expired, with a new token: %v %v", done, err)
	}
	// A server that does not answer is no reason to give up an identity.
	cp.stop()
	if done, err := start(second); err != nil || done {
		t.Fatalf("server down: %v %v", done, err)
	}
}

// A connector can enroll on its first start, as a container does: the same
// command enrolls it the first time and only runs it after that. Its status
// file says whether it has a tunnel, for "st health".
func TestConnectorEnrollsOnFirstStart(t *testing.T) {
	cp := newCP(t, true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	ctx := context.Background()
	dir := t.TempDir()
	tok := cp.connectorToken("acme", "home", "box-1")

	if _, err := agent.EnsureEnrolled(ctx, dir, pki.KindConnector, cp.url, "", tok.CAPin); err == nil || !strings.Contains(err.Error(), "ST_ENROLL_TOKEN") {
		t.Fatalf("no state and no token: %v", err)
	}
	if _, err := agent.EnsureEnrolled(ctx, dir, pki.KindConnector, "", tok.Token, tok.CAPin); err == nil {
		t.Fatal("enrolled without a server")
	}
	if done, err := agent.EnsureEnrolled(ctx, dir, pki.KindConnector, cp.url, tok.Token, tok.CAPin); err != nil || !done {
		t.Fatalf("first start: %v %v", done, err)
	}
	// Later starts keep the spent token in their command; it is not used.
	if done, err := agent.EnsureEnrolled(ctx, dir, pki.KindConnector, cp.url, tok.Token, tok.CAPin); err != nil || done {
		t.Fatalf("second start: %v %v", done, err)
	}
	if _, err := agent.EnsureEnrolled(ctx, dir, pki.KindEdge, cp.url, "", ""); err == nil || !strings.Contains(err.Error(), "connector identity") {
		t.Fatalf("connector state used as an edge: %v", err)
	}
	if err := connector.Health(dir); err == nil {
		t.Fatal("healthy before it ran")
	}

	conn, err := connector.New(connector.Config{
		StateDir:    dir,
		Edge:        cp.edge.Addrs().HTTPS,
		EdgeQUIC:    cp.edge.Addrs().QUIC,
		ServerName:  "localhost",
		QUICTimeout: 500 * time.Millisecond,
		Connections: 1,
	}, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { _ = conn.Run(runCtx); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })
	eventually(t, "connector online", func() bool { return len(cp.edge.Connectors("acme", "home")) > 0 })
	eventually(t, "connector healthy", func() bool { return connector.Health(dir) == nil })
	cancel()
	<-stopped
	if err := connector.Health(dir); err == nil || !strings.Contains(err.Error(), "no tunnel") {
		t.Fatalf("after it stopped: %v", err)
	}

	// A token for an edge does not make a connector.
	var etok api.EnrollmentToken
	cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: "ams1"}, &etok, 201)
	if _, err := agent.EnsureEnrolled(ctx, t.TempDir(), pki.KindConnector, cp.url, etok.Token, etok.CAPin); err == nil || !strings.Contains(err.Error(), "was for a edge") {
		t.Fatalf("edge token: %v", err)
	}
}
