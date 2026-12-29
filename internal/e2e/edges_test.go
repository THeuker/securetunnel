package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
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
	"github.com/THeuker/securetunnel/internal/remoteedge"
)

// newEdgesEnv is a control plane whose own edge connectors reach by its real
// address, as in production.
func newEdgesEnv(t *testing.T, configure func(*controlplane.Config)) *ssoEnv {
	port := edgePort(t)
	return newSSOEnvWith(t, true, port, func(c *controlplane.Config) {
		c.EdgeAddress = fmt.Sprintf("localhost:%d", port)
		if configure != nil {
			configure(c)
		}
	})
}

// secondEdge is an enrolled edge.
type secondEdge struct {
	*remoteedge.Edge
	dir  string
	addr string
	stop func()
}

func (s *ssoEnv) enrollEdge(t *testing.T, name string, port int) string {
	t.Helper()
	var tok api.EnrollmentToken
	s.cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: name, Address: fmt.Sprintf("127.0.0.1:%d", port)}, &tok, 201)
	dir := t.TempDir()
	if ok, err := agent.EnsureEnrolled(t.Context(), dir, pki.KindEdge, s.cp.url, tok.Token, tok.CAPin); err != nil || !ok {
		t.Fatalf("enroll: %v %v", ok, err)
	}
	return dir
}

func (s *ssoEnv) startEdge(t *testing.T, dir string, port int, change func(*edge.Config)) *secondEdge {
	t.Helper()
	cfg := remoteedge.Defaults(dir)
	cfg.Listen = edge.Listen{HTTPS: fmt.Sprintf("127.0.0.1:%d", port), TCPHost: "127.0.0.1"}
	cfg.TLS = edge.TLS{Mode: "internal"}
	cfg.Hostname = "localhost"
	cfg.GetCertificate = s.cp.srv.InternalCertificates()
	if change != nil {
		change(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e, err := remoteedge.Start(ctx, cfg, testLogger(t))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); e.Wait(); e.Close() }) }
	t.Cleanup(stop)
	return &secondEdge{Edge: e, dir: dir, addr: cfg.Listen.HTTPS, stop: stop}
}

func (s *ssoEnv) addEdge(t *testing.T, name string) *secondEdge {
	t.Helper()
	port := edgePort(t)
	return s.startEdge(t, s.enrollEdge(t, name, port), port, nil)
}

// startListed runs a connector that goes by what the control plane says.
func (s *ssoEnv) startListed(t *testing.T, name string, change func(*connector.Config)) (stop func()) {
	t.Helper()
	tok := s.cp.connectorToken("acme", "home", name)
	dir := t.TempDir()
	if _, err := agent.Enroll(t.Context(), s.cp.url, tok.Token, tok.CAPin, dir); err != nil {
		t.Fatal(err)
	}
	return s.runListed(t, dir, change)
}

func (s *ssoEnv) runListed(t *testing.T, dir string, change func(*connector.Config)) (stop func()) {
	t.Helper()
	cfg := connector.Config{StateDir: dir, QUICTimeout: 500 * time.Millisecond}
	if change != nil {
		change(&cfg)
	}
	c, err := connector.New(cfg, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return stop
}

func (s *ssoEnv) edges(t *testing.T) map[string]api.Edge {
	t.Helper()
	var list []api.Edge
	s.cp.mustCall("GET", "/v1/edges", nil, &list, 200)
	out := map[string]api.Edge{}
	for _, e := range list {
		out[e.Name] = e
	}
	return out
}

func has(e *edge.Edge, name string) func() bool {
	return func() bool { return e.Tunnels("acme", "home")[name] > 0 }
}

func TestSecondEdgeTakesOver(t *testing.T) {
	s := newEdgesEnv(t, nil)
	target := vaultApp(t)
	for _, n := range []string{"vault", "wiki"} {
		s.cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: n, Hostname: n + ".acme.test", Site: "home", Target: target}, nil, 201)
	}
	s.startListed(t, "c1", nil)
	eventually(t, "a tunnel to the first edge", has(s.cp.edge, "c1"))
	first := ssoBrowser(t, s.cp, s.idp, s.cp.edge.Addrs().HTTPS, true)
	s.opens(t, first, s.app("vault.acme.test")+"/")
	live := s.live(t, first, "vault.acme.test")

	e2 := s.addEdge(t, "ams2")
	if err := remoteedge.Health(t.Context(), e2.dir); err != nil {
		t.Fatalf("health: %v", err)
	}
	eventually(t, "a tunnel to the second edge", has(e2.Edge.Edge, "c1"))
	eventually(t, "both edges ready", func() bool {
		l := s.edges(t)
		b, a := l[api.BuiltinEdge], l["ams2"]
		return b.Connectors == 1 && a.Ready && a.Connectors == 1 && a.WaitingCount == 0
	})
	if n := s.cp.edge.Tunnels("acme", "home")["c1"]; n != 1 {
		t.Fatalf("%d tunnels to the first edge", n)
	}
	if !live() {
		t.Fatal("adding an edge broke an open connection on the first")
	}
	var conns []api.Connector
	s.cp.mustCall("GET", "/v1/orgs/acme/sites/home/connectors", nil, &conns, 200)
	if len(conns) != 1 || conns[0].Edges["ams2"] != 1 || conns[0].Edges[api.BuiltinEdge] != 1 {
		t.Fatalf("connector: %+v", conns)
	}

	// The first server goes away as a whole: edge, sign-in and API. Whoever
	// is signed in goes on at the second, whichever service they open.
	other := ssoBrowser(t, s.cp, s.idp, e2.addr, true)
	s.opens(t, other, s.app("vault.acme.test")+"/")
	s.opens(t, other, s.app("wiki.acme.test")+"/")
	s.cp.stop()
	for range 3 {
		s.opens(t, other, s.app("vault.acme.test")+"/")
		s.opens(t, other, s.app("wiki.acme.test")+"/")
	}

	// The second edge restarts meanwhile, and works from what it kept.
	e2.stop()
	port := 0
	_, _ = fmt.Sscanf(e2.addr, "127.0.0.1:%d", &port)
	e3 := s.startEdge(t, e2.dir, port, nil)
	eventually(t, "the connector is back", has(e3.Edge.Edge, "c1"))
	s.opens(t, other, s.app("vault.acme.test")+"/")
}

func TestConnectorFollowsTheListOfEdges(t *testing.T) {
	s := newEdgesEnv(t, nil)
	stopPinned := s.startListed(t, "pinned", func(c *connector.Config) {
		c.Edge, c.ServerName = s.cp.edge.Addrs().HTTPS, "localhost"
	})
	defer stopPinned()
	s.startListed(t, "c1", nil)
	eventually(t, "the first edge", has(s.cp.edge, "c1"))
	eventually(t, "the pinned one", has(s.cp.edge, "pinned"))

	e2 := s.addEdge(t, "ams2")
	eventually(t, "the second edge", has(e2.Edge.Edge, "c1"))
	eventually(t, "who is missing", func() bool {
		a := s.edges(t)["ams2"]
		return !a.Ready && a.WaitingCount == 1 && len(a.Waiting) == 1 && a.Waiting[0].Name == "pinned"
	})
	if has(e2.Edge.Edge, "pinned")() {
		t.Fatal("a connector with an edge in its config went elsewhere")
	}

	// The edge moves to another port: the connector follows.
	e2.stop()
	port := edgePort(t)
	s.cp.mustCall("PATCH", "/v1/edges/ams2", api.EdgeUpdate{Address: fmt.Sprintf("127.0.0.1:%d", port)}, nil, 204)
	moved := s.startEdge(t, e2.dir, port, nil)
	eventually(t, "the new address", has(moved.Edge.Edge, "c1"))

	// A removed edge loses its tunnel, and the first keeps the one it has.
	s.cp.mustCall("DELETE", "/v1/edges/ams2", nil, nil, 204)
	eventually(t, "the tunnel closes", func() bool { return !has(moved.Edge.Edge, "c1")() })
	if !has(s.cp.edge, "c1")() {
		t.Fatal("the first edge lost its tunnel too")
	}
	if ok, err := agent.EnsureEnrolled(t.Context(), moved.dir, pki.KindEdge, s.cp.url, "ste_used", s.cp.srv.CAPin()); ok || err == nil || !strings.Contains(err.Error(), "this edge was removed in the console") {
		t.Fatalf("a removed edge: %v %v", ok, err)
	}
}

func TestEdgeAddresses(t *testing.T) {
	s := newEdgesEnv(t, nil)
	port := edgePort(t)
	bad := func(name, address, want string) {
		t.Helper()
		var e api.Error
		if got := s.cp.call("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: name, Address: address}, &e); got != 400 || !strings.Contains(e.Error, want) {
			t.Errorf("%q: %d %q, want %q", address, got, e.Error, want)
		}
	}
	bad("two", "not an address", "public IP address")
	bad("two", "0.0.0.0", "not an address connectors can reach")
	bad("two", "203.0.113.7:99999", "port")
	bad("two", "nowhere.example.com", "no address in DNS")
	bad("two", "127.0.0.1", "leads to the edge built-in") // the port of edge_address
	bad("two", "localhost", "DNS name of its own")

	var tok api.EnrollmentToken
	s.cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "ssh", Type: "tcp", Access: "public", ListenPort: port, Site: "home", Target: "127.0.0.1:22"}, nil, 201)
	s.cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: "two", Address: "203.0.113.7"}, &tok, 201)
	if want := []string{fmt.Sprintf("%d/tcp", port)}; !slices.Equal(tok.Ports, want) {
		t.Errorf("ports %v, want %v", tok.Ports, want)
	}
	if _, err := agent.Enroll(t.Context(), s.cp.url, tok.Token, tok.CAPin, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	l := s.edges(t)
	if a := l["two"].Address; a != fmt.Sprintf("203.0.113.7:%d", s.port) {
		t.Errorf("address %q", a)
	}
	// Known by its own address from now on, whatever its name leads to.
	if a := l[api.BuiltinEdge].Address; a != fmt.Sprintf("127.0.0.1:%d", s.port) {
		t.Errorf("built-in address %q", a)
	}
	s.cp.mustCall("PATCH", "/v1/edges/built-in", api.EdgeUpdate{Address: "203.0.113.7"}, nil, 400)
	s.cp.mustCall("PATCH", "/v1/edges/nobody", api.EdgeUpdate{Address: "203.0.113.9"}, nil, 404)
	s.cp.mustCall("PATCH", "/v1/edges/built-in", api.EdgeUpdate{Address: "203.0.113.8"}, nil, 204)
	if a := s.edges(t)[api.BuiltinEdge].Address; a != fmt.Sprintf("203.0.113.8:%d", s.port) {
		t.Errorf("built-in address %q", a)
	}

	// After the last other edge is gone, the server may have moved.
	s.cp.mustCall("DELETE", "/v1/edges/two", nil, nil, 204)
	s.cp.dns.point("localhost", "203.0.113.20,203.0.113.21")
	s.cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: "three", Address: "203.0.113.20"}, nil, 201)
	if a := s.edges(t)[api.BuiltinEdge].Address; a != fmt.Sprintf("203.0.113.21:%d", s.port) {
		t.Errorf("built-in address after a move %q", a)
	}

	// Without an address it is an edge as before: listed, and not for
	// connectors.
	s.cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: "old"}, &tok, 201)
}

func TestEdgesDNS(t *testing.T) {
	cp := newCPFull(t, true, nil, func(c *controlplane.Config) {
		c.DefaultDomain, c.Hostnames = "st.test", []string{"api.st.test", "127.0.0.1", "localhost"}
		c.EdgeAddress = "edge.st.test:443"
		c.AuthURL, c.ConsoleURL = "https://auth.test", "https://console.st.test"
	})
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	s := &ssoEnv{cp: cp}
	dns := cp.dns
	dns.point("*.st.test", "203.0.113.1")
	dns.point("auth.test", "203.0.113.1")
	var tok api.EnrollmentToken
	s.cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: "two", Address: "203.0.113.2"}, &tok, 201)
	if _, err := agent.Enroll(t.Context(), s.cp.url, tok.Token, tok.CAPin, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	look := func() (d api.EdgesDNS) {
		s.cp.mustCall("GET", "/v1/edges/dns", nil, &d, 200)
		return d
	}
	state := func(d api.EdgesDNS) string {
		var out []string
		for _, e := range d.Edges {
			out = append(out, e.Name+"="+e.State)
		}
		return strings.Join(out, " ")
	}
	d := look()
	if !slices.Equal(d.Names, []string{"*.st.test", "auth.test"}) || state(d) != "built-in=in two=out" {
		t.Fatalf("before: %+v", d)
	}
	if d.API != "api.st.test" || d.APIAddress != "203.0.113.1" || d.APIExposed {
		t.Fatalf("api: %+v", d)
	}
	dns.point("*.st.test", "203.0.113.1,203.0.113.2")
	if d = look(); state(d) != "built-in=in two=partly" || !d.APIExposed {
		t.Fatalf("halfway: %+v", d)
	}
	dns.point("auth.test", "203.0.113.1,203.0.113.2")
	dns.point("api.st.test", "203.0.113.1")
	if d = look(); state(d) != "built-in=in two=in" || d.APIExposed {
		t.Fatalf("after: %+v", d)
	}
	// A customer's domain may lead to either.
	s.cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "acme.com"}, nil, 201)
	dns.point("*.acme.com", "203.0.113.2")
	var dd api.DomainDNS
	s.cp.mustCall("GET", "/v1/orgs/acme/domains/acme.com/dns", nil, &dd, 200)
	if dd.Wildcard.State != api.DNSOK {
		t.Fatalf("customer domain: %+v", dd)
	}
}

func TestSharedCertificateStorage(t *testing.T) {
	s := newEdgesEnv(t, nil)
	load := func(dir string) *agent.Agent {
		t.Helper()
		a, err := agent.Load(dir, testLogger(t))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	one, two := load(s.enrollEdge(t, "one", edgePort(t))), load(s.enrollEdge(t, "two", edgePort(t)))
	a, b := one.CertStorage(t.TempDir()), two.CertStorage(t.TempDir())
	ctx := t.Context()

	const key = "certificates/ca/app.acme.test/app.acme.test.key"
	if _, err := a.Load(ctx, key); !os.IsNotExist(err) {
		t.Fatalf("missing key: %v", err)
	}
	if err := a.Store(ctx, key, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if v, err := b.Load(ctx, key); err != nil || string(v) != "secret" {
		t.Fatalf("other edge: %q %v", v, err)
	}
	if l, err := b.List(ctx, "certificates", true); err != nil || !slices.Contains(l, key) {
		t.Fatalf("list: %v %v", l, err)
	}
	if i, err := b.Stat(ctx, key); err != nil || i.Size != 6 || !i.IsTerminal {
		t.Fatalf("stat: %+v %v", i, err)
	}

	// Only what belongs there, and only for edges.
	for _, k := range []string{"../securetunnel.db", "certificates/../../securetunnel.db", "/etc/passwd", `certificates\..\..\x`, "certificates//x", "certificates/a/", "locks/x", "admin-token", "", "C:/x", "certificates/a\x00b"} {
		if err := a.Store(ctx, k, []byte("x")); err == nil || !strings.Contains(err.Error(), "400") {
			t.Errorf("stored %q: %v", k, err)
		}
	}
	tok := s.cp.connectorToken("acme", "home", "c1")
	cdir := t.TempDir()
	if _, err := agent.Enroll(ctx, s.cp.url, tok.Token, tok.CAPin, cdir); err != nil {
		t.Fatal(err)
	}
	if _, err := load(cdir).CertStorage(t.TempDir()).Load(ctx, key); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a connector read a certificate: %v", err)
	}
	resp, err := s.cp.admin.Post(s.cp.url+agent.StoragePath, "application/json", bytes.NewReader([]byte(`{"op":"load","key":"`+key+`"}`)))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without a certificate: %v %v", resp, err)
	}
	resp.Body.Close()

	// One lock at a time, also with an edge that takes it twice.
	if err := a.Lock(ctx, "issue_cert_app"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []*agent.CertStorage{a, b} {
		short, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		if err := st.Lock(short, "issue_cert_app"); err == nil {
			t.Fatal("two hold the same lock")
		}
		cancel()
	}
	if err := a.Unlock(ctx, "issue_cert_app"); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := b.Lock(short, "issue_cert_app"); err != nil {
		t.Fatalf("after unlock: %v", err)
	}
	if err := b.Unlock(ctx, "issue_cert_app"); err != nil {
		t.Fatal(err)
	}

	// Without the control plane: what it has seen, and never "there is none".
	s.cp.stop()
	if v, err := b.Load(ctx, key); err != nil || string(v) != "secret" {
		t.Fatalf("from its copy: %q %v", v, err)
	}
	if _, err := b.Load(ctx, "certificates/ca/other/other.key"); err == nil || os.IsNotExist(err) {
		t.Fatalf("unknown while away: %v", err)
	}
}

func TestEdgesShareCertificates(t *testing.T) {
	ca := newFakeACME(t)
	var certs string
	s := newEdgesEnv(t, func(c *controlplane.Config) { certs = filepath.Join(c.DataDir, "certs") })
	_, target := origin(t)
	s.cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	acme := func(httpPort int) func(*edge.Config) {
		return func(c *edge.Config) {
			c.Listen.HTTP = fmt.Sprintf("127.0.0.1:%d", httpPort)
			c.TLS = edge.TLS{Mode: "acme", ACME: edge.ACME{CA: ca.directory(), Roots: ca.pool(), Storage: filepath.Join(c.StateDir, "certs")}}
			c.Hostname = "edge.test"
			c.GetCertificate = nil
		}
	}
	p1, p2, h1, h2 := edgePort(t), edgePort(t), edgePort(t), edgePort(t)
	// The authority asks the edge that did not request the certificate.
	ca.ask(fmt.Sprintf("127.0.0.1:%d", h2))
	d1, d2 := s.enrollEdge(t, "one", p1), s.enrollEdge(t, "two", p2)
	e1 := s.startEdge(t, d1, p1, acme(h1))
	e2 := s.startEdge(t, d2, p2, acme(h2))
	eventually2(t, 40*time.Second, "both have the certificates", func() bool {
		return e1.HasCertificate("app.acme.test") && e2.HasCertificate("app.acme.test") && e1.HasCertificate("edge.test") && e2.HasCertificate("edge.test")
	})
	if n := ca.issued("app.acme.test"); n != 1 {
		t.Errorf("%d certificates requested for one name, want 1", n)
	}
	if ca.answered() == 0 {
		t.Error("the second edge answered nothing")
	}
	if found, _ := filepath.Glob(filepath.Join(certs, "certificates", "*", "app.acme.test", "*.key")); len(found) != 1 {
		t.Errorf("not in the shared storage: %v", found)
	}
	eventually(t, "the edges report them", func() bool {
		n := s.edges(t)["two"].NoCertificates
		return n != nil && !slices.Contains(*n, "app.acme.test")
	})

	// With the control plane away, an edge starts with what it kept.
	before := ca.total()
	e2.stop()
	s.cp.stop()
	e2 = s.startEdge(t, d2, p2, acme(h2))
	eventually(t, "certificates from the copy", func() bool { return e2.HasCertificate("app.acme.test") && e2.HasCertificate("edge.test") })
	if ca.total() != before {
		t.Error("requested certificates again")
	}
}

// An edge from before certificates were shared hands over those it has.
func TestEdgeSharesWhatItHad(t *testing.T) {
	s := newEdgesEnv(t, nil)
	dir := s.enrollEdge(t, "one", edgePort(t))
	a, err := agent.Load(dir, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	own := t.TempDir()
	p := filepath.Join(own, "certificates", "ca", "app.acme.test")
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "app.acme.test.crt"), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.CertStorage(own).Share(t.Context()); err != nil {
		t.Fatal(err)
	}
	if v, err := a.CertStorage(t.TempDir()).Load(t.Context(), "certificates/ca/app.acme.test/app.acme.test.crt"); err != nil || string(v) != "cert" {
		t.Fatalf("shared: %q %v", v, err)
	}
}

func TestAlertWhenAConnectorMissesAnEdge(t *testing.T) {
	s := newEdgesEnv(t, func(c *controlplane.Config) {
		c.Alerts = controlplane.AlertConfig{OfflineAfter: offlineAfter, CheckInterval: time.Hour, SecretWarningDays: 30}
		c.MaxPollWait = 200 * time.Millisecond
	})
	s.startListed(t, "c1", nil)
	eventually(t, "the first edge", has(s.cp.edge, "c1"))
	port, wrong := edgePort(t), edgePort(t)
	dir := s.enrollEdge(t, "ams2", wrong) // nothing listens there
	s.startEdge(t, dir, port, nil)
	about := func() string {
		s.cp.checkAlerts()
		for _, a := range s.cp.openAlerts("/v1/orgs/acme/alerts") {
			if a.Kind == api.AlertConnectorNoTunnel {
				return a.Detail
			}
		}
		return ""
	}
	eventually(t, "an alert that names the edge", func() bool { return strings.Contains(about(), "the edge ams2") })
	s.cp.mustCall("PATCH", "/v1/edges/ams2", api.EdgeUpdate{Address: fmt.Sprintf("127.0.0.1:%d", port)}, nil, 204)
	eventually(t, "the alert resolves", func() bool { return about() == "" })
}

// Connectors before v0.1.19 read an allowlist without knowing of edges.
func TestOldConnectorsReadTheNewAllowlist(t *testing.T) {
	b, err := json.Marshal(api.Allowlist{Version: 3, Org: "acme", Site: "home", Targets: []string{"a:1"}, Edges: []api.ConnectorEdge{{Name: "x", Address: "y:1"}}})
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Version   int64 `json:"version"`
		Org, Site string
		Targets   []string `json:"targets"`
	}
	if err := json.Unmarshal(b, &old); err != nil || old.Version != 3 || len(old.Targets) != 1 {
		t.Fatalf("%+v %v", old, err)
	}
	if b, _ = json.Marshal(api.Allowlist{}); strings.Contains(string(b), "edges") {
		t.Fatal("one edge must look like before")
	}
}

func eventually2(t *testing.T, wait time.Duration, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// edgePort is free for TCP and for UDP: tunnels use both, and so do some tests.
func edgePort(t *testing.T) int {
	t.Helper()
	// Windows hands out ports of one kind in a row, and may have set aside a
	// range of the other.
	for range 200 {
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+rand.IntN(25000))
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			continue
		}
		l, err := net.Listen("tcp", addr)
		c.Close()
		if err == nil {
			l.Close()
			return l.Addr().(*net.TCPAddr).Port
		}
	}
	t.Fatal("no free port")
	return 0
}

// Until an edge has its config it cannot say that a service does not exist.
func TestEdgeWithoutAConfigSaysItIsStarting(t *testing.T) {
	s := newEdgesEnv(t, nil)
	port := edgePort(t)
	dir := s.enrollEdge(t, "ams2", port)
	s.cp.stop()
	e := s.startEdge(t, dir, port, nil)
	if c, body := status(s.cp.browser(e.Edge.Edge), "https://localhost/"); c != 503 || !strings.Contains(body, "starting") {
		t.Fatalf("%d %s", c, body)
	}
}
