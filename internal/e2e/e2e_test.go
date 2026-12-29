// Package e2e runs a real edge and real connectors in one process and drives
// traffic through them over loopback.
package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

type env struct {
	t    *testing.T
	dir  string
	ca   *pki.CA
	pool *x509.CertPool
	edge *edge.Edge
}

func testLogger(t *testing.T) *slog.Logger {
	if os.Getenv("ST_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newEnv starts an edge on loopback with a development CA. quic selects
// whether the edge listens for QUIC tunnels.
func newEnv(t *testing.T, routes []edge.Route, quic bool) *env {
	t.Helper()
	dir := t.TempDir()
	ca, err := pki.NewCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	hosts := []string{"localhost", "127.0.0.1"}
	for _, r := range routes {
		if r.Hostname != "" {
			hosts = append(hosts, r.Hostname)
		}
	}
	crt, key, err := ca.IssueServer(hosts, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.WritePair(dir, "server", crt, key); err != nil {
		t.Fatal(err)
	}
	cfg := edge.Config{
		Listen:      edge.Listen{HTTPS: "127.0.0.1:0"},
		TLS:         edge.TLS{Mode: "files", CertFile: filepath.Join(dir, "server.crt"), KeyFile: filepath.Join(dir, "server.key")},
		ConnectorCA: filepath.Join(dir, "ca.crt"),
		Routes:      routes,
	}
	if !quic {
		cfg.Listen.QUIC = "off"
	}
	// QUIC gets its own random port. A real edge uses the same port number
	// for TCP and UDP, but on Windows the matching UDP port of a random TCP
	// port is often in a reserved range (Hyper-V, WinNAT).
	if quic {
		cfg.Listen.QUIC = "127.0.0.1:0"
	}
	e, err := edge.New(cfg, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); e.Close() })
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)
	return &env{t: t, dir: dir, ca: ca, pool: pool, edge: e}
}

type connOpts struct {
	site, name, transport string
	allow                 []string
	ca                    *pki.CA // signs the connector cert; defaults to the edge's CA
	quicAddr              string  // where to reach the edge over QUIC; defaults to its own address
	connections           int     // defaults to 1
	goneAfter             time.Duration
}

// startConnector runs a connector and returns once the edge reports it online
// (unless wantOnline is false).
func (v *env) startConnector(o connOpts, wantOnline bool) {
	v.t.Helper()
	signer := o.ca
	if signer == nil {
		signer = v.ca
	}
	crt, key, err := signer.IssueConnector(pki.DefaultOrg, o.site, o.name, time.Hour)
	if err != nil {
		v.t.Fatal(err)
	}
	base := "conn-" + o.name
	if err := pki.WritePair(v.dir, base, crt, key); err != nil {
		v.t.Fatal(err)
	}
	cfg := connector.Config{
		Edge:        v.edge.Addrs().HTTPS,
		EdgeQUIC:    v.edge.Addrs().QUIC,
		ServerName:  "localhost",
		CAFile:      filepath.Join(v.dir, "ca.crt"),
		CertFile:    filepath.Join(v.dir, base+".crt"),
		KeyFile:     filepath.Join(v.dir, base+".key"),
		Transport:   o.transport,
		QUICTimeout: 500 * time.Millisecond,
		Connections: max(o.connections, 1),
		Allow:       o.allow,
		GoneAfter:   o.goneAfter,
	}
	if o.quicAddr != "" {
		cfg.EdgeQUIC = o.quicAddr
	}
	c, err := connector.New(cfg, testLogger(v.t))
	if err != nil {
		v.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	v.t.Cleanup(func() { cancel(); <-done })
	if !wantOnline {
		return
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, ci := range v.edge.Connectors(pki.DefaultOrg, o.site) {
			if ci.Name == o.name {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	v.t.Fatalf("connector %s/%s did not come online", o.site, o.name)
}

// client returns an HTTPS client that sends every request to the edge.
func (v *env) client(h2 bool) *http.Client {
	addr := v.edge.Addrs().HTTPS
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: v.pool},
		ForceAttemptHTTP2: h2,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func get(t *testing.T, c *http.Client, url string) (int, string, *http.Response) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp
}

func origin(t *testing.T) (*httptest.Server, string) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello host=%s xff=%s xst=%q", r.Host, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-St-User"))
	}))
	t.Cleanup(srv.Close)
	return srv, strings.TrimPrefix(srv.URL, "http://")
}

func TestHTTPOverEachTransport(t *testing.T) {
	for _, transport := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		t.Run(transport, func(t *testing.T) {
			_, target := origin(t)
			v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: target}}, true)
			v.startConnector(connOpts{site: "home", name: "c1", transport: transport, allow: []string{target}}, true)

			if got := v.edge.Connectors(pki.DefaultOrg, "home")[0].Transport; got != transport {
				t.Fatalf("tunnel transport = %s, want %s", got, transport)
			}
			for _, h2 := range []bool{false, true} {
				code, body, resp := get(t, v.client(h2), "https://app.test/")
				if code != 200 || !strings.HasPrefix(body, "hello host=app.test xff=127.0.0.1") {
					t.Fatalf("h2=%v: got %d %q", h2, code, body)
				}
				if h2 && resp.ProtoMajor != 2 {
					t.Fatalf("expected HTTP/2 to the edge, got %s", resp.Proto)
				}
			}
		})
	}
}

func TestSpoofedIdentityHeaderIsStripped(t *testing.T) {
	_, target := origin(t)
	v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: target}}, true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{target}}, true)
	req, _ := http.NewRequest("GET", "https://app.test/", nil)
	req.Header.Set("X-St-User", "admin@example.com")
	resp, err := v.client(false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), `xst=""`) {
		t.Fatalf("X-St-User reached the origin: %q", b)
	}
}

func TestAutoFallsBackToTCPWhenQUICIsBlocked(t *testing.T) {
	_, target := origin(t)
	v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: target}}, false)
	v.startConnector(connOpts{site: "home", name: "c1", transport: "auto", allow: []string{target}}, true)
	if got := v.edge.Connectors(pki.DefaultOrg, "home")[0].Transport; got != tunnel.TransportTCP {
		t.Fatalf("transport = %s, want tcp", got)
	}
	if code, _, _ := get(t, v.client(false), "https://app.test/"); code != 200 {
		t.Fatalf("status %d", code)
	}
}

func TestHTTPSUpstreamInsideTunnel(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "secure origin tls=%v", r.TLS != nil)
	}))
	t.Cleanup(srv.Close)
	target := strings.TrimPrefix(srv.URL, "https://")
	v := newEnv(t, []edge.Route{{Name: "nas", Hostname: "nas.test", Site: "home", Target: target, Scheme: "https", InsecureSkipVerify: true}}, true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{target}}, true)
	if code, body, _ := get(t, v.client(false), "https://nas.test/"); code != 200 || body != "secure origin tls=true" {
		t.Fatalf("got %d %q", code, body)
	}
}

func TestWebSocketStyleUpgrade(t *testing.T) {
	// The origin accepts an Upgrade, then echoes bytes on the raw connection.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "echo" {
			http.Error(w, "upgrade required", 426)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		rw.Flush()
		io.Copy(conn, rw)
	}))
	t.Cleanup(srv.Close)
	target := strings.TrimPrefix(srv.URL, "http://")
	v := newEnv(t, []edge.Route{{Name: "ws", Hostname: "ws.test", Site: "home", Target: target}}, true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{target}}, true)

	conn, err := tls.Dial("tcp", v.edge.Addrs().HTTPS, &tls.Config{RootCAs: v.pool, ServerName: "ws.test", NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprint(conn, "GET /socket HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	for _, msg := range []string{"ping\n", "second message\n"} {
		fmt.Fprint(conn, msg)
		line, err := br.ReadString('\n')
		if err != nil || line != msg {
			t.Fatalf("echo got %q, %v", line, err)
		}
	}
}

func TestTCPRoute(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	target := ln.Addr().String()
	v := newEnv(t, []edge.Route{{Name: "echo", Type: "tcp", Listen: "127.0.0.1:0", Site: "home", Target: target}}, true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{target}}, true)

	c, err := net.Dial("tcp", v.edge.Addrs().TCP["echo"])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	payload := strings.Repeat("0123456789", 50_000) // 500 kB, many frames
	go fmt.Fprint(c, payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatal("echoed payload differs")
	}
}

func TestConnectorRefusesTargetNotOnAllowlist(t *testing.T) {
	_, target := origin(t)
	v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: target}}, true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{"127.0.0.1:1"}}, true)
	if code, _, _ := get(t, v.client(false), "https://app.test/"); code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", code)
	}
}

func TestNoConnectorGives503AndUnknownHost404(t *testing.T) {
	v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: "127.0.0.1:1"}}, true)
	if code, _, _ := get(t, v.client(false), "https://app.test/"); code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", code)
	}
	if code, _, _ := get(t, v.client(false), "https://localhost/"); code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", code)
	}
}

func TestConnectorFromForeignCAIsRejected(t *testing.T) {
	v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: "127.0.0.1:1"}}, true)
	rogue, err := pki.NewCA("rogue CA")
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		v.startConnector(connOpts{site: "home", name: "rogue-" + tr, transport: tr, allow: []string{"127.0.0.1:1"}, ca: rogue}, false)
	}
	time.Sleep(1500 * time.Millisecond)
	if n := len(v.edge.Connectors(pki.DefaultOrg, "home")); n != 0 {
		t.Fatalf("%d rogue connectors registered", n)
	}
}

func TestFailoverBetweenConnectors(t *testing.T) {
	_, target := origin(t)
	v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: target}}, true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{target}}, true)
	v.startConnector(connOpts{site: "home", name: "c2", allow: []string{target}}, true)
	if n := len(v.edge.Connectors(pki.DefaultOrg, "home")); n != 2 {
		t.Fatalf("%d tunnels, want 2", n)
	}
	c := v.client(false)
	for range 6 {
		if code, _, _ := get(t, c, "https://app.test/"); code != 200 {
			t.Fatalf("status %d", code)
		}
	}
}
