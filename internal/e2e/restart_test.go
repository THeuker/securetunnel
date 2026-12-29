package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// busyRoute is a0.test and a1.test without a rate limit. Visitors of a1.test
// share connections.
func busyRoute(target string) []edge.Route {
	rs := routesTo(target, "http", 2)
	rs[0].RateLimit, rs[1].RateLimit = -1, -1
	rs[1].ShareConnections = true
	return rs
}

// slowApp answers at once, except /slow after a second, /drip in pieces over
// 1.5 seconds, /events without end, and an upgrade, which it echoes.
func slowApp(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") != "":
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
			_ = rw.Flush()
			_, _ = io.Copy(conn, rw)
			return
		case r.URL.Path == "/slow":
			time.Sleep(time.Second)
		case r.URL.Path == "/drip":
			for range 15 {
				fmt.Fprint(w, "x")
				_ = http.NewResponseController(w).Flush()
				time.Sleep(100 * time.Millisecond)
			}
			return
		case r.URL.Path == "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return strings.TrimPrefix(srv.URL, "http://")
}

func getText(c *http.Client, url string) (string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return fmt.Sprint(resp.StatusCode, " ", string(b)), err
}

// echo opens a WebSocket-like connection and returns a function that sends a
// line and expects it back.
func (v *env) echo(host string) func() error {
	v.t.Helper()
	conn, err := tls.Dial("tcp", v.edge.Addrs().HTTPS, &tls.Config{RootCAs: v.pool, ServerName: host, NextProtos: []string{"http/1.1"}})
	if err != nil {
		v.t.Fatal(err)
	}
	v.t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "GET /socket HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n", host)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		v.t.Fatalf("upgrade: %v %v", resp, err)
	}
	return func() error {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "ping\n"); err != nil {
			return err
		}
		s, err := br.ReadString('\n')
		if err == nil && s != "ping\n" {
			err = fmt.Errorf("got %q", s)
		}
		return err
	}
}

// runConnector starts a connector that the test can stop.
func (v *env) runConnector(name, transport, target, quicAddr string, quicRetry time.Duration) (stop func()) {
	v.t.Helper()
	crt, key, err := v.ca.IssueConnector(pki.DefaultOrg, "home", name, time.Hour)
	if err != nil {
		v.t.Fatal(err)
	}
	if err := pki.WritePair(v.dir, name, crt, key); err != nil {
		v.t.Fatal(err)
	}
	c, err := connector.New(connector.Config{
		Edge: v.edge.Addrs().HTTPS, EdgeQUIC: quicAddr, ServerName: "localhost", CAFile: filepath.Join(v.dir, "ca.crt"),
		CertFile: filepath.Join(v.dir, name+".crt"), KeyFile: filepath.Join(v.dir, name+".key"),
		Transport: transport, QUICTimeout: 500 * time.Millisecond, QUICRetry: quicRetry, Connections: 1, Allow: []string{target},
	}, testLogger(v.t))
	if err != nil {
		v.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	v.t.Cleanup(stop)
	eventually(v.t, name+" online", func() bool { return v.edge.Tunnels(pki.DefaultOrg, "home")[name] > 0 })
	return stop
}

// load sends requests from n visitors until stopped, and reports how many
// were sent and which failed.
func (v *env) load(n int) (stop func() (int64, []string)) {
	var sent atomic.Int64
	var mu sync.Mutex
	var bad []string
	quit := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			c := v.client(i%2 == 0)
			for {
				select {
				case <-quit:
					return
				default:
				}
				method := []string{"GET", "POST"}[i%2]
				if code, d, err := send(c, method, fmt.Sprintf("https://a%d.test/", i/2%2)); code != 200 {
					mu.Lock()
					bad = append(bad, fmt.Sprintf("%s: %d after %s, %v", method, code, d, err))
					mu.Unlock()
				}
				sent.Add(1)
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
	return func() (int64, []string) { close(quit); wg.Wait(); return sent.Load(), bad }
}

// An edge that stops finishes the requests it has, and does not wait for
// connections that never end.
func TestEdgeStopFinishesRequests(t *testing.T) {
	for _, transport := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			target := slowApp(t)
			v := newEnv(t, busyRoute(target), true)
			v.runConnector("c1", transport, target, v.edge.Addrs().QUIC, 0)
			ping := v.echo("a0.test")
			if err := ping(); err != nil {
				t.Fatal(err)
			}
			events, err := v.client(false).Get("https://a0.test/events")
			if err != nil {
				t.Fatal(err)
			}
			defer events.Body.Close()
			var wg sync.WaitGroup
			for i, want := range map[int]string{0: "200 ok", 1: "200 ok", 2: "200 " + strings.Repeat("x", 15), 3: "200 " + strings.Repeat("x", 15)} {
				c, path := v.client(i%2 == 0), []string{"/slow", "/drip"}[i/2]
				wg.Go(func() {
					if got, err := getText(c, "https://a0.test"+path); got != want || err != nil {
						t.Errorf("%s: %q, %v", path, got, err)
					}
				})
			}
			time.Sleep(300 * time.Millisecond)
			start := time.Now()
			drained := make(chan struct{})
			go func() { v.edge.Drain(); v.edge.Close(); close(drained) }()
			time.Sleep(200 * time.Millisecond)
			if c, err := net.DialTimeout("tcp", v.edge.Addrs().HTTPS, 300*time.Millisecond); err == nil {
				c.Close()
				t.Error("a stopping edge still takes visitors")
			}
			wg.Wait()
			<-drained
			if d := time.Since(start); d > 3500*time.Millisecond {
				t.Errorf("the edge took %s to stop", d)
			}
		})
	}
}

// Nothing to finish means no waiting.
func TestIdleEdgeStopsAtOnce(t *testing.T) {
	target := slowApp(t)
	v := newEnv(t, busyRoute(target), true)
	v.runConnector("c1", tunnel.TransportQUIC, target, v.edge.Addrs().QUIC, 0)
	c := v.client(true)
	if got, err := getText(c, "https://a0.test/"); got != "200 ok" {
		t.Fatal(got, err)
	}
	start := time.Now()
	v.edge.Drain()
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("took %s", d)
	}
}

// With a second connector, updating the first one is not noticed.
func TestConnectorStopsWithoutLosingRequests(t *testing.T) {
	for _, transport := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			target := slowApp(t)
			v := newEnv(t, busyRoute(target), true)
			stop := v.runConnector("c1", transport, target, v.edge.Addrs().QUIC, 0)
			slow := make(chan error, 8)
			for range cap(slow) {
				go func() {
					got, err := getText(v.client(false), "https://a0.test/slow")
					if err == nil && got != "200 ok" {
						err = fmt.Errorf("got %q", got)
					}
					slow <- err
				}()
			}
			time.Sleep(200 * time.Millisecond)
			v.runConnector("c2", transport, target, v.edge.Addrs().QUIC, 0)
			end := v.load(20)
			time.Sleep(300 * time.Millisecond)
			start := time.Now()
			stop()
			if d := time.Since(start); d > 3500*time.Millisecond {
				t.Errorf("the connector took %s to stop", d)
			}
			time.Sleep(300 * time.Millisecond)
			sent, bad := end()
			for range cap(slow) {
				if err := <-slow; err != nil {
					t.Errorf("slow request: %v", err)
				}
			}
			if len(bad) > 0 {
				t.Errorf("%d of %d requests failed, such as %s", len(bad), sent, bad[0])
			}
		})
	}
}

// A connector that had to use TCP goes back to QUIC by itself. Requests do
// not notice, and an open WebSocket stays open.
func TestConnectorReturnsToQUIC(t *testing.T) {
	target := slowApp(t)
	v := newEnv(t, busyRoute(target), true)
	relay := newUDPRelay(t, v.edge.Addrs().QUIC, 0)
	relay.dead.Store(true)
	v.runConnector("c1", "auto", target, relay.addr, 300*time.Millisecond)
	over := func() string {
		var s []string
		for _, c := range v.edge.Connectors(pki.DefaultOrg, "home") {
			if !c.Replaced {
				s = append(s, c.Transport)
			}
		}
		return strings.Join(s, " ")
	}
	if got := over(); got != "tcp" {
		t.Fatalf("started over %s", got)
	}
	ping := v.echo("a0.test")
	end := v.load(20)
	time.Sleep(time.Second)
	relay.dead.Store(false)
	eventually(t, "back on QUIC", func() bool { return over() == "quic" })
	time.Sleep(2 * time.Second)
	if err := ping(); err != nil {
		t.Errorf("the WebSocket broke: %v", err)
	}
	if n := v.edge.Tunnels(pki.DefaultOrg, "home")["c1"]; n != 1 {
		t.Errorf("counts %d tunnels, want 1", n)
	}
	if sent, bad := end(); len(bad) > 0 {
		t.Errorf("%d of %d requests failed, such as %s", len(bad), sent, bad[0])
	}
}

// When QUIC stops working again, the connector goes back to TCP. It takes up
// to 30 seconds to notice that nothing arrives anymore.
func TestQUICThatDoesNotLast(t *testing.T) {
	t.Parallel()
	target := slowApp(t)
	v := newEnv(t, busyRoute(target), true)
	relay := newUDPRelay(t, v.edge.Addrs().QUIC, 0)
	relay.dead.Store(true)
	v.runConnector("c1", "auto", target, relay.addr, 300*time.Millisecond)
	relay.dead.Store(false)
	over := func(transport string) func() bool {
		return func() bool {
			l := v.edge.Connectors(pki.DefaultOrg, "home")
			return len(l) == 1 && l[0].Transport == transport
		}
	}
	eventually(t, "on QUIC", over("quic"))
	relay.dead.Store(true)
	back := over("tcp")
	for deadline := time.Now().Add(45 * time.Second); !back(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not back on TCP")
		}
	}
	if got, err := getText(v.client(false), "https://a0.test/"); got != "200 ok" {
		t.Errorf("back on TCP: %q, %v", got, err)
	}
	if n := v.edge.Tunnels(pki.DefaultOrg, "home")["c1"]; n != 1 {
		t.Errorf("counts %d tunnels, want 1", n)
	}
}

// A connector on TCP that stops is offline at once.
func TestStoppedConnectorIsOffline(t *testing.T) {
	target := slowApp(t)
	v := newEnv(t, busyRoute(target), true)
	stop := v.runConnector("c1", tunnel.TransportTCP, target, "", 0)
	stop()
	start := time.Now()
	eventually(t, "offline", func() bool { return len(v.edge.Connectors(pki.DefaultOrg, "home")) == 0 })
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
}

// The old TCP tunnel goes once nothing is open on it.
func TestReplacedTunnelCloses(t *testing.T) {
	target := slowApp(t)
	v := newEnv(t, busyRoute(target), true)
	relay := newUDPRelay(t, v.edge.Addrs().QUIC, 0)
	relay.dead.Store(true)
	v.runConnector("c1", "auto", target, relay.addr, 300*time.Millisecond)
	c := v.client(true) // keeps a connection to the app through the old tunnel
	if got, err := getText(c, "https://a0.test/"); got != "200 ok" {
		t.Fatal(got, err)
	}
	relay.dead.Store(false)
	eventually(t, "only the QUIC tunnel is left", func() bool {
		l := v.edge.Connectors(pki.DefaultOrg, "home")
		return len(l) == 1 && l[0].Transport == tunnel.TransportQUIC
	})
	if got, err := getText(c, "https://a0.test/"); got != "200 ok" {
		t.Errorf("after the switch: %q, %v", got, err)
	}
}

// Services return with an edge that restarts, also if it was away for longer
// than a few tries take.
func TestConnectorIsBackSoonAfterAnEdgeRestart(t *testing.T) {
	target := slowApp(t)
	v := newEnv(t, busyRoute(target), true)
	v.runConnector("c1", "auto", target, v.edge.Addrs().QUIC, 0)
	time.Sleep(3500 * time.Millisecond) // a tunnel that worked
	a := v.edge.Addrs()
	v.edge.Drain()
	v.edge.Close()
	time.Sleep(8 * time.Second)
	e, err := edge.New(edge.Config{
		Listen:      edge.Listen{HTTPS: a.HTTPS, QUIC: a.QUIC},
		TLS:         edge.TLS{Mode: "files", CertFile: filepath.Join(v.dir, "server.crt"), KeyFile: filepath.Join(v.dir, "server.key")},
		ConnectorCA: filepath.Join(v.dir, "ca.crt"),
		Routes:      busyRoute(target),
	}, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	start := time.Now()
	eventually(t, "back online", func() bool { return e.Tunnels(pki.DefaultOrg, "home")["c1"] == 1 })
	if d := time.Since(start); d > 3500*time.Millisecond {
		t.Errorf("the connector took %s to return", d)
	}
}
