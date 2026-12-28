package e2e

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// udpRelay is a network between connectors and the edge that can be slow,
// or lose everything without telling either side.
type udpRelay struct {
	addr  string
	dead  atomic.Bool // also for what is under way
	delay time.Duration
}

func newUDPRelay(t *testing.T, to string, delay time.Duration) *udpRelay {
	t.Helper()
	in, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edge, err := net.ResolveUDPAddr("udp", to)
	if err != nil {
		t.Fatal(err)
	}
	r := &udpRelay{addr: in.LocalAddr().String(), delay: delay}
	send := func(b []byte, f func([]byte)) {
		if r.dead.Load() {
			return
		}
		b = append([]byte(nil), b...)
		time.AfterFunc(delay, func() {
			if !r.dead.Load() {
				f(b)
			}
		})
	}
	var mu sync.Mutex
	outs := map[string]*net.UDPConn{}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := in.ReadFrom(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && !ne.Timeout() && t.Context().Err() == nil {
					continue // Windows reports a closed peer here
				}
				return
			}
			mu.Lock()
			out := outs[from.String()]
			if out == nil {
				if out, err = net.DialUDP("udp", nil, edge); err != nil {
					mu.Unlock()
					return
				}
				outs[from.String()] = out
				go func() {
					buf := make([]byte, 65535)
					for {
						n, err := out.Read(buf)
						if err != nil {
							return
						}
						send(buf[:n], func(b []byte) { _, _ = in.WriteTo(b, from) })
					}
				}()
			}
			mu.Unlock()
			send(buf[:n], func(b []byte) { _, _ = out.Write(b) })
		}
	}()
	t.Cleanup(func() {
		in.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, o := range outs {
			o.Close()
		}
	})
	return r
}

func send(c *http.Client, method, url string) (int, time.Duration, error) {
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("x")
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, time.Since(start), err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, time.Since(start), nil
}

func routesTo(target, scheme string, n int) []edge.Route {
	var rs []edge.Route
	for i := range n {
		rs = append(rs, edge.Route{Name: fmt.Sprint("a", i), Hostname: fmt.Sprintf("a%d.test", i), Site: "home", Target: target, Scheme: scheme, InsecureSkipVerify: scheme == "https"})
	}
	return rs
}

// Apps close connections they have not used for a while. A form sent at
// that very moment must arrive all the same.
func TestAppClosesIdleConnections(t *testing.T) {
	const idle = 1500 * time.Millisecond
	for _, scheme := range []string{"http", "https"} {
		for _, transport := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
			t.Run(scheme+" over "+transport, func(t *testing.T) {
				t.Parallel()
				app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
				}))
				app.Config.IdleTimeout = idle
				app.EnableHTTP2 = true
				if scheme == "https" {
					app.StartTLS()
				} else {
					app.Start()
				}
				defer app.Close()
				target := app.Listener.Addr().String()
				v := newEnv(t, routesTo(target, scheme, 20), true)
				relay := newUDPRelay(t, v.edge.Addrs().QUIC, 15*time.Millisecond)
				v.startConnector(connOpts{site: "home", name: "c1", transport: transport, allow: []string{target}, quicAddr: relay.addr}, true)
				var wg sync.WaitGroup
				for i := range 20 {
					wg.Go(func() {
						c, method := v.client(false), []string{"GET", "POST"}[i%2]
						for range 5 {
							if code, _, err := send(c, method, fmt.Sprintf("https://a%d.test/", i)); code != 200 {
								t.Errorf("%s: %d %v", method, code, err)
							}
							// The app's close reaches the edge a little after idle.
							time.Sleep(idle - 5*time.Millisecond + time.Duration(rand.IntN(30))*time.Millisecond)
						}
					})
				}
				wg.Wait()
			})
		}
	}
}

// One connector of a site that may not reach a service does not spoil it
// for the others.
func TestConnectorThatRefusesIsPassedOver(t *testing.T) {
	_, target := origin(t)
	v := newEnv(t, routesTo(target, "http", 8), true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{"127.0.0.1:1"}}, true)
	v.startConnector(connOpts{site: "home", name: "c2", allow: []string{target}}, true)
	for i := range 8 {
		if code, d, err := send(v.client(false), "GET", fmt.Sprintf("https://a%d.test/", i)); code != 200 || d > time.Second {
			t.Errorf("request %d: %d after %s, %v", i, code, d, err)
		}
	}
}

// A machine that loses power or its network says no goodbye. When its
// connector comes back, requests use the new tunnel at once and the dead
// one goes.
func TestDeadTunnelIsReplaced(t *testing.T) {
	_, target := origin(t)
	v := newEnv(t, routesTo(target, "http", 8), true)
	relay := newUDPRelay(t, v.edge.Addrs().QUIC, 0)
	o := connOpts{site: "home", name: "c1", transport: "quic", allow: []string{target}, quicAddr: relay.addr}
	v.startConnector(o, true)
	c := v.client(false)
	if code, _, err := send(c, "GET", "https://a0.test/"); code != 200 {
		t.Fatalf("before: %d %v", code, err)
	}
	relay.dead.Store(true)
	o.quicAddr = ""
	v.startConnector(o, false)
	eventually(t, "the connector is back", func() bool { return len(v.edge.Connectors(pki.DefaultOrg, "home")) == 2 })
	for i := 1; i < 8; i++ {
		if code, d, err := send(v.client(false), "GET", fmt.Sprintf("https://a%d.test/", i)); code != 200 || d > time.Second {
			t.Errorf("request %d: %d after %s, %v", i, code, d, err)
		}
	}
	// This one still has a connection through the dead tunnel.
	if code, d, err := send(c, "GET", "https://a0.test/"); code != 200 || d > 8*time.Second {
		t.Errorf("on the dead tunnel: %d after %s, %v", code, d, err)
	}
	if n := len(v.edge.Connectors(pki.DefaultOrg, "home")); n != 1 {
		t.Errorf("%d tunnels left, want 1", n)
	}
}

// A request that arrives while the only tunnel is being set up again waits
// for it instead of failing.
func TestRequestWaitsForTheTunnelToReturn(t *testing.T) {
	cp := newCP(t, true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	_, target := origin(t)
	add := func(name string) {
		cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: name, Hostname: name + ".acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	}
	add("app")
	_, stop := cp.enrollConnector("acme", "home", "c1", cp.edge)
	b := cp.browser(cp.edge)
	eventually(t, "online", func() bool { c, _, _ := send(b, "GET", "https://app.acme.test/"); return c == 200 })
	stop()
	eventually(t, "offline", func() bool { return len(cp.edge.Connectors("acme", "home")) == 0 })
	time.AfterFunc(time.Second, func() { cp.restartConnector("acme", "home", "c1", cp.edge) })
	if code, d, err := send(b, "GET", "https://app.acme.test/"); code != 200 {
		t.Errorf("while the tunnel was away: %d after %s, %v", code, d, err)
	}
	if n := len(cp.edge.Connectors("acme", "home")); n != 1 {
		t.Errorf("%d tunnels, want 1", n)
	}
	// A service may be opened the moment it exists: the edge knows it a
	// little before the connector does. Changed targets are the same.
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	target = strings.TrimPrefix(other.URL, "http://")
	for i := range 5 {
		name := fmt.Sprint("new", i)
		add(name)
		eventually(t, name+" on the edge", func() bool {
			c, _, _ := send(b, "GET", "https://"+name+".acme.test/")
			if c != 200 && c != 404 { // 404 until the edge knows it
				t.Fatalf("%s right after it was added: %d", name, c)
			}
			return c == 200
		})
	}
}
