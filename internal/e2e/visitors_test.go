package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

// connApp is an app that remembers who signed in on a connection: whoever
// asks first on one is who every later request on it is from.
type connApp struct {
	*httptest.Server
	target      string
	open, total atomic.Int64
}

func newConnApp(t testing.TB, scheme string, h2 bool) *connApp {
	type who struct {
		mu   sync.Mutex
		name string
	}
	type key struct{}
	a := &connApp{}
	a.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stream": // stays open, as live updates do
			w.WriteHeader(200)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		case "/file":
			_, _ = w.Write(make([]byte, 8<<10))
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		c := r.Context().Value(key{}).(*who)
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.name == "" {
			c.name = r.Header.Get("X-Me")
		}
		_, _ = io.WriteString(w, c.name)
	}))
	a.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context { return context.WithValue(ctx, key{}, &who{}) }
	a.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			a.open.Add(1)
			a.total.Add(1)
		case http.StateClosed:
			a.open.Add(-1)
		}
	}
	a.EnableHTTP2 = h2
	if scheme == "https" {
		a.StartTLS()
	} else {
		a.Start()
	}
	t.Cleanup(a.Close)
	a.target = a.Listener.Addr().String()
	return a
}

// askWho asks the app who it takes this visitor for.
func askWho(c *http.Client, method, u, me string) (string, error) {
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("x")
	}
	req, _ := http.NewRequest(method, u, body)
	req.Header.Set("X-Me", me)
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	return string(b), err
}

func TestVisitorsDoNotShareConnections(t *testing.T) {
	for _, app := range []struct {
		name, scheme string
		h2           bool
	}{{"HTTP/2", "https", true}, {"HTTPS with HTTP/1.1", "https", false}, {"HTTP", "http", false}} {
		for _, transport := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
			t.Run(app.name+" over "+transport, func(t *testing.T) {
				t.Parallel()
				a := newConnApp(t, app.scheme, app.h2)
				routes := routesTo(a.target, app.scheme, 2)
				routes[1].ShareConnections = true
				v := newEnv(t, routes, true)
				v.startConnector(connOpts{site: "home", name: "c1", transport: transport, allow: []string{a.target}}, true)

				var wg sync.WaitGroup
				clients := make([]*http.Client, 8)
				for i := range clients {
					clients[i] = v.client(i%2 == 0)
					me := fmt.Sprint("user", i)
					for range 6 {
						wg.Go(func() {
							for n := range 8 {
								if got, err := askWho(clients[i], []string{"GET", "POST"}[n%2], "https://a0.test/", me); err != nil || got != me {
									t.Errorf("%s is %q: %v", me, got, err)
								}
							}
						})
					}
				}
				wg.Wait()
				for _, c := range clients {
					c.CloseIdleConnections()
				}
				eventually(t, "the app's connections to close", func() bool { return a.open.Load() == 0 })

				// The option gives them the same connections again.
				for _, me := range []string{"ann", "bob"} {
					if got, err := askWho(v.client(false), "GET", "https://a1.test/", me); err != nil || got != "ann" {
						t.Errorf("shared: %s is %q: %v", me, got, err)
					}
				}
			})
		}
	}
}

// A load balancer or a company proxy may send several people's requests over
// one connection. The session still tells them apart.
func TestSessionsDoNotShareConnections(t *testing.T) {
	s := newSSOEnv(t, true)
	cp, addr := s.cp, s.cp.edge.Addrs().HTTPS
	a := newConnApp(t, "https", true)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: a.target, Scheme: "https", InsecureSkipVerify: true, PIN: "2468-1357"}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	u := s.app("app.acme.test") + "/"
	eventually(t, "the route", func() bool {
		r, _ := fetch(t, ssoBrowser(t, cp, s.idp, addr, false), u)
		return r.StatusCode == 302
	})
	one := ssoBrowser(t, cp, s.idp, addr, true).Transport.(*http.Transport)
	one.DisableKeepAlives, one.ForceAttemptHTTP2 = false, true
	people := map[string]*http.Client{}
	for _, me := range []string{"ann", "bob", "pin1", "pin2"} {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, Transport: one, Timeout: 15 * time.Second}
		start := s.authURL + "/auth/start?rd=" + url.QueryEscape(u)
		if strings.HasPrefix(me, "pin") {
			if r, _ := postForm(t, c, s.authURL+"/auth/pin?rd="+url.QueryEscape(u), url.Values{"pin": {"24681357"}}); r.StatusCode != 200 {
				t.Fatalf("PIN: %d", r.StatusCode)
			}
		} else {
			s.idp.SetUser(oidctest.User{Subject: me, Email: me + "@acme.test", EmailVerified: true})
			start += "&with=account"
		}
		if got, err := askWho(c, "GET", start, me); err != nil || got != "" && got != me {
			t.Fatalf("%s signs in as %q: %v", me, got, err)
		}
		people[me] = c
	}
	for range 5 {
		for me, c := range people {
			if got, err := askWho(c, "GET", u, me); err != nil || got != me {
				t.Errorf("%s is %q: %v", me, got, err)
			}
		}
	}
	if n := a.open.Load(); n != 4 {
		t.Errorf("%d connections for 4 people", n)
	}
}

// Requests that stay open must not keep a visitor's other requests waiting.
func TestOpenRequestsDoNotBlockAVisitor(t *testing.T) {
	t.Parallel()
	a := newConnApp(t, "http", false)
	v := newEnv(t, routesTo(a.target, "http", 1), true)
	v.startConnector(connOpts{site: "home", name: "c1", allow: []string{a.target}}, true)
	c := v.client(true)
	c.Timeout = 30 * time.Second
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			resp, err := c.Get("https://a0.test/stream")
			if err != nil {
				t.Error(err)
				return
			}
			t.Cleanup(func() { resp.Body.Close() })
		})
	}
	wg.Wait()
	time.Sleep(2500 * time.Millisecond) // see visitorSlow in the edge
	start := time.Now()
	if got, err := askWho(c, "GET", "https://a0.test/", "ann"); err != nil || got != "ann" || time.Since(start) > time.Second {
		t.Fatalf("%q after %v: %v", got, time.Since(start), err)
	}
}

// Many people open an app at the same moment. ST_E2E_VISITORS sets how many.
func TestManyVisitorsAtOnce(t *testing.T) {
	visitors := 300
	if n, err := strconv.Atoi(os.Getenv("ST_E2E_VISITORS")); err == nil {
		visitors = n
	}
	for _, h2 := range []bool{true, false} {
		t.Run(fmt.Sprintf("HTTP/2 %v", h2), func(t *testing.T) {
			a := newConnApp(t, "https", h2)
			v := newEnv(t, []edge.Route{{Name: "app", Hostname: "app.test", Site: "home", Target: a.target, Scheme: "https", InsecureSkipVerify: true, RateLimit: -1}}, true)
			v.startConnector(connOpts{site: "home", name: "c1", transport: os.Getenv("ST_E2E_TRANSPORT"), allow: []string{a.target}}, true)
			var bad, peak atomic.Int64
			var why atomic.Value
			clients := make([]*http.Client, visitors)
			gate := make(chan struct{}, 200)
			start := time.Now()
			for range 2 {
				var wg sync.WaitGroup
				for i := range clients {
					wg.Go(func() {
						gate <- struct{}{}
						defer func() { <-gate }()
						if clients[i] == nil {
							clients[i] = v.client(true)
							clients[i].Timeout = time.Minute
						}
						load := func() {
							if _, err := askWho(clients[i], "GET", "https://app.test/file", ""); err != nil {
								bad.Add(1)
								why.Store(err.Error())
							}
							peak.Store(max(peak.Load(), a.open.Load()))
						}
						load()
						var page sync.WaitGroup
						for range 10 {
							page.Go(load)
						}
						page.Wait()
					})
				}
				wg.Wait()
			}
			t.Logf("%d visitors: %.0f requests a second, %d connections open, at most %d, %d opened", visitors, float64(visitors*22)/time.Since(start).Seconds(), a.open.Load(), peak.Load(), a.total.Load())
			if bad.Load() > 0 {
				t.Errorf("%d of %d requests failed: %v", bad.Load(), visitors*22, why.Load())
			}
			if n := a.total.Load(); h2 && n > int64(2*visitors) {
				t.Errorf("%d HTTP/2 connections for %d visitors", n, visitors)
			}
			for _, c := range clients {
				c.CloseIdleConnections()
			}
			eventually(t, "the connections to close", func() bool { return a.open.Load() == 0 })
		})
	}
}

func TestShareConnectionsSetting(t *testing.T) {
	cp := newCP(t, true)
	a := newConnApp(t, "https", true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	const path = "/v1/orgs/acme/resources"
	cp.mustCall("POST", path, api.Resource{Name: "db", Type: "tcp", ListenPort: freePort(t), Site: "home", Target: a.target, Access: "public", ShareConnections: true}, nil, 400)
	var made, saved api.Resource
	cp.mustCall("POST", path, api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: a.target, Scheme: "https", InsecureSkipVerify: true, Access: "public"}, &made, 201)
	if made.ShareConnections {
		t.Error("shared by default")
	}
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	const u = "https://app.acme.test/"
	eventually(t, "the service", func() bool { _, err := askWho(cp.browser(cp.edge), "GET", u, "first"); return err == nil })
	if got, err := askWho(cp.browser(cp.edge), "GET", u, "bob"); err != nil || got != "bob" {
		t.Fatalf("bob is %q: %v", got, err)
	}
	made.ShareConnections = true
	cp.mustCall("PUT", path+"/app", made, &saved, 200)
	if !saved.ShareConnections {
		t.Fatal("not saved")
	}
	if ev := cp.auditFor("/v1/orgs/acme/audit", "resource.update"); len(ev) != 1 || ev[0].Detail != "share_connections false -> true" {
		t.Errorf("audit %+v", ev)
	}
	eventually(t, "the edge to share", func() bool {
		_, _ = askWho(cp.browser(cp.edge), "GET", u, "ann")
		got, _ := askWho(cp.browser(cp.edge), "GET", u, "bob")
		return got != "" && got != "bob"
	})
}

// Downloads that nobody reads fill their own buffers, not the tunnel's.
func TestStalledDownloadsDoNotBlockOthers(t *testing.T) {
	for _, transport := range []string{tunnel.TransportQUIC, tunnel.TransportTCP} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/big" {
					return
				}
				for b := make([]byte, 64<<10); ; {
					if _, err := w.Write(b); err != nil {
						return
					}
				}
			}))
			t.Cleanup(app.Close)
			target := app.Listener.Addr().String()
			v := newEnv(t, routesTo(target, "http", 1), true)
			v.startConnector(connOpts{site: "home", name: "c1", transport: transport, allow: []string{target}}, true)
			for i := range 25 {
				c := v.client(false)
				c.Timeout = 20 * time.Second
				resp, err := c.Get("https://a0.test/big")
				if err != nil {
					t.Fatalf("download %d: %v", i, err)
				}
				t.Cleanup(func() { resp.Body.Close() })
			}
			time.Sleep(time.Second)
			if code, took, err := send(v.client(false), "GET", "https://a0.test/"); code != 200 || took > 2*time.Second {
				t.Fatalf("%d after %v: %v", code, took, err)
			}
		})
	}
}
