package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// TestConsolePreview runs the whole stack with sample data and serves the
// web console to a local browser, signed in, for looking at it by hand:
//
//	ST_CONSOLE_PREVIEW=8700 go test ./internal/e2e -run ConsolePreview -timeout 0 -v
//
// http://127.0.0.1:8700 is provider staff, :8701 an organization admin,
// :8702 an organization viewer and :8703 signed out. :8704 to :8706 are new
// instances to set up. Each port is a proxy
// that adds that person's session cookie, if any, and passes everything
// else through to the real console host on the edge. It runs for ST_CONSOLE_PREVIEW_FOR (default
// 30m) or until stopped.
func TestConsolePreview(t *testing.T) {
	base, err := strconv.Atoi(os.Getenv("ST_CONSOLE_PREVIEW"))
	if err != nil {
		t.Skip("set ST_CONSOLE_PREVIEW to a port to preview the console")
	}
	run := 30 * time.Minute
	if d, err := time.ParseDuration(os.Getenv("ST_CONSOLE_PREVIEW_FOR")); err == nil {
		run = d
	}

	// A browser that maps *.test to 127.0.0.1 reaches the services on the
	// eighth port, and the seventh has the emails that were sent.
	mail := newFakeSMTP(t)
	s := newSSOEnvWith(t, true, base+8, withMail(mail))
	ml, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+7))
	if err != nil {
		t.Fatal(err)
	}
	ms := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(mail.messages()) })}
	go func() { _ = ms.Serve(ml) }()
	t.Cleanup(func() { _ = ms.Close() })
	cp, edgeAddr := s.cp, s.cp.edge.Addrs().HTTPS
	_, target := newRecorder(t)

	// Sample data: two organizations, connectors, resources, a domain,
	// policies, admins and tokens.
	cp.mustCall("PUT", "/v1/provider/identity-provider", api.IdentityProvider{Issuer: s.idp.Issuer, ClientID: s.idp.ClientID, ClientSecret: s.idp.ClientSecret}, nil, 200)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex", Name: "Globex"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/globex/sites", api.Site{Name: "hq"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "office"}, nil, 201)
	cp.enrollConnector("acme", "home", "nuc-1", cp.edge)
	cp.enrollConnector("acme", "home", "nuc-2", cp.edge)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "wiki", Hostname: "wiki.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "uptime-monitor", TTL: "8760h"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "backup-agent"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "grafana", Hostname: "grafana.acme.test", Site: "home", Target: target,
		AllowGroups: []string{"ops"}, AllowServiceTokens: []string{"uptime-monitor"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "status", Hostname: "status.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "admin", Hostname: "admin.acme.test", Site: "home", Target: target, PolicyOnly: true}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "ssh", Type: "tcp", Hostname: "ssh.acme.test", Site: "office", Target: "10.0.0.22:22", AllowGroups: []string{"ops"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "backup", Type: "tcp", Access: "public", ListenPort: freePort(t), Site: "office", Target: "10.0.0.30:873", AllowIPs: []string{"198.51.100.7"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/globex/resources", api.Resource{Name: "erp", Hostname: "erp.globex.test", Site: "hq", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "vpn", Type: "udp", Access: "public", ListenPort: edgePort(t), Site: "home", Target: udpEcho(t)}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "menu", Hostname: "menu.acme.test", Site: "home", Target: target, PIN: "2468 1357"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "partners", Hostname: "partners.acme.test", Site: "home", Target: target, AllowGuests: []string{"ada@supplier.test"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "example.com"}, nil, 201)
	var verified api.Domain
	cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "acme-apps.example"}, &verified, 201)
	cp.dns.set(verified.TXTName, verified.TXTValue)
	cp.mustCall("POST", "/v1/orgs/acme/domains/acme-apps.example/verify", nil, nil, 200)
	cp.dns.point("*.acme-apps.example", "127.0.0.1")
	cp.mustCall("PUT", "/v1/orgs/acme/policies/contractors-read-only", api.Policy{Description: "Contractors may read, not write",
		Text: "forbid (principal in Group::\"contractors\", action, resource)\nwhen { context.method != \"GET\" && context.method != \"HEAD\" };"}, nil, 201)
	cp.mustCall("PUT", "/v1/orgs/acme/policies/admin-panel", api.Policy{Description: "Staff only, under /admin/",
		Text: "permit (principal in Group::\"staff\", action == Action::\"access\", resource == Resource::\"admin\")\nwhen { context.path like \"/admin/*\" };"}, nil, 201)
	cp.mustCall("POST", "/v1/admins", api.Admin{Email: "sam@msp.test", Role: "admin"}, nil, 201)
	cp.mustCall("POST", "/v1/admins", api.Admin{Email: "noor@msp.test", Role: "operator"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "ana@acme.test", Role: "admin"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "li@acme.test", Role: "viewer"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "ops@acme.test", Role: "operator"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "terraform", Role: "operator", TTL: "2160h"}, nil, 201)
	cp.mustCall("POST", "/v1/tokens", api.APIToken{Name: "backup-job", Role: "viewer"}, nil, 201)

	// An alert: acme's sign-in secret expires soon, and a channel heard it.
	hooks := newHookRecorder(t)
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "NOC", Type: "slack", Target: hooks.srv.URL + "/slack"}, nil, 201)
	cp.mustCall("PUT", "/v1/orgs/acme/identity-provider", api.IdentityProvider{Issuer: s.idp.Issuer, ClientID: s.idp.ClientID, ClientSecret: s.idp.ClientSecret,
		SecretExpires: time.Now().AddDate(0, 0, 12).Format(time.DateOnly)}, nil, 200)
	cp.checkAlerts()

	// A user who signed in to a resource, so the users page has a row.
	s.idp.SetUser(oidctest.User{Subject: "u-1", Email: "dana@acme.test", EmailVerified: true, Name: "Dana", Groups: []string{"ops", "staff"}})
	fetch(t, ssoBrowser(t, cp, s.idp, edgeAddr, true), s.app("wiki.acme.test")+"/")

	// The access log, with what can go wrong.
	ago := func(m int) time.Time { return time.Now().Add(-time.Duration(m) * time.Minute) }
	if err := cp.srv.AccessLog(context.Background(), []api.AccessEvent{
		{Time: ago(9), Until: ago(9), Org: "acme", Resource: "grafana", Who: "eve@acme.test", Client: "203.0.113.7", Outcome: api.AccessRefused, Reason: "No rule lets them in", Status: 403, Method: "GET", Path: "/dashboards", Count: 2},
		{Time: ago(5), Until: ago(5), Org: "acme", Resource: "wiki", Who: "dana@acme.test", Client: "198.51.100.7", Outcome: api.AccessFailed, Reason: "The connector cannot reach it: dial tcp 10.0.0.9:443: i/o timeout", Status: 502, Method: "GET", Path: "/", Count: 1, Millis: 10000},
		{Time: ago(3), Until: ago(3), Org: "acme", Resource: "wiki", Who: "dana@acme.test", Client: "198.51.100.7", Outcome: api.AccessOpened, Status: 200, Method: "GET", Path: "/", Count: 62},
	}); err != nil {
		t.Fatal(err)
	}

	people := []struct {
		user oidctest.User
		org  string
	}{
		{oidctest.User{Subject: "s-1", Email: "sam@msp.test", EmailVerified: true, Name: "Sam", Methods: []string{"pwd", "mfa"}}, ""},
		{oidctest.User{Subject: "a-1", Email: "ana@acme.test", EmailVerified: true, Name: "Ana"}, "acme"},
		{oidctest.User{Subject: "l-1", Email: "li@acme.test", EmailVerified: true, Name: "Li"}, "acme"},
	}
	console, _ := url.Parse(s.consoleURL)
	serve := func(port int, transport http.RoundTripper, jar http.CookieJar, who string) {
		proxy := &httputil.ReverseProxy{
			Transport: transport,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(console)
				pr.Out.Host = console.Host
				pr.Out.Header.Del("Cookie")
				if jar != nil {
					for _, ck := range jar.Cookies(console) {
						pr.Out.AddCookie(ck)
					}
				}
				if pr.In.Header.Get("Origin") != "" {
					pr.Out.Header.Set("Origin", s.consoleURL)
				}
			},
		}
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: proxy}
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(func() { _ = srv.Close() })
		t.Logf("console as %s: http://%s/", who, l.Addr())
	}
	var transport http.RoundTripper
	for i, p := range people {
		c, status, _ := consoleLogin(t, s, edgeAddr, p.user, p.org)
		if status != 200 {
			t.Fatalf("sign-in of %s: %d", p.user.Email, status)
		}
		who := "provider staff"
		if p.org != "" {
			who = p.org + " " + p.user.Email
		}
		c.want("POST", "/v1/me/tour", nil, 204) // show the console, not the tour
		transport = c.b.Transport
		serve(base+i, transport, c.b.Jar, who)
	}
	serve(base+len(people), transport, nil, "signed out")
	// Three new instances that nobody set up yet, on the ports after those.
	for i := range 3 {
		serveNewInstance(t, base+len(people)+1+i)
	}
	time.Sleep(run)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// serveNewInstance serves the console of an empty instance on port, for the
// setup wizard. The proxy keeps the cookies and signs in at the fake
// identity provider itself, which browsers cannot reach. /preview/link
// makes a setup link and tells what to enter.
func serveNewInstance(t *testing.T, port int) {
	var cfg controlplane.Config
	configure := func(c *controlplane.Config) {
		if cfg.DataDir != "" {
			c.DataDir = cfg.DataDir
		}
		cfg = *c
	}
	s := newEmptyEnv(t, freePort(t), configure)
	s.idp.SetUser(oidctest.User{Subject: "olga", Email: "olga@example.test", EmailVerified: true, Name: "Olga"})
	b := ssoBrowser(t, s.cp, s.idp, s.edgeAddr(), false)
	eventually(t, "console of a new instance", func() bool { c, _ := status(b, s.consoleURL+"/setup"); return c == 200 })
	// The server is another one after a reset; mu guards the change.
	var mu sync.RWMutex
	transport := b.Transport
	go func() {
		for ; ; time.Sleep(200 * time.Millisecond) {
			if !controlplane.ResetRequested(cfg.DataDir) {
				continue
			}
			time.Sleep(500 * time.Millisecond)
			mu.Lock()
			s.resetNow(t, cfg, configure)
			transport = ssoBrowser(t, s.cp, s.idp, s.edgeAddr(), false).Transport
			mu.Unlock()
		}
	}()
	console, _ := url.Parse(s.consoleURL)
	proxy := &httputil.ReverseProxy{
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			mu.RLock()
			defer mu.RUnlock()
			return transport.RoundTrip(r)
		}),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(console)
			pr.Out.Host = console.Host
			pr.Out.Header.Del("Cookie")
			for _, ck := range b.Jar.Cookies(&url.URL{Scheme: "https", Host: console.Host, Path: pr.In.URL.Path}) {
				pr.Out.AddCookie(ck)
			}
			if pr.In.Header.Get("Origin") != "" {
				pr.Out.Header.Set("Origin", s.consoleURL)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			b.Jar.SetCookies(resp.Request.URL, resp.Cookies())
			resp.Header.Del("Set-Cookie")
			loc := resp.Header.Get("Location")
			if strings.HasPrefix(loc, s.idp.Issuer) {
				r, err := b.Get(loc)
				if err != nil {
					return err
				}
				r.Body.Close()
				loc = r.Header.Get("Location")
			}
			if loc != "" {
				resp.Header.Set("Location", strings.TrimPrefix(loc, s.consoleURL))
			}
			return nil
		},
	}
	// Two services to publish: one plain, one with a self-signed certificate.
	_, target := newRecorder(t)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") }))
	t.Cleanup(secure.Close)
	old := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	mux := http.NewServeMux()
	mux.Handle("/", proxy)
	// /preview/connector does what the command on the page would: it runs a
	// connector that enrolls with the token.
	mux.HandleFunc("POST /preview/connector", func(w http.ResponseWriter, r *http.Request) {
		dir := t.TempDir()
		if _, err := agent.Enroll(r.Context(), s.cp.url, r.FormValue("token"), r.FormValue("pin"), dir); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		s.cp.runConnector(dir, s.cp.edge)
	})
	mux.HandleFunc("GET /preview/link", func(w http.ResponseWriter, r *http.Request) {
		link, err := s.cp.srv.SetupLink(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"link": strings.TrimPrefix(link, s.consoleURL),
			"issuer": s.idp.Issuer, "client": s.idp.ClientID, "secret": s.idp.ClientSecret,
			"target": target, "secure": strings.TrimPrefix(secure.URL, "https://"), "old": old})
	})
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	t.Logf("new instance: http://%s/ (setup link at /preview/link)", l.Addr())
}
