package e2e

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/access"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

func TestRateLimits(t *testing.T) {
	s := newSSOEnv(t, true)
	cp, edgeAddr := s.cp, s.cp.edge.Addrs().HTTPS
	_, target := newRecorder(t)
	port := freePort(t)
	var tk api.ServiceToken
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "ci"}, &tk, 201)
	app := api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, RateLimit: 20}
	for _, r := range []api.Resource{
		app,
		{Name: "wiki", Hostname: "wiki.acme.test", Target: target},
		{Name: "pub", Hostname: "pub.acme.test", Target: target, Access: "public", RateLimit: 20},
		{Name: "free", Hostname: "free.acme.test", Target: target, Access: "public", RateLimit: -1},
		{Name: "machine", Hostname: "machine.acme.test", Target: target, AllowServiceTokens: []string{"ci"}},
		{Name: "raw", Type: "tcp", Access: "public", ListenPort: port, Target: echoTarget(t), RateLimit: 10},
		{Name: "ssh", Type: "tcp", Hostname: "ssh.acme.test", Target: echoTarget(t), AllowServiceTokens: []string{"ci"}, RateLimit: 10},
	} {
		r.Site = "home"
		cp.mustCall("POST", "/v1/orgs/acme/resources", r, nil, 201)
	}
	for _, bad := range []int{-2, 5, 2000000} {
		r := app
		r.RateLimit = bad
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", r, nil, 400)
	}
	cp.enrollConnector("acme", "home", "c1", cp.edge)

	signIn := func(sub, email string) *http.Client {
		s.idp.SetUser(oidctest.User{Subject: sub, Email: email, EmailVerified: true})
		b := ssoBrowser(t, cp, s.idp, edgeAddr, true)
		eventually(t, "sign-in", func() bool { r, _ := fetch(t, b, s.app("wiki.acme.test")+"/"); return r.StatusCode == 200 })
		// The first visit to app adds its session.
		if r, _ := fetch(t, b, s.app("app.acme.test")+"/"); r.StatusCode != 200 {
			t.Fatalf("%s opens app: %d", email, r.StatusCode)
		}
		return b
	}
	count := func(b *http.Client, host string, n int) (ok, limited int) {
		t.Helper()
		for range n {
			switch r, _ := fetch(t, b, s.app(host)+"/"); r.StatusCode {
			case 200:
				ok++
			case 429:
				limited++
				if sec, _ := strconv.Atoi(r.Header.Get("Retry-After")); sec < 1 || sec > 60 {
					t.Fatalf("Retry-After %q", r.Header.Get("Retry-After"))
				}
			default:
				t.Fatalf("%s: %d", host, r.StatusCode)
			}
		}
		return ok, limited
	}
	alice, bob := signIn("u-1", "alice@acme.test"), signIn("u-2", "bob@acme.test")
	if _, limited := count(alice, "app.acme.test", 40); limited == 0 {
		t.Error("alice is not limited")
	}
	// Bob is at the same address, and other services count apart.
	if _, limited := count(bob, "app.acme.test", 5); limited != 0 {
		t.Error("bob pays for alice")
	}
	if _, limited := count(alice, "wiki.acme.test", 40); limited != 0 {
		t.Error("the default limits normal use")
	}
	if _, limited := count(alice, "pub.acme.test", 40); limited == 0 {
		t.Error("a public service is not limited")
	}
	if _, limited := count(alice, "free.acme.test", 40); limited != 0 {
		t.Error("no limit limits")
	}
	req, _ := http.NewRequest("GET", s.app("app.acme.test")+"/", nil)
	req.Header.Set("Accept", "text/html")
	// A request comes back every three seconds, so one may just get through.
	var page string
	for i := 0; i < 40 && !strings.Contains(page, "Too many requests - 429"); i++ {
		r, err := alice.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		page = string(b)
	}
	if !strings.Contains(page, "Too many requests - 429") {
		t.Errorf("page: %s", page)
	}
	// Raising the limit helps at once.
	app.RateLimit = 0
	cp.mustCall("PUT", "/v1/orgs/acme/resources/app", app, nil, 200)
	eventually(t, "raised limit", func() bool { r, _ := fetch(t, alice, s.app("app.acme.test")+"/"); return r.StatusCode == 200 })

	closed := 0
	for range 20 {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		if echoes(c) != nil {
			closed++
		}
		c.Close()
	}
	if closed < 5 || closed > 10 {
		t.Errorf("open port: %d of 20 closed, want about 10", closed)
	}
	d := accessDialer(cp, edgeAddr, access.Target{Host: "ssh.acme.test", Addr: fmt.Sprintf("ssh.acme.test:%d", s.port)})
	d.ServiceToken = tk.Token
	var last error
	for range 20 {
		c, err := d.Dial(t.Context())
		if err != nil {
			last = err
			continue
		}
		c.Close()
	}
	if last == nil || !strings.Contains(last.Error(), "too many connections") {
		t.Errorf("st access: %v", last)
	}

	// Guessing service tokens.
	machine := func(tok string) int {
		return machineGet(t, alice, s.app("machine.acme.test")+"/", map[string]string{"X-St-Service-Token": tok})
	}
	for range 50 {
		if code := machine("st_svc_old"); code != 401 {
			t.Fatalf("an old token: %d", code)
		}
	}
	if code := machine(tk.Token); code != 200 {
		t.Fatalf("a right token next to an old one: %d", code)
	}
	refused := false
	for i := 0; i < 200 && !refused; i++ {
		machine(fmt.Sprint("st_svc_guess", i))
		refused = i >= 40 && machine(tk.Token) == 429
	}
	if !refused {
		t.Error("a right token goes through while guessing")
	}

	// Signing in, with the service it was for in the log.
	raw := ssoBrowser(t, cp, s.idp, edgeAddr, false)
	start := s.authURL + "/auth/start?rd=" + url.QueryEscape(s.app("wiki.acme.test")+"/")
	limited := false
	for i := 0; i < 1500 && !limited; i++ {
		r, _ := fetch(t, raw, start)
		limited = r.StatusCode == 429
	}
	if !limited {
		t.Error("sign-in is not limited")
	}
	if r, _ := fetch(t, alice, s.app("wiki.acme.test")+"/"); r.StatusCode != 200 {
		t.Errorf("alice is signed in already: %d", r.StatusCode)
	}
	if r, _ := fetch(t, raw, s.authURL+"/o/acme/jwks.json"); r.StatusCode != 200 {
		t.Errorf("keys for apps: %d", r.StatusCode)
	}

	for _, want := range []struct{ resource, who, reason string }{
		{"app", "alice@acme.test", "Too many requests"},
		{"pub", "", "Too many requests"},
		{"raw", "", "Too many requests"},
		{"ssh", "service token ci", "Too many requests"},
		{"machine", "", "Too many wrong service tokens"},
		{"wiki", "", "Too many sign-in attempts"},
	} {
		eventually(t, want.resource+": "+want.reason, func() bool {
			for _, e := range cp.accessLog("acme", "outcome=refused&limit=1000&resource="+want.resource) {
				if e.Who == want.who && e.Reason == want.reason && e.Client == "127.0.0.1" {
					return true
				}
			}
			return false
		})
	}
}
