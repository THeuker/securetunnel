package e2e

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/access"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// Allowed addresses also hold behind sign-in: for browsers, for st access,
// for service tokens and in the dry run. They reach the edges as policies,
// because edges before v0.1.6 refuse a config with them on such a route.
func TestAllowedAddressesBehindSignIn(t *testing.T) {
	s := newSSOEnv(t, true)
	cp, edgeAddr := s.cp, s.cp.edge.Addrs().HTTPS
	_, target := newRecorder(t)
	echo := echoTarget(t)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	here, elsewhere := []string{"127.0.0.1", "::1"}, []string{"192.0.2.0/24"}
	add := func(r api.Resource) {
		r.Site = "home"
		cp.mustCall("POST", "/v1/orgs/acme/resources", r, nil, 201)
	}
	add(api.Resource{Name: "in", Hostname: "in.acme.test", Target: target, AllowIPs: here})
	add(api.Resource{Name: "out", Hostname: "out.acme.test", Target: target, AllowIPs: elsewhere})
	add(api.Resource{Name: "moved", Hostname: "moved.acme.test", Target: target})
	add(api.Resource{Name: "ssh-out", Type: "tcp", Hostname: "ssh-out.acme.test", Target: echo, AllowIPs: elsewhere, AllowServiceTokens: []string{"job"}})
	var svc api.ServiceToken
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "job"}, &svc, 201)

	s.idp.SetUser(oidctest.User{Subject: "u-1", Email: "ana@acme.test", EmailVerified: true})
	b := ssoBrowser(t, cp, s.idp, edgeAddr, true)
	eventually(t, "allowed address gets in", func() bool { r, _ := fetch(t, b, s.app("in.acme.test")+"/"); return r.StatusCode == 200 })
	r, body := fetch(t, b, s.app("out.acme.test")+"/")
	if r.StatusCode != 403 || !strings.Contains(body, "cannot be opened from this network") {
		t.Fatalf("another address: %d %s", r.StatusCode, body)
	}
	// Someone with a session is stopped as soon as the addresses change.
	if r, _ := fetch(t, b, s.app("moved.acme.test")+"/"); r.StatusCode != 200 {
		t.Fatalf("before the change: %d", r.StatusCode)
	}
	cp.mustCall("PUT", "/v1/orgs/acme/resources/moved", api.Resource{Hostname: "moved.acme.test", Site: "home", Target: target, AllowIPs: elsewhere}, nil, 200)
	eventually(t, "session refused after the change", func() bool {
		r, body := fetch(t, b, s.app("moved.acme.test")+"/")
		return r.StatusCode == 403 && strings.Contains(body, "from this network")
	})
	d := accessDialer(cp, edgeAddr, access.Target{Host: "ssh-out.acme.test", Addr: "ssh-out.acme.test:443"})
	d.ServiceToken = svc.Token
	if c, err := d.Dial(context.Background()); err == nil {
		c.Close()
		t.Fatal("a service token got in from another address")
	}

	for ip, want := range map[string]bool{"192.0.2.9": true, "198.51.100.1": false} {
		var res api.PolicyTestResult
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "out", Email: "ana@acme.test", IP: ip}, &res, 200)
		if res.Allowed != want {
			t.Errorf("dry run from %s: %+v", ip, res)
		}
	}
	cfg, err := cp.srv.EdgeConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range cfg.Routes {
		if r.Access == "sso" && len(r.AllowIPs) > 0 {
			t.Errorf("route %s carries addresses, which older edges refuse", r.Name)
		}
	}
	var me api.Whoami
	cp.mustCall("GET", "/v1/me", nil, &me, 200)
	if me.Address != "127.0.0.1" && me.Address != "::/64" {
		t.Errorf("own address %q", me.Address)
	}
}

// Nobody is sent to sign in where no user could get in.
func TestRefusedBeforeSignIn(t *testing.T) {
	s := newSSOEnv(t, true)
	cp, edgeAddr := s.cp, s.cp.edge.Addrs().HTTPS
	_, target := newRecorder(t)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	add := func(r api.Resource) {
		r.Site = "home"
		cp.mustCall("POST", "/v1/orgs/acme/resources", r, nil, 201)
	}
	elsewhere := []string{"192.0.2.0/24"}
	add(api.Resource{Name: "app", Hostname: "app.acme.test", Target: target})
	add(api.Resource{Name: "listed", Hostname: "listed.acme.test", Target: target, AllowIPs: elsewhere})
	add(api.Resource{Name: "open", Hostname: "open.acme.test", Target: target, Access: "public", AllowIPs: elsewhere})
	add(api.Resource{Name: "ssh", Type: "tcp", Hostname: "ssh.acme.test", Target: echoTarget(t), AllowIPs: elsewhere})
	raw := ssoBrowser(t, cp, s.idp, edgeAddr, false)
	const title, network = "<h1>No access - 403 forbidden</h1>", "cannot be opened from this network."
	refused := func(u, why string) {
		t.Helper()
		var r *http.Response
		var body string
		eventually(t, "refusal of "+u, func() bool { r, body = fetch(t, raw, u); return r.StatusCode == 403 })
		if !strings.Contains(body, title) || !strings.Contains(body, why) || r.Header.Get("Location") != "" || len(r.Cookies()) != 0 {
			t.Errorf("%s: %v %s", u, r.Header, body)
		}
	}
	toSignIn := func(u string) {
		t.Helper()
		eventually(t, "sign-in for "+u, func() bool {
			r, _ := fetch(t, raw, u)
			return r.StatusCode == 302 && strings.Contains(r.Header.Get("Location"), "/auth/start")
		})
	}
	put := func(text string, want int) {
		t.Helper()
		cp.mustCall("PUT", "/v1/orgs/acme/policies/office", api.Policy{Text: text}, nil, want)
	}
	app := s.app("app.acme.test") + "/"
	toSignIn(app)
	refused(s.app("listed.acme.test")+"/some/page", network)
	refused(s.app("open.acme.test")+"/", network)
	refused(s.app("ssh.acme.test")+"/.st/auth/cli?port=50000", network)
	// The control plane says so too, for edges that do not check yet.
	refused(s.authURL+"/auth/start?rd="+url.QueryEscape(s.app("listed.acme.test")+"/"), network)

	put(`forbid (principal, action, resource == Resource::"app") unless { context.ip.isInRange(ip("192.0.2.0/24")) };`, 201)
	refused(app, network)
	if r, err := raw.Post(app, "text/plain", strings.NewReader("x")); err != nil || r.StatusCode != 403 {
		t.Errorf("POST: %v %v", r, err)
	} else {
		r.Body.Close()
	}
	// Staff may work from anywhere, so who it is matters.
	put(`forbid (principal, action, resource == Resource::"app") unless { principal in Group::"staff" || context.ip.isInRange(ip("192.0.2.0/24")) };`, 200)
	toSignIn(app)
	put(`forbid (principal, action, resource == Resource::"app");`, 200)
	refused(app, "You do not have access to this page on app.acme.test.")
	put(`forbid (principal, action, resource == Resource::"app") unless { context.ip.isLoopback() };`, 200)
	toSignIn(app)
	// A form sent without a session cannot go to sign-in and come back.
	form, _ := http.NewRequest("POST", app, strings.NewReader("x"))
	form.Header.Set("Accept", "text/html")
	if r, err := raw.Do(form); err != nil {
		t.Error(err)
	} else {
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 401 || !strings.Contains(string(b), "<h1>Sign-in required - 401 unauthorized</h1>") {
			t.Errorf("a form without a session: %d %s", r.StatusCode, b)
		}
	}

	// st access hears it at once, and does not open the browser to sign in.
	d := accessDialer(cp, edgeAddr, access.Target{Host: "ssh.acme.test", Addr: "ssh.acme.test:443"})
	if c, err := d.Dial(context.Background()); !errors.Is(err, access.ErrNoAccess) || !strings.Contains(err.Error(), "from this network") {
		if c != nil {
			c.Close()
		}
		t.Errorf("st access: %v", err)
	}
}

// The check says why a new resource does not work yet.
func TestResourceCheck(t *testing.T) {
	cp := newCP(t, true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "empty"}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer plain.Close()
	secure := httptest.NewTLSServer(plain.Config.Handler)
	defer secure.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := l.Addr().String()
	l.Close()
	host := func(u string) string { return u[strings.Index(u, "//")+2:] }
	old := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	go func() {
		for {
			c, err := mute.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := 0
	for name, c := range map[string]struct {
		r    api.Resource
		want string
	}{
		"web":         {api.Resource{Target: host(plain.URL)}, api.CheckOK},
		"self-signed": {api.Resource{Target: host(secure.URL), Scheme: "https"}, api.CheckCertificate},
		"accepted":    {api.Resource{Target: host(secure.URL), Scheme: "https", InsecureSkipVerify: true}, api.CheckOK},
		"wants-https": {api.Resource{Target: host(secure.URL)}, api.CheckWantsHTTPS},
		"wants-http":  {api.Resource{Target: host(plain.URL), Scheme: "https"}, api.CheckWantsHTTP},
		"old":         {api.Resource{Target: old, Scheme: "https"}, api.CheckTLS},
		"old-ok":      {api.Resource{Target: old, Scheme: "https", InsecureSkipVerify: true}, api.CheckOK},
		"mute":        {api.Resource{Target: mute.Addr().String()}, api.CheckNoAnswer},
		"gone":        {api.Resource{Target: gone}, api.CheckUnreachable},
		"no-tunnel":   {api.Resource{Target: host(plain.URL), Site: "empty"}, api.CheckNoConnector},
		"tcp":         {api.Resource{Type: "tcp", Target: host(plain.URL)}, api.CheckOK},
		"tcp-gone":    {api.Resource{Type: "tcp", Target: gone}, api.CheckUnreachable},
	} {
		c.r.Name, c.r.Access = name, "public"
		if c.r.Site == "" {
			c.r.Site = "home"
		}
		if c.r.Type == "tcp" {
			port = freePort(t)
			c.r.ListenPort = port
		} else {
			c.r.Hostname = name + ".acme.test"
		}
		cp.mustCall("POST", "/v1/orgs/acme/resources", c.r, nil, 201)
		var got api.ResourceCheck
		eventually(t, "check of "+name, func() bool {
			got = api.ResourceCheck{}
			cp.mustCall("POST", "/v1/orgs/acme/resources/"+name+"/check", nil, &got, 200)
			return got.Result != api.CheckPending
		})
		if got.Result != c.want {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
		if name == "web" && got.Status != 401 {
			t.Errorf("status %d", got.Status)
		}
	}
	if code := cp.call("POST", "/v1/orgs/acme/resources/nope/check", nil, nil); code != 404 {
		t.Errorf("unknown resource: %d", code)
	}
}
