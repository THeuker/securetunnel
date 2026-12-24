package e2e

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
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
