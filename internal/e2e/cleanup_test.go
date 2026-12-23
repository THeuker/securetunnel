package e2e

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// namedOrigin answers with its name, so a test can tell targets apart.
func namedOrigin(t *testing.T, name string) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, name)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// as calls the API with another bearer token.
func (c *cpEnv) as(token string) *cpEnv {
	cc := *c
	cc.token = token
	return &cc
}

func (c *cpEnv) auditFor(path, action string) []api.AuditEvent {
	c.t.Helper()
	var ev []api.AuditEvent
	c.mustCall("GET", path+"?limit=1000", nil, &ev, 200)
	var out []api.AuditEvent
	for _, e := range ev {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func tcpGet(port int) string {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: tcp.test\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, _ := io.ReadAll(c)
	return string(b)
}

func TestEditResource(t *testing.T) {
	cp := newCP(t, true)
	one, two, three := namedOrigin(t, "one"), namedOrigin(t, "two"), namedOrigin(t, "three")
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "office"}, nil, 201)
	app := api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: one, Access: "public"}
	cp.mustCall("POST", "/v1/orgs/acme/resources", app, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "wiki", Hostname: "wiki.acme.test", Site: "home", Target: one, Access: "public"}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	cp.enrollConnector("acme", "office", "c2", cp.edge)
	b := cp.browser(cp.edge)
	body := func(u string) string { _, s := status(b, u); return s }
	eventually(t, "app on target one", func() bool { return body("https://app.acme.test/") == "one" })

	t.Run("target", func(t *testing.T) {
		app.Target = two
		var got api.Resource
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", app, &got, 200)
		if got.Target != two || got.Name != "app" || got.ID == "" {
			t.Fatalf("updated %+v", got)
		}
		eventually(t, "app on target two", func() bool { return body("https://app.acme.test/") == "two" })
		ev := cp.auditFor("/v1/orgs/acme/audit", "resource.update")
		if len(ev) != 1 || ev[0].Detail != "target "+one+" -> "+two {
			t.Fatalf("audit %+v", ev)
		}
		// Nothing changed: no audit event.
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", app, nil, 200)
		if n := len(cp.auditFor("/v1/orgs/acme/audit", "resource.update")); n != 1 {
			t.Fatalf("%d update events after a no-op", n)
		}
	})

	t.Run("site", func(t *testing.T) {
		app.Site, app.Target = "office", three
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", app, nil, 200)
		eventually(t, "app through the office connector", func() bool { return body("https://app.acme.test/") == "three" })
		app.Site = "nowhere"
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", app, nil, 404)
		app.Site = "office"
	})

	t.Run("hostname", func(t *testing.T) {
		app.Hostname = "portal.acme.test"
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", app, nil, 200)
		eventually(t, "new hostname served", func() bool { return body("https://portal.acme.test/") == "three" })
		eventually(t, "old hostname gone", func() bool { c, _ := status(b, "https://app.acme.test/"); return c == 404 })
		// Taken by another resource.
		app.Hostname = "wiki.acme.test"
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", app, nil, 409)
		app.Hostname = "portal.acme.test"
	})

	t.Run("name and type stay", func(t *testing.T) {
		in := app
		in.Name = "renamed"
		var e api.Error
		if got := cp.call("PUT", "/v1/orgs/acme/resources/app", in, &e); got != 400 || !strings.Contains(e.Error, "policies") {
			t.Fatalf("rename: %d %q", got, e.Error)
		}
		in = app
		in.Type, in.Hostname, in.ListenPort = "tcp", "", freePort(t)
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", in, nil, 400)
		cp.mustCall("PUT", "/v1/orgs/acme/resources/missing", app, nil, 404)
		// Leaving name and type out keeps them.
		in = app
		in.Name, in.Type = "", ""
		var got api.Resource
		cp.mustCall("PUT", "/v1/orgs/acme/resources/app", in, &got, 200)
		if got.Name != "app" || got.Type != "http" {
			t.Fatalf("kept %+v", got)
		}
	})

	t.Run("tcp port", func(t *testing.T) {
		p1, p2 := freePort(t), freePort(t)
		tcp := api.Resource{Name: "db", Type: "tcp", ListenPort: p1, Site: "home", Target: one, Access: "public"}
		cp.mustCall("POST", "/v1/orgs/acme/resources", tcp, nil, 201)
		eventually(t, "tcp on the first port", func() bool { return strings.HasSuffix(tcpGet(p1), "one") })
		tcp.ListenPort = p2
		cp.mustCall("PUT", "/v1/orgs/acme/resources/db", tcp, nil, 200)
		eventually(t, "tcp on the second port", func() bool { return strings.HasSuffix(tcpGet(p2), "one") })
		eventually(t, "first port closed", func() bool { return tcpGet(p1) == "" })
	})

	t.Run("other organizations cannot edit it", func(t *testing.T) {
		cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
		var tok api.APIToken
		cp.mustCall("POST", "/v1/orgs/globex/tokens", api.APIToken{Name: "ci", Role: "admin"}, &tok, 201)
		g := cp.as(tok.Token)
		g.mustCall("PUT", "/v1/orgs/acme/resources/app", app, nil, 404)
		g.mustCall("PUT", "/v1/orgs/globex/resources/app", app, nil, 404)
	})
}

func TestDeleteSite(t *testing.T) {
	cp := newCP(t, true)
	_, target := origin(t)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)

	var e api.Error
	if got := cp.call("DELETE", "/v1/orgs/acme/sites/home", nil, &e); got != 409 ||
		!strings.Contains(e.Error, "1 active connector: c1") || !strings.Contains(e.Error, "1 resource: app") {
		t.Fatalf("site in use: %d %q", got, e.Error)
	}
	cp.mustCall("DELETE", "/v1/orgs/acme/resources/app", nil, nil, 204)
	if got := cp.call("DELETE", "/v1/orgs/acme/sites/home", nil, &e); got != 409 || strings.Contains(e.Error, "resource") {
		t.Fatalf("site with a connector: %d %q", got, e.Error)
	}
	cp.mustCall("DELETE", "/v1/orgs/acme/sites/home/connectors/c1", nil, nil, 204)
	// Its enrollment tokens go with it.
	cp.connectorToken("acme", "home", "c2")
	cp.mustCall("DELETE", "/v1/orgs/acme/sites/home", nil, nil, 204)
	cp.mustCall("DELETE", "/v1/orgs/acme/sites/home", nil, nil, 404)
	var sites []api.Site
	cp.mustCall("GET", "/v1/orgs/acme/sites", nil, &sites, 200)
	if len(sites) != 0 {
		t.Fatalf("sites left: %+v", sites)
	}
	if ev := cp.auditFor("/v1/orgs/acme/audit", "site.delete"); len(ev) != 1 || ev[0].Target != "home" {
		t.Fatalf("audit %+v", ev)
	}
	// The name can be used again.
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
}

func TestRenameOrg(t *testing.T) {
	cp := newCP(t, true)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme", Name: "Acme"}, nil, 201)
	var o api.Organization
	cp.mustCall("PATCH", "/v1/orgs/acme", map[string]string{"name": "  Acme Corp  "}, &o, 200)
	if o.Name != "Acme Corp" || o.Slug != "acme" {
		t.Fatalf("renamed %+v", o)
	}
	cp.mustCall("GET", "/v1/orgs/acme", nil, &o, 200)
	if o.Name != "Acme Corp" {
		t.Fatalf("read back %+v", o)
	}
	cp.mustCall("PATCH", "/v1/orgs/acme", map[string]string{"name": " "}, nil, 400)
	cp.mustCall("PATCH", "/v1/orgs/acme", map[string]string{"name": strings.Repeat("a", 201)}, nil, 400)
	cp.mustCall("PATCH", "/v1/orgs/nope", map[string]string{"name": "x"}, nil, 404)
	if ev := cp.auditFor("/v1/orgs/acme/audit", "org.update"); len(ev) != 1 || ev[0].Detail != "name Acme -> Acme Corp" {
		t.Fatalf("audit %+v", ev)
	}

	// The organization's own admins may rename it, but not delete it.
	var tok api.APIToken
	cp.mustCall("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "ci", Role: "admin"}, &tok, 201)
	own := cp.as(tok.Token)
	own.mustCall("PATCH", "/v1/orgs/acme", map[string]string{"name": "Acme Inc"}, nil, 200)
	own.mustCall("DELETE", "/v1/orgs/acme", nil, nil, 403)
	var c map[string]int
	own.mustCall("GET", "/v1/orgs/acme/contents", nil, &c, 200)
	cp.mustCall("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "view", Role: "viewer"}, &tok, 201)
	cp.as(tok.Token).mustCall("PATCH", "/v1/orgs/acme", map[string]string{"name": "Nope"}, nil, 403)
}

// Deleting an organization must leave nothing of it usable, even when a new
// organization takes the same short name, site name and hostname.
func TestDeleteOrg(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	rec, target := newRecorder(t)
	_ = rec
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "pub", Hostname: "pub.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "owner@acme.test", Role: "admin"}, nil, 201)
	_, stopOld := cp.enrollConnector("acme", "home", "c1", cp.edge)
	edgeAddr := cp.edge.Addrs().HTTPS

	s.idp.SetUser(oidctest.User{Subject: "u-1", Email: "alice@acme.test", EmailVerified: true})
	b := ssoBrowser(t, cp, s.idp, edgeAddr, true)
	eventually(t, "signed in to app", func() bool { r, _ := fetch(t, b, s.app("app.acme.test")+"/"); return r.StatusCode == 200 })
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	var c map[string]int
	cp.mustCall("GET", "/v1/orgs/acme/contents", nil, &c, 200)
	if c["sites"] != 1 || c["connectors"] != 1 || c["resources"] != 2 || c["users"] != 1 || c["admins"] != 1 {
		t.Fatalf("contents %v", c)
	}
	cp.mustCall("DELETE", "/v1/orgs/acme", nil, nil, 204)
	cp.mustCall("DELETE", "/v1/orgs/acme", nil, nil, 404)
	cp.mustCall("GET", "/v1/orgs/acme/resources", nil, nil, 404)
	raw := ssoBrowser(t, cp, s.idp, edgeAddr, false)
	eventually(t, "routes gone", func() bool { r, _ := fetch(t, raw, s.app("pub.acme.test")+"/"); return r.StatusCode == 404 })
	eventually(t, "connector dropped", func() bool { return len(cp.edge.Connectors("acme", "home")) == 0 })

	ev := cp.auditFor("/v1/audit", "org.delete")
	if len(ev) != 1 || ev[0].Target != "acme" || !strings.Contains(ev[0].Detail, "1 connectors, 2 resources, 1 users") {
		t.Fatalf("audit %+v", ev)
	}
	// Earlier events are kept.
	if len(cp.auditFor("/v1/audit", "resource.create")) != 2 {
		t.Fatal("audit events of the deleted organization are gone")
	}

	// A new organization with the same names.
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("PUT", "/v1/orgs/acme/identity-provider", api.IdentityProvider{
		Issuer: s.idp.Issuer, ClientID: s.idp.ClientID, ClientSecret: s.idp.ClientSecret,
	}, nil, 200)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "pub", Hostname: "pub.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	eventually(t, "new routes", func() bool { r, _ := fetch(t, raw, s.app("pub.acme.test")+"/"); return r.StatusCode == 503 })

	t.Run("the old connector stays refused", func(t *testing.T) {
		stopOld()
		_, stop := cp.restartConnector("acme", "home", "c1", cp.edge)
		defer stop()
		time.Sleep(2 * time.Second)
		if n := len(cp.edge.Connectors("acme", "home")); n != 0 {
			t.Fatalf("old connector accepted for the new organization (%d)", n)
		}
		if r, _ := fetch(t, raw, s.app("pub.acme.test")+"/"); r.StatusCode != 503 {
			t.Fatalf("pub served: %d", r.StatusCode)
		}
	})

	t.Run("old sessions stay ended", func(t *testing.T) {
		r, _ := fetch(t, b, s.app("app.acme.test")+"/")
		if r.StatusCode != 302 {
			t.Fatalf("old session cookie on the new organization: %d", r.StatusCode)
		}
	})
}
