package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

func TestPoliciesEndToEnd(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	_, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "admin", Hostname: "admin.acme.test", Site: "home", Target: target, PolicyOnly: true}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "bad", Hostname: "bad.acme.test", Site: "home", Target: target, PolicyOnly: true, AllowGroups: []string{"x"}}, nil, 400)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "bad", Hostname: "bad.acme.test", Site: "home", Target: target, Access: "public", PolicyOnly: true}, nil, 400)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	b := ssoBrowser(t, cp, s.idp, cp.edge.Addrs().HTTPS, true)

	status := func(method, path string) int {
		t.Helper()
		req, _ := http.NewRequest(method, path, strings.NewReader("x"))
		resp, err := b.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	app, admin := s.app("app.acme.test"), s.app("admin.acme.test")
	eventually(t, "sign in", func() bool { return status("GET", app+"/") == 200 })
	if c := status("POST", app+"/form"); c != 200 {
		t.Fatalf("POST before policies: %d", c)
	}
	// policy_only with no policies: nobody gets in.
	if c := status("GET", admin+"/"); c != 403 {
		t.Fatalf("policy_only without policies: %d", c)
	}
	// With a policy for others, the user signs in first, and that is audited.
	cp.mustCall("PUT", "/v1/orgs/acme/policies/others", api.Policy{Text: `permit (principal in Group::"others", action, resource == Resource::"admin");`}, nil, 201)
	eventually(t, "refusal by name", func() bool {
		r, body := fetch(t, b, admin+"/")
		return r.StatusCode == 403 && strings.Contains(body, "You are signed in as")
	})
	cp.mustCall("DELETE", "/v1/orgs/acme/policies/others", nil, nil, 204)

	put := func(name, text string, want int) {
		t.Helper()
		cp.mustCall("PUT", "/v1/orgs/acme/policies/"+name, api.Policy{Text: text}, nil, want)
	}

	t.Run("invalid policies are rejected with a reason", func(t *testing.T) {
		var e api.Error
		for _, text := range []string{
			`permit (principal, action, resource) when { principal.emial == "x" };`,
			`permit (principal, action, resource`,
			`forbid (principal, action == Action::"delete", resource);`,
		} {
			if code := cp.call("PUT", "/v1/orgs/acme/policies/broken", api.Policy{Text: text}, &e); code != 400 {
				t.Errorf("%s: %d", text, code)
			}
		}
		cp.mustCall("PUT", "/v1/orgs/acme/policies/Bad_Name", api.Policy{Text: `permit (principal, action, resource);`}, nil, 400)
		cp.mustCall("GET", "/v1/orgs/acme/policies/broken", nil, nil, 404)
	})

	t.Run("forbid narrows access live", func(t *testing.T) {
		put("read-only", `forbid (principal, action, resource == Resource::"app") when { context.method != "GET" };`, 201)
		eventually(t, "POST forbidden", func() bool { return status("POST", app+"/form") == 403 })
		if c := status("GET", app+"/"); c != 200 {
			t.Fatalf("GET under read-only: %d", c)
		}
		// Disable it: POST works again.
		cp.mustCall("PUT", "/v1/orgs/acme/policies/read-only", api.Policy{Text: `forbid (principal, action, resource == Resource::"app") when { context.method != "GET" };`, Disabled: true}, nil, 200)
		eventually(t, "POST allowed again", func() bool { return status("POST", app+"/form") == 200 })
		cp.mustCall("DELETE", "/v1/orgs/acme/policies/read-only", nil, nil, 204)
	})

	t.Run("the client address reaches policies", func(t *testing.T) {
		put("office", `forbid (principal, action, resource) unless { context.ip.isInRange(ip("10.0.0.0/8")) };`, 201)
		eventually(t, "outside office denied", func() bool { return status("GET", app+"/") == 403 })
		// Without trusted proxies, a forged X-Forwarded-For changes nothing.
		req, _ := http.NewRequest("GET", app+"/", nil)
		req.Header.Set("X-Forwarded-For", "10.1.1.1")
		if resp, err := b.Do(req); err != nil || resp.StatusCode != 403 {
			t.Fatalf("forged X-Forwarded-For: %v %v", resp, err)
		} else {
			resp.Body.Close()
		}
		put("office", `forbid (principal, action, resource) unless { context.ip.isLoopback() };`, 200)
		eventually(t, "loopback allowed", func() bool { return status("GET", app+"/") == 200 })
		cp.mustCall("DELETE", "/v1/orgs/acme/policies/office", nil, nil, 204)
	})

	t.Run("policy_only resources open only by policy", func(t *testing.T) {
		put("admins", `permit (principal in Group::"staff", action == Action::"access", resource == Resource::"admin")
			when { context.path like "/admin/*" };`, 201)
		eventually(t, "staff on /admin/", func() bool { return status("GET", admin+"/admin/users") == 200 })
		if c := status("GET", admin+"/other"); c != 403 {
			t.Fatalf("outside /admin/: %d", c)
		}
	})

	t.Run("dry run", func(t *testing.T) {
		var r api.PolicyTestResult
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "admin", Email: "x@acme.test", Groups: []string{"staff"}, Path: "/admin/a"}, &r, 200)
		if !r.Allowed || len(r.Policies) != 1 || r.Policies[0] != "admins" {
			t.Fatalf("staff: %+v", r)
		}
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "admin", Email: "x@acme.test", Path: "/admin/a"}, &r, 200)
		if r.Allowed {
			t.Fatalf("non-staff: %+v", r)
		}
		// A draft that would lock everyone out, evaluated without saving.
		draft := api.Policy{Name: "lockdown", Text: `forbid (principal, action, resource);`}
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", Email: "x@acme.test", WithPolicies: []api.Policy{draft}}, &r, 200)
		if r.Allowed || len(r.Policies) != 1 || r.Policies[0] != "lockdown" {
			t.Fatalf("draft: %+v", r)
		}
		cp.mustCall("GET", "/v1/orgs/acme/policies/lockdown", nil, nil, 404)
		if c := status("GET", app+"/"); c != 200 {
			t.Fatalf("draft leaked into enforcement: %d", c)
		}
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "nope"}, nil, 404)
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", IP: "not-an-ip"}, nil, 400)
	})

	t.Run("policies are per organization", func(t *testing.T) {
		cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
		cp.mustCall("PUT", "/v1/orgs/globex/policies/lockdown", api.Policy{Text: `forbid (principal, action, resource);`}, nil, 201)
		var list []api.Policy
		cp.mustCall("GET", "/v1/orgs/acme/policies", nil, &list, 200)
		for _, p := range list {
			if p.Name == "lockdown" {
				t.Fatal("globex policy listed under acme")
			}
		}
		// Give edges a moment; acme must be unaffected.
		eventually(t, "globex policy pushed", func() bool {
			var r api.PolicyTestResult
			cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", Email: "x@acme.test"}, &r, 200)
			return r.Allowed
		})
		if c := status("GET", app+"/"); c != 200 {
			t.Fatalf("acme app after globex lockdown: %d", c)
		}
	})

	t.Run("schema and audit", func(t *testing.T) {
		req, _ := http.NewRequest("GET", cp.url+"/v1/policy-schema", nil)
		req.Header.Set("Authorization", "Bearer "+cp.token)
		resp, err := cp.admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body), "entity User in [Group]") {
			t.Fatalf("schema: %s", body)
		}
		var ev []api.AuditEvent
		cp.mustCall("GET", "/v1/orgs/acme/audit?limit=200", nil, &ev, 200)
		seen := map[string]bool{}
		for _, e := range ev {
			seen[e.Action] = true
		}
		for _, a := range []string{"policy.create", "policy.update", "policy.delete", "access.denied"} {
			if !seen[a] {
				t.Errorf("audit misses %s", a)
			}
		}
	})

	// Last: it pins the edge to a config the control plane never sent.
	t.Run("an edge that cannot compile policies fails closed", func(t *testing.T) {
		cfg, err := cp.srv.EdgeConfig(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		cfg.Version = 1 << 40
		cfg.Policies = append(cfg.Policies, api.Policy{Org: "acme", Name: "corrupt", Text: "permit (principal, action"})
		if err := cp.edge.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		if c := status("GET", app+"/"); c != 503 {
			t.Fatalf("with uncompilable policies: %d", c)
		}
	})
}

// Behind a trusted proxy, policies, the app and the sign-in flow all see
// the address the proxy reports.
func TestTrustedProxy(t *testing.T) {
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	port := freePort(t)
	cp := newCPWith(t, true, &ssoOpts{edgePort: port, idpClient: idp.Server.Client(), trustedProxies: []string{"127.0.0.1", "::1"}})
	idp.RequireRedirect(fmt.Sprintf("https://auth.test:%d/auth/callback", port))
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("PUT", "/v1/orgs/acme/identity-provider", api.IdentityProvider{Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret}, nil, 200)
	rec, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("PUT", "/v1/orgs/acme/policies/office", api.Policy{Text: `forbid (principal, action, resource) unless { context.ip.isInRange(ip("198.51.100.0/24")) };`}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)

	from := func(client string) *http.Client {
		b := ssoBrowser(t, cp, idp, cp.edge.Addrs().HTTPS, true)
		b.Transport = &headerTransport{RoundTripper: b.Transport, h: http.Header{"X-Forwarded-For": {"6.6.6.6, " + client}}}
		return b
	}
	app := fmt.Sprintf("https://app.acme.test:%d/", port)
	eventually(t, "office client allowed", func() bool {
		resp, err := from("198.51.100.7").Get(app)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})
	if got := rec.header().Get("X-Forwarded-For"); got != "198.51.100.7" {
		t.Fatalf("app saw X-Forwarded-For %q", got)
	}
	resp, err := from("203.0.113.1").Get(app)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("outside client: %d", resp.StatusCode)
	}
}

type headerTransport struct {
	http.RoundTripper
	h http.Header
}

func (t *headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range t.h {
		r.Header[k] = v
	}
	return t.RoundTripper.RoundTrip(r)
}
