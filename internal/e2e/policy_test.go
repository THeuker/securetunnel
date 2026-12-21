package e2e

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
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
