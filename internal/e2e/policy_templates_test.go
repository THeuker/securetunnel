package e2e

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

// The provider writes a policy once; it applies to the organizations it
// chose, live, and they can see but not change it.
func TestPolicyTemplates(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	_, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	b := ssoBrowser(t, cp, s.idp, cp.edge.Addrs().HTTPS, true)
	status := func(method string) int {
		t.Helper()
		req, _ := http.NewRequest(method, s.app("app.acme.test")+"/", strings.NewReader("x"))
		resp, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	eventually(t, "sign in", func() bool { return status("GET") == 200 })

	const path = "/v1/policy-templates/read-only"
	readOnly := api.PolicyTemplate{Label: "Read only", Description: "No changes from outside", Text: `forbid (principal, action, resource) when { context.method != "GET" };`}
	applied := func(org string) []string {
		var list []api.PolicyTemplate
		cp.mustCall("GET", "/v1/orgs/"+org+"/policy-templates", nil, &list, 200)
		names := []string{}
		for _, x := range list {
			names = append(names, x.Name)
			if x.AllOrgs || x.Orgs != nil {
				t.Errorf("%s learns who else has %s: %+v", org, x.Name, x)
			}
		}
		return names
	}

	// For another organization it does nothing here.
	readOnly.Orgs = []string{"globex", "globex"}
	var got api.PolicyTemplate
	cp.mustCall("PUT", path, readOnly, &got, 201)
	if got.Kind != "cedar" || !slices.Equal(got.Orgs, []string{"globex"}) || got.AllOrgs {
		t.Fatalf("saved: %+v", got)
	}
	if a, g := applied("acme"), applied("globex"); len(a) != 0 || !slices.Equal(g, []string{"read-only"}) {
		t.Fatalf("acme has %v, globex %v", a, g)
	}
	cfg, err := cp.srv.EdgeConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Policies) != 1 || cfg.Policies[0].Org != "globex" || cfg.Policies[0].Name != "provider/read-only" {
		t.Fatalf("edges get %+v", cfg.Policies)
	}
	if c := status("POST"); c != 200 {
		t.Fatalf("POST with a template for others: %d", c)
	}

	// For all of them it applies at once, also to one that comes later.
	readOnly.Orgs, readOnly.AllOrgs = nil, true
	cp.mustCall("PUT", path, readOnly, nil, 200)
	eventually(t, "POST refused", func() bool { return status("POST") == 403 })
	if c := status("GET"); c != 200 {
		t.Fatalf("GET: %d", c)
	}
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "later"}, nil, 201)
	if l := applied("later"); !slices.Equal(l, []string{"read-only"}) {
		t.Fatalf("a new organization has %v", l)
	}

	// The organization cannot lift it with a policy of its own.
	cp.mustCall("PUT", "/v1/orgs/acme/policies/read-only", api.Policy{Text: `permit (principal, action, resource);`}, nil, 201)
	var r api.PolicyTestResult
	cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", Email: "x@acme.test", Method: "POST"}, &r, 200)
	if r.Allowed || !slices.Equal(r.Policies, []string{"provider/read-only"}) {
		t.Fatalf("dry run: %+v", r)
	}
	cp.mustCall("DELETE", "/v1/orgs/acme/policies/read-only", nil, nil, 204)

	// Nor can its admins, or staff who are not admins, change it.
	var tok api.APIToken
	cp.mustCall("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "admin", Role: "admin"}, &tok, 201)
	acme := cp.as(tok.Token)
	acme.mustCall("GET", "/v1/orgs/acme/policy-templates", nil, nil, 200)
	acme.mustCall("GET", "/v1/orgs/globex/policy-templates", nil, nil, 404)
	acme.mustCall("GET", "/v1/policy-templates", nil, nil, 403)
	acme.mustCall("PUT", path, readOnly, nil, 403)
	acme.mustCall("DELETE", path, nil, nil, 403)
	cp.mustCall("POST", "/v1/tokens", api.APIToken{Name: "operator", Role: "operator"}, &tok, 201)
	operator := cp.as(tok.Token)
	operator.mustCall("GET", "/v1/policy-templates", nil, nil, 200)
	operator.mustCall("PUT", path, readOnly, nil, 403)
	operator.mustCall("DELETE", path, nil, nil, 403)

	// A draft is tried as if it applied, and changes nothing.
	draft := api.PolicyTemplate{Name: "read-only", Kind: "addresses", AllowIPs: []string{"203.0.113.7"}, Disabled: true}
	for ip, want := range map[string]bool{"203.0.113.7": true, "198.51.100.1": false} {
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", Email: "x@acme.test", Method: "POST", IP: ip, WithTemplate: &draft}, &r, 200)
		if r.Allowed != want {
			t.Errorf("draft from %s: %+v", ip, r)
		}
	}
	if c := status("GET"); c != 200 {
		t.Fatalf("GET after trying a draft: %d", c)
	}

	// Mistakes are refused and leave the saved one alone.
	for _, bad := range []api.PolicyTemplate{
		{Text: `permit (principal, action, resource);`, AllOrgs: true},
		{Text: `forbid (principal, action`, AllOrgs: true},
		{Text: readOnly.Text, Orgs: []string{"acme", "nobody"}},
		{Text: readOnly.Text, Orgs: []string{"acme"}, AllOrgs: true},
		{Kind: "addresses", AllowIPs: []string{"office"}, AllOrgs: true},
	} {
		cp.mustCall("PUT", path, bad, nil, 400)
	}
	cp.mustCall("PUT", "/v1/policy-templates/Bad_Name", readOnly, nil, 400)
	got = api.PolicyTemplate{}
	cp.mustCall("GET", path, nil, &got, 200)
	if got.Text != readOnly.Text || !got.AllOrgs || got.Label != "Read only" {
		t.Fatalf("after refused changes: %+v", got)
	}

	// What was read can be sent back. Off, it stops applying.
	got.Disabled = true
	cp.mustCall("PUT", path, got, nil, 200)
	eventually(t, "POST allowed again", func() bool { return status("POST") == 200 })
	if a := applied("acme"); len(a) != 0 {
		t.Fatalf("while off, acme has %v", a)
	}

	// Deleting an organization that it names works, and so does deleting it.
	readOnly.Orgs, readOnly.AllOrgs = []string{"acme", "later"}, false
	cp.mustCall("PUT", path, readOnly, nil, 200)
	eventually(t, "POST refused again", func() bool { return status("POST") == 403 })
	cp.mustCall("DELETE", "/v1/orgs/later", nil, nil, 204)
	got = api.PolicyTemplate{}
	cp.mustCall("GET", path, nil, &got, 200)
	if !slices.Equal(got.Orgs, []string{"acme"}) {
		t.Fatalf("after deleting one: %+v", got)
	}
	cp.mustCall("DELETE", path, nil, nil, 204)
	eventually(t, "POST allowed after the delete", func() bool { return status("POST") == 200 })
	cp.mustCall("DELETE", path, nil, nil, 404)

	var ev []api.AuditEvent
	cp.mustCall("GET", "/v1/audit?limit=200", nil, &ev, 200)
	seen := map[string]string{}
	for _, e := range ev {
		if e.Target == "read-only" && strings.HasPrefix(e.Action, "policy_template.") {
			seen[e.Action] += e.Detail + ";"
		}
	}
	if seen["policy_template.create"] != "for globex;" || !strings.Contains(seen["policy_template.update"], "for all organizations;") || seen["policy_template.delete"] == "" {
		t.Errorf("audit: %v", seen)
	}
}

// A template can let in from each organization's own offices, which only the
// provider sets. Without any it does not apply, and it cannot lose them
// unnoticed.
func TestPolicyTemplateOfficeAddresses(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	_, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	b := ssoBrowser(t, cp, s.idp, cp.edge.Addrs().HTTPS, true)
	status := func() int {
		t.Helper()
		resp, err := b.Get(s.app("app.acme.test") + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	eventually(t, "sign in", func() bool { return status() == 200 })

	const path = "/v1/policy-templates/office"
	set := func(org string, want int, ips ...string) {
		t.Helper()
		cp.mustCall("PUT", "/v1/orgs/"+org+"/office-ips", api.OfficeIPs{OfficeIPs: ips}, nil, want)
	}
	view := func(org string) api.PolicyTemplate {
		t.Helper()
		var list []api.PolicyTemplate
		cp.mustCall("GET", "/v1/orgs/"+org+"/policy-templates", nil, &list, 200)
		if len(list) != 1 {
			t.Fatalf("%s has %+v", org, list)
		}
		return list[0]
	}
	pushed := func() map[string]string {
		t.Helper()
		cfg, err := cp.srv.EdgeConfig(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, p := range cfg.Policies {
			out[p.Org] = p.Text
		}
		return out
	}

	// Nobody has addresses yet: it applies nowhere, and locks nobody out.
	office := api.PolicyTemplate{Kind: "addresses", OfficeIPs: true, AllowIPs: []string{"192.0.2.0/24"}, AllOrgs: true}
	cp.mustCall("PUT", path, office, nil, 201)
	if p := pushed(); len(p) != 0 {
		t.Fatalf("pushed without addresses: %v", p)
	}
	if v := view("acme"); !v.Missing || v.Error != "" {
		t.Fatalf("acme: %+v", v)
	}
	var r api.PolicyTestResult
	cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", Email: "x@acme.test", IP: "198.51.100.1"}, &r, 200)
	if !r.Allowed {
		t.Fatalf("dry run while it does not apply: %+v", r)
	}
	cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", Email: "x@acme.test", WithTemplate: &office}, nil, 400)
	if c := status(); c != 200 {
		t.Fatalf("while it does not apply: %d", c)
	}

	// Each organization gets its own addresses, live.
	set("globex", 204, "198.51.100.7")
	set("acme", 204, "203.0.113.7")
	eventually(t, "refused outside the office", func() bool { return status() == 403 })
	p := pushed()
	if !strings.Contains(p["acme"], "203.0.113.7/32") || strings.Contains(p["acme"], "198.51.100.7") || !strings.Contains(p["globex"], "198.51.100.7/32") || strings.Contains(p["globex"], "203.0.113.7") {
		t.Fatalf("pushed: %v", p)
	}
	if v := view("acme"); v.Missing || !slices.Equal(v.AllowIPs, []string{"192.0.2.0/24", "203.0.113.7/32"}) {
		t.Fatalf("acme: %+v", v)
	}
	set("acme", 204, "203.0.113.7", "127.0.0.0/8", "::1")
	eventually(t, "let in from the office", func() bool { return status() == 200 })

	// The last address stays while the template needs it.
	set("acme", 409)
	set("acme", 400, "office")
	cp.mustCall("GET", "/v1/orgs/acme", nil, nil, 200)
	if v := view("acme"); v.Missing {
		t.Fatalf("after refused changes: %+v", v)
	}
	office.AllOrgs, office.Orgs = false, []string{"globex"}
	cp.mustCall("PUT", path, office, nil, 200)
	set("acme", 204)
	set("globex", 409)
	office.Disabled = true
	cp.mustCall("PUT", path, office, nil, 200)
	set("globex", 204)

	// An organization's own admins cannot set them.
	var tok api.APIToken
	cp.mustCall("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "admin", Role: "admin"}, &tok, 201)
	cp.as(tok.Token).mustCall("PUT", "/v1/orgs/acme/office-ips", api.OfficeIPs{OfficeIPs: []string{"198.51.100.1"}}, nil, 403)

	var ev []api.AuditEvent
	cp.mustCall("GET", "/v1/orgs/acme/audit?limit=200", nil, &ev, 200)
	if !slices.ContainsFunc(ev, func(e api.AuditEvent) bool { return e.Action == "org.office-ips" && e.Detail == "203.0.113.7/32" }) {
		t.Error("the change of addresses is not in the organization's audit log")
	}
}
