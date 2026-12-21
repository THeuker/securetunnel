package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

var (
	alice = Principal{ID: "u1", Email: "Alice@Acme.test", Groups: []string{"staff", "ops"}}
	bob   = Principal{ID: "u2", Email: "bob@contractor.test", Groups: []string{"contractors"}}
	get   = Request{Method: "GET", Path: "/", IP: netip.MustParseAddr("10.1.2.3")}
)

func res(name string, mod func(*api.Resource)) api.Resource {
	r := api.Resource{Name: name, Type: "http", Hostname: name + ".acme.test", Site: "home", Access: "sso"}
	if mod != nil {
		mod(&r)
	}
	return r
}

func build(t *testing.T, rs []api.Resource, ps ...api.Policy) *Engine {
	t.Helper()
	e, err := Build(rs, ps)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestBuiltInRules(t *testing.T) {
	e := build(t, []api.Resource{
		res("open", nil),
		res("ops", func(r *api.Resource) { r.AllowGroups = []string{"ops"} }),
		res("mail", func(r *api.Resource) { r.AllowEmails = []string{"bob@contractor.test"} }),
		res("domain", func(r *api.Resource) { r.AllowDomains = []string{"acme.test"} }),
		res("locked", func(r *api.Resource) { r.PolicyOnly = true }),
		res("public", func(r *api.Resource) { r.Access = "public" }),
	})
	for _, c := range []struct {
		p    Principal
		res  string
		want bool
	}{
		{alice, "open", true}, {bob, "open", true},
		{alice, "ops", true}, {bob, "ops", false},
		{alice, "mail", false}, {bob, "mail", true},
		{alice, "domain", true}, {bob, "domain", false},
		{alice, "locked", false},
		{alice, "public", false}, // no built-in rule; edges never ask for public resources
		{alice, "missing", false},
	} {
		d := e.Authorize(c.p, c.res, get)
		if d.Allowed != c.want {
			t.Errorf("%s on %s: %v %+v", c.p.Email, c.res, d.Allowed, d)
		}
	}
	if d := e.Authorize(alice, "ops", get); !slices.Equal(d.Policies, []string{"resource/ops"}) {
		t.Errorf("reasons %v", d.Policies)
	}
}

func TestOrganizationPolicies(t *testing.T) {
	rs := []api.Resource{
		res("app", nil),
		res("admin", func(r *api.Resource) { r.PolicyOnly = true }),
	}
	e := build(t, rs,
		api.Policy{Name: "office-only", Text: `
			forbid (principal, action, resource == Resource::"app")
			unless { context.ip.isInRange(ip("10.0.0.0/8")) };`},
		api.Policy{Name: "contractors-read-only", Text: `
			forbid (principal in Group::"contractors", action, resource)
			when { context.method != "GET" && context.method != "HEAD" };`},
		api.Policy{Name: "admin", Text: `
			permit (principal in Group::"ops", action == Action::"access", resource == Resource::"admin")
			when { context.path like "/admin/*" };
			permit (principal, action, resource in Site::"home")
			when { principal is User && principal.email == "root@acme.test" };`},
		api.Policy{Name: "off", Disabled: true, Text: `forbid (principal, action, resource);`},
	)
	from := func(ip string) Request { return Request{Method: "GET", Path: "/", IP: netip.MustParseAddr(ip)} }

	if d := e.Authorize(alice, "app", from("10.9.9.9")); !d.Allowed {
		t.Fatalf("office: %+v", d)
	}
	d := e.Authorize(alice, "app", from("203.0.113.5"))
	if d.Allowed || !slices.Equal(d.Policies, []string{"office-only"}) {
		t.Fatalf("outside office: %+v", d)
	}
	if d := e.Authorize(alice, "app", Request{Method: "GET", Path: "/", IP: netip.MustParseAddr("::ffff:10.1.1.1")}); !d.Allowed {
		t.Fatalf("IPv4-mapped office address: %+v", d)
	}
	if d := e.Authorize(bob, "app", get); !d.Allowed {
		t.Fatalf("contractor GET: %+v", d)
	}
	if d := e.Authorize(bob, "app", Request{Method: "post", Path: "/", IP: get.IP}); d.Allowed {
		t.Fatalf("contractor POST: %+v", d)
	}
	if d := e.Authorize(alice, "admin", Request{Method: "GET", Path: "/admin/users", IP: get.IP}); !d.Allowed || d.Policies[0] != "admin/0" {
		t.Fatalf("ops on /admin/: %+v", d)
	}
	if d := e.Authorize(alice, "admin", get); d.Allowed {
		t.Fatalf("ops on /: %+v", d)
	}
	root := Principal{ID: "u9", Email: "root@acme.test"}
	if d := e.Authorize(root, "admin", get); !d.Allowed {
		t.Fatalf("root via site: %+v", d)
	}
}

func TestTimeCondition(t *testing.T) {
	e := build(t, []api.Resource{res("app", nil)}, api.Policy{Name: "until", Text: `
		forbid (principal, action, resource) when { context.now >= datetime("2030-01-01T00:00:00Z") };`})
	if !e.Authorize(alice, "app", Request{Method: "GET", Time: time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)}).Allowed {
		t.Fatal("before cutoff")
	}
	if e.Authorize(alice, "app", Request{Method: "GET", Time: time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)}).Allowed {
		t.Fatal("after cutoff")
	}
}

func TestValidation(t *testing.T) {
	bad := map[string]string{
		"syntax":         `permit (principal, action, resource`,
		"empty":          `// nothing`,
		"typo attribute": `permit (principal, action, resource) when { principal.emial == "x" };`,
		"unknown type":   `permit (principal == Admin::"x", action, resource);`,
		"unknown action": `permit (principal, action == Action::"delete", resource);`,
		"type error":     `permit (principal, action, resource) when { context.ip == "10.0.0.1" };`,
		"bad context":    `permit (principal, action, resource) when { context.country == "NL" };`,
		"unguarded user": `forbid (principal, action, resource) unless { principal.email_domain == "acme.test" };`,
	}
	for name, text := range bad {
		if _, err := Parse("p", text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := []string{
		`permit (principal in Group::"ops", action == Action::"access", resource);`,
		`forbid (principal, action, resource in Site::"lab") unless { principal is User && principal.email_domain == "acme.test" };`,
		`permit (principal is User, action, resource) when { principal.email like "*@acme.test" };`,
		`permit (principal == ServiceToken::"uptime", action, resource) when { context.path == "/health" };`,
		`forbid (principal, action, resource) unless { principal is ServiceToken || principal.email_domain == "acme.example" };`,
		`@id("x") permit (principal, action, resource is Resource) when { resource.hostname like "*.acme.test" };`,
	}
	for _, text := range good {
		if _, err := Parse("p", text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
	// A broken stored policy fails the build: deny rather than guess.
	if _, err := Build(nil, []api.Policy{{Name: "x", Text: "nope"}}); err == nil {
		t.Fatal("Build accepted an invalid policy")
	}
}

// Names from the API end up inside generated policies; quotes and
// backslashes must stay data, not become Cedar syntax.
func TestBuiltInRulesQuoteSafely(t *testing.T) {
	evil := `x" } || true || principal in Group::"y`
	e := build(t, []api.Resource{res("app", func(r *api.Resource) {
		r.AllowGroups = []string{evil}
		r.AllowEmails = []string{`a\"@b`}
	})})
	if e.Authorize(alice, "app", get).Allowed {
		t.Fatal("injected group name widened access")
	}
	if !e.Authorize(Principal{ID: "z", Groups: []string{evil}}, "app", get).Allowed {
		t.Fatal("literal group name no longer matches")
	}
	text := string(BuiltIn(res("app", func(r *api.Resource) { r.AllowGroups = []string{evil} })).MarshalCedar())
	if !strings.Contains(text, `\"`) {
		t.Fatalf("group name not escaped: %s", text)
	}
}

func TestServiceTokens(t *testing.T) {
	uptime := Principal{ServiceToken: "uptime"}
	backup := Principal{ServiceToken: "backup"}
	e := build(t, []api.Resource{
		res("open", nil), // every signed-in user, no tokens
		res("listed", func(r *api.Resource) { r.AllowServiceTokens = []string{"uptime"} }),
		res("both", func(r *api.Resource) {
			r.AllowEmails = []string{"bob@acme.test"}
			r.AllowServiceTokens = []string{"uptime"}
		}),
		res("only", func(r *api.Resource) { r.PolicyOnly = true }),
	}, api.Policy{Name: "backup-health", Text: `
		permit (principal == ServiceToken::"backup", action, resource == Resource::"only")
		when { context.path == "/health" };
		forbid (principal, action, resource == Resource::"listed")
		unless { principal is User || context.method == "GET" };`})

	for _, c := range []struct {
		p        Principal
		resource string
		req      Request
		want     bool
	}{
		{uptime, "open", get, false},   // the "everyone" rule is for users
		{alice, "open", get, true},     // and still lets users in
		{uptime, "listed", get, true},  // allow_service_tokens
		{backup, "listed", get, false}, // another token is not listed
		{uptime, "listed", Request{Method: "POST", Path: "/"}, false},
		{uptime, "both", get, true},
		{alice, "both", get, false}, // the email list still applies to users
		{backup, "only", Request{Method: "GET", Path: "/health"}, true},
		{backup, "only", get, false},
		{uptime, "only", Request{Method: "GET", Path: "/health"}, false},
	} {
		if d := e.Authorize(c.p, c.resource, c.req); d.Allowed != c.want || len(d.Errors) > 0 {
			t.Errorf("%+v on %s %s %s: %+v, want allowed %v", c.p, c.resource, c.req.Method, c.req.Path, d, c.want)
		}
	}
	// A token named like a group or user gets nothing from them.
	if e.Authorize(Principal{ServiceToken: "bob@acme.test"}, "both", get).Allowed {
		t.Fatal("a token matched a user's email")
	}
	if _, err := Parse("p", `permit (principal, action, resource) when { principal.email == "x" };`); err == nil ||
		!strings.Contains(err.Error(), "principal is User") {
		t.Fatalf("unguarded user attribute: %v", err)
	}
}
