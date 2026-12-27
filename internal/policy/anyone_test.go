package policy

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestRefusesEveryone(t *testing.T) {
	const office = `context.ip.isInRange(ip("192.0.2.0/24"))`
	in, out := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("198.51.100.1")
	policyOnly := func(r *api.Resource) { r.PolicyOnly = true }
	for name, c := range map[string]struct {
		mod     func(*api.Resource)
		policy  string
		in, out string // "" asks to sign in
	}{
		"no policy":                     {nil, ``, "", ""},
		"allow lists":                   {func(r *api.Resource) { r.AllowEmails = []string{"a@b.test"}; r.AllowGroups = []string{"x"} }, ``, "", ""},
		"allowed addresses":             {func(r *api.Resource) { r.AllowIPs = []string{"192.0.2.0/24"} }, ``, "", "network"},
		"forbid unless":                 {nil, `forbid (principal, action, resource) unless { ` + office + ` };`, "", "network"},
		"forbid when not":               {nil, `forbid (principal, action, resource == Resource::"app") when { !` + office + ` };`, "", "network"},
		"forbid in":                     {nil, `forbid (principal, action, resource) when { ` + office + ` };`, "network", ""},
		"another resource":              {nil, `forbid (principal, action, resource == Resource::"other");`, "", ""},
		"by site":                       {nil, `forbid (principal, action, resource in Site::"home") unless { ` + office + ` };`, "", "network"},
		"forbid people":                 {nil, `forbid (principal is User, action, resource) unless { ` + office + ` };`, "", "network"},
		"forbid people, condition":      {nil, `forbid (principal, action, resource) when { principal is User && !` + office + ` };`, "", "network"},
		"forbid service tokens":         {nil, `forbid (principal is ServiceToken, action, resource);`, "", ""},
		"forbid a group":                {nil, `forbid (principal in Group::"x", action, resource) unless { ` + office + ` };`, "", ""},
		"except staff":                  {nil, `forbid (principal, action, resource) unless { principal in Group::"staff" || ` + office + ` };`, "", ""},
		"staff at the office":           {nil, `forbid (principal, action, resource) unless { principal in Group::"staff" && ` + office + ` };`, "", "network"},
		"email at the office":           {nil, `forbid (principal, action, resource) unless { principal is User && principal.email_domain == "acme.test" && ` + office + ` };`, "", "network"},
		"everyone":                      {nil, `forbid (principal, action, resource);`, "rules", "rules"},
		"policy only, none":             {policyOnly, ``, "rules", "rules"},
		"policy only":                   {policyOnly, `permit (principal, action, resource) when { ` + office + ` };`, "", "network"},
		"policy only, staff":            {policyOnly, `permit (principal in Group::"staff", action, resource) when { ` + office + ` };`, "", "network"},
		"policy only, staff, condition": {policyOnly, `permit (principal, action, resource) when { principal in Group::"staff" && ` + office + ` };`, "", "network"},
		"policy only, service token":    {policyOnly, `permit (principal == ServiceToken::"ci", action, resource);`, "rules", "rules"},
		"policy only, path":             {policyOnly, `permit (principal, action, resource) when { context.path like "/admin/*" };`, "rules", "rules"},
		"method":                        {nil, `forbid (principal, action, resource) when { context.method == "GET" };`, "rules", "rules"},
		"if":                            {nil, `forbid (principal, action, resource) when { if ` + office + ` then false else true };`, "", "network"},
		"if by user":                    {nil, `forbid (principal, action, resource) when { if principal in Group::"x" then !` + office + ` else false };`, "", ""},
		// Cedar skips a policy that fails, so it might let someone in.
		"may fail": {nil, `forbid (principal, action, resource) unless { principal is User && (if principal.name == "127.0.0.1" then 9223372036854775807 else 0) + 1 > 0 && ` + office + ` };`, "", ""},
	} {
		r := res("app", c.mod)
		ps := AddressRules([]api.Resource{r})
		if c.policy != "" {
			ps = append(ps, api.Policy{Name: "p", Text: c.policy})
		}
		e := build(t, []api.Resource{r}, ps...)
		for ip, want := range map[netip.Addr]string{in: c.in, out: c.out} {
			req := Request{Method: "GET", Path: "/", IP: ip, Time: time.Now()}
			got := ""
			if refused, network := e.RefusesEveryone("app", req); network {
				got = "network"
			} else if refused {
				got = "rules"
			}
			if got != want {
				t.Errorf("%s from %s: %q, want %q", name, ip, got, want)
			}
			if got == "" {
				continue
			}
			// It never turns away someone who would get in.
			for i, p := range []Principal{alice, bob, {ID: "u3", Name: "127.0.0.1", Email: "x@acme.test", Groups: []string{"x", "staff"}}, {}} {
				if e.Authorize(p, "app", req).Allowed {
					t.Errorf("%s from %s refuses everyone, but user %s gets in", name, ip, fmt.Sprint(i))
				}
			}
		}
	}
	if refused, _ := build(t, nil).RefusesEveryone("missing", get); refused {
		t.Error("an unknown resource")
	}
}
