package policy

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestAddressRules(t *testing.T) {
	limited := func(name string, mod func(*api.Resource)) api.Resource {
		return res(name, func(r *api.Resource) {
			r.AllowIPs = []string{"203.0.113.7/32", "2001:db8:1::/48"}
			if mod != nil {
				mod(r)
			}
		})
	}
	rs := []api.Resource{
		limited("wiki", nil),
		limited("policy", func(r *api.Resource) { r.PolicyOnly = true }),
		limited("machine", func(r *api.Resource) { r.AllowServiceTokens = []string{"job"} }),
		limited("public", func(r *api.Resource) { r.Access = "public" }),
		res("open", nil),
	}
	rules := AddressRules(rs)
	if len(rules) != 3 {
		t.Fatalf("%d rules: %+v", len(rules), rules)
	}
	e := build(t, rs, append(rules, api.Policy{Name: "all", Text: `permit (principal, action, resource == Resource::"policy");`})...)
	user, token := Principal{ID: "u", Email: "ana@acme.test"}, Principal{ServiceToken: "job"}
	for _, c := range []struct {
		p        Principal
		resource string
		ip       string
		want     bool
	}{
		{user, "wiki", "203.0.113.7", true},
		{user, "wiki", "::ffff:203.0.113.7", true},
		{user, "wiki", "2001:db8:1:2::9", true},
		{user, "wiki", "203.0.113.8", false},
		{user, "wiki", "2001:db8:2::1", false},
		{user, "wiki", "", false}, // an unknown address is not an allowed one
		{user, "policy", "203.0.113.7", true},
		{user, "policy", "203.0.113.8", false},
		{token, "machine", "203.0.113.7", true},
		{token, "machine", "203.0.113.8", false},
		{user, "open", "203.0.113.8", true},
	} {
		var ip netip.Addr
		if c.ip != "" {
			ip = netip.MustParseAddr(c.ip)
		}
		d := e.Authorize(c.p, c.resource, Request{Method: "GET", Path: "/", IP: ip})
		if d.Allowed != c.want || len(d.Errors) > 0 {
			t.Errorf("%s from %q: %+v", c.resource, c.ip, d)
		}
		if !c.want && !slices.Contains(d.Policies, AddressPolicyID(c.resource)) {
			t.Errorf("%s from %q was refused by %v", c.resource, c.ip, d.Policies)
		}
	}
	// A broken address must refuse everyone, not nobody.
	bad := []api.Resource{res("wiki", func(r *api.Resource) { r.AllowIPs = []string{"office"} })}
	if d := build(t, bad, AddressRules(bad)...).Authorize(user, "wiki", Request{Method: "GET", Path: "/", IP: netip.MustParseAddr("203.0.113.7")}); d.Allowed {
		t.Fatalf("a broken address let someone in: %+v", d)
	}
}
