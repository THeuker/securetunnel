package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestTemplates(t *testing.T) {
	complete := func(tpl api.PolicyTemplate) api.Policy {
		t.Helper()
		tpl.Name = "t"
		if err := CompleteTemplate(&tpl); err != nil {
			t.Fatal(err)
		}
		return api.Policy{Name: TemplatePolicyID("t"), Text: tpl.Text}
	}
	rs := []api.Resource{res("wiki", func(r *api.Resource) {
		r.AllowGuests = []string{"ada@supplier.test"}
		r.AllowServiceTokens = []string{"job"}
		r.PINID = "p1"
	})}
	guest := Principal{ID: "g", Email: "ada@supplier.test", Guest: true}
	pin := Principal{ID: "p", Subject: api.PINSubject("wiki", "p1"), Guest: true}
	token := Principal{ServiceToken: "job"}
	at := func(ip string) Request { return Request{Method: "GET", Path: "/", IP: netip.MustParseAddr(ip)} }
	noGuests := complete(api.PolicyTemplate{Kind: TemplateNoGuests, Text: "whatever was sent"})
	office := complete(api.PolicyTemplate{Kind: TemplateAddresses, AllowIPs: []string{"203.0.113.0/24", "2001:db8::/32"}})
	for _, c := range []struct {
		name string
		p    Principal
		pol  []api.Policy
		req  Request
		want bool
	}{
		{"guest", guest, nil, get, true},
		{"PIN", pin, nil, get, true},
		{"guest kept out", guest, []api.Policy{noGuests}, get, false},
		{"PIN kept out", pin, []api.Policy{noGuests}, get, false},
		{"account", alice, []api.Policy{noGuests}, get, true},
		{"token", token, []api.Policy{noGuests}, get, true},
		{"in the office", alice, []api.Policy{office}, at("203.0.113.9"), true},
		{"IPv6 office", alice, []api.Policy{office}, at("2001:db8::9"), true},
		{"elsewhere", alice, []api.Policy{office}, at("198.51.100.1"), false},
		{"token elsewhere", token, []api.Policy{office}, at("198.51.100.1"), false},
		{"the organization cannot permit past it", alice, []api.Policy{office, {Name: "t", Text: "permit (principal, action, resource);"}}, at("198.51.100.1"), false},
	} {
		d := build(t, rs, c.pol...).Authorize(c.p, "wiki", c.req)
		if d.Allowed != c.want || len(d.Errors) > 0 {
			t.Errorf("%s: %+v", c.name, d)
		}
		if !c.want && !slices.Contains(d.Policies, "provider/t") {
			t.Errorf("%s was refused by %v", c.name, d.Policies)
		}
	}
}

func TestTemplatesOnlyForbid(t *testing.T) {
	forbid := "forbid (principal, action, resource) when { context.method == \"PUT\" };"
	for _, c := range []struct {
		tpl  api.PolicyTemplate
		want string
	}{
		{api.PolicyTemplate{Text: forbid}, ""},
		{api.PolicyTemplate{Text: forbid + forbid}, ""},
		{api.PolicyTemplate{Text: "permit (principal, action, resource);"}, "can only forbid"},
		{api.PolicyTemplate{Text: forbid + "permit (principal, action, resource);"}, "can only forbid"},
		{api.PolicyTemplate{Text: ""}, "no policy statements"},
		{api.PolicyTemplate{Text: "forbid (principal, action, resource) when { principal.guest };"}, "principal is User"},
		{api.PolicyTemplate{Kind: TemplateAddresses}, "at least one address"},
		{api.PolicyTemplate{Kind: TemplateNoGuests, AllowIPs: []string{"203.0.113.7/32"}}, "allow_ips is for"},
		{api.PolicyTemplate{Kind: "other"}, "kind: want"},
	} {
		c.tpl.Name = "t"
		err := CompleteTemplate(&c.tpl)
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.tpl, err, c.want)
		}
	}
}
