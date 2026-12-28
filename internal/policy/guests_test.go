package policy

import (
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestGuests(t *testing.T) {
	list := []string{"ada@supplier.test", "partner.test"}
	open := api.Resource{Name: "open", Type: "http", Access: "sso", AllowGuests: list}
	staff := api.Resource{Name: "staff", Type: "http", Access: "sso", AllowGuests: list, AllowGroups: []string{"staff"}}
	none := api.Resource{Name: "none", Type: "http", Access: "sso", AllowEmails: []string{"ada@supplier.test"}}
	pin := api.Resource{Name: "pin", Type: "http", Access: "sso", AllowGroups: []string{"staff"}, PINID: "pin_2"}
	build := func(texts ...string) *Engine {
		t.Helper()
		var pols []api.Policy
		for i, x := range texts {
			pols = append(pols, api.Policy{Name: string(rune('a' + i)), Text: x})
		}
		e, err := Build([]api.Resource{open, staff, none, pin}, pols)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	guest := func(email string) Principal {
		return Principal{ID: "g", Email: email, Subject: "guest:" + email, Guest: true}
	}
	user := func(email string) Principal { return Principal{ID: "u", Email: email, Subject: "s"} }
	withPIN := func(subject string) Principal { return Principal{ID: "p", Subject: subject, Guest: true} }
	all := `permit (principal, action, resource);`
	for _, c := range []struct {
		name     string
		e        *Engine
		p        Principal
		resource string
		want     bool
	}{
		{"listed", build(), guest("Ada@supplier.test"), "open", true},
		{"by domain", build(), guest("bo@partner.test"), "staff", true},
		{"subdomain", build(), guest("bo@x.partner.test"), "open", false},
		{"not listed", build(), guest("eve@supplier.test"), "open", false},
		{"a code is not an account", build(), guest("ada@supplier.test"), "none", false},
		{"nor with a policy", build(all), guest("ada@supplier.test"), "none", false},
		{"a user is not a guest", build(), user("ada@supplier.test"), "staff", false},
		{"forbids for users hold", build(`forbid (principal is User, action, resource) when { principal.email like "ada@*" };`), guest("ada@supplier.test"), "open", false},
		{"forbids for guests", build(`forbid (principal is User, action, resource) when { principal.guest };`), guest("ada@supplier.test"), "open", false},
		{"a PIN", build(), withPIN(api.PINSubject("pin", "pin_2")), "pin", true},
		{"an old PIN", build(all), withPIN(api.PINSubject("pin", "pin_1")), "pin", false},
		{"the ID of another resource's PIN", build(all), withPIN(api.PINSubject("open", "pin_2")), "pin", false},
		{"a PIN elsewhere", build(all), withPIN(api.PINSubject("pin", "pin_2")), "open", false},
		{"a PIN for a resource without one", build(all), withPIN(api.PINSubject("open", "")), "open", false},
		{"a guest by email at a PIN", build(all), guest("ada@supplier.test"), "pin", false},
		{"forbids for guests hold for a PIN", build(`forbid (principal is User, action, resource) when { principal.guest };`), withPIN(api.PINSubject("pin", "pin_2")), "pin", false},
		{"leave users alone", build(`forbid (principal is User, action, resource) when { principal.guest };`), user("x@y.test"), "open", true},
	} {
		if d := c.e.Authorize(c.p, c.resource, Request{Method: "GET", Path: "/"}); d.Allowed != c.want {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}
