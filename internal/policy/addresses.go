package policy

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/THeuker/securetunnel/internal/api"
)

// AddressPolicyID names the generated policy that keeps a resource behind
// sign-in to its allowed addresses. No saved policy can have a slash in its
// name.
func AddressPolicyID(resource string) string { return "addresses/" + resource }

// AddressRules returns, for each resource behind sign-in with AllowIPs, a
// policy that forbids every other address. The control plane sends them to
// the edges as policies, so edges that predate addresses behind sign-in
// enforce them too. Public resources are not in here: edges check those by
// the route itself.
func AddressRules(resources []api.Resource) []api.Policy {
	var out []api.Policy
	for _, r := range resources {
		if r.Access != "sso" || len(r.AllowIPs) == 0 {
			continue
		}
		// Stored addresses are valid prefixes. Should one not be, it lets
		// nobody in: an error inside a forbid would make Cedar skip it.
		in := []string{}
		for _, a := range r.AllowIPs {
			if p, err := netip.ParsePrefix(a); err == nil {
				in = append(in, "context.ip.isInRange(ip("+strconv.Quote(p.String())+"))")
			}
		}
		if len(in) == 0 {
			in = append(in, "false")
		}
		out = append(out, api.Policy{Org: r.Org, Name: AddressPolicyID(r.Name),
			Text: `forbid (principal, action == Action::"access", resource == Resource::` + strconv.Quote(r.Name) + ")\nunless { " + strings.Join(in, " || ") + " };"})
	}
	return out
}
