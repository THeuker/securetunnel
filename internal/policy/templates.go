package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/THeuker/securetunnel/internal/api"
)

// The kinds of policy template. SecureTunnel writes the policy of all but
// TemplateCedar itself.
const (
	TemplateCedar     = "cedar"
	TemplateNoGuests  = "no_guests"
	TemplateAddresses = "addresses"
)

// TemplatePolicyID names a template's policy in an organization's set. No
// saved policy can have a slash in its name.
func TemplatePolicyID(template string) string { return "provider/" + template }

// CompleteTemplate checks a template and writes the policy of a ready-made
// one. A template only forbids: one mistake in a permit would let people in
// at every organization at once.
func CompleteTemplate(t *api.PolicyTemplate) error {
	if t.Kind == "" {
		t.Kind = TemplateCedar
	}
	if t.Kind != TemplateAddresses && len(t.AllowIPs) > 0 {
		return errors.New(`allow_ips is for templates of kind "addresses"`)
	}
	switch t.Kind {
	case TemplateCedar:
	case TemplateNoGuests:
		t.Text = "forbid (principal is User, action, resource)\nwhen { principal.guest };"
	case TemplateAddresses:
		if len(t.AllowIPs) == 0 {
			return errors.New("allow_ips: at least one address is required")
		}
		t.Text = "forbid (principal, action, resource)\nunless { " + inAddresses(t.AllowIPs) + " };"
	default:
		return fmt.Errorf("kind: want %q, %q or %q", TemplateCedar, TemplateNoGuests, TemplateAddresses)
	}
	named, err := Parse(TemplatePolicyID(t.Name), t.Text)
	if err != nil {
		return fmt.Errorf("invalid policy: %w", err)
	}
	for _, n := range named {
		if n.Policy.Effect() != cedar.Forbid {
			return errors.New("a template can only forbid: let people in with an organization's own services and policies")
		}
	}
	return nil
}

// inAddresses is the condition that the client has one of the addresses.
// Stored addresses are valid prefixes. Should one not be, it lets nobody
// in: an error inside a forbid would make Cedar skip it.
func inAddresses(prefixes []string) string {
	in := []string{}
	for _, a := range prefixes {
		if p, err := netip.ParsePrefix(a); err == nil {
			in = append(in, "context.ip.isInRange(ip("+strconv.Quote(p.String())+"))")
		}
	}
	if len(in) == 0 {
		return "false"
	}
	return strings.Join(in, " || ")
}
