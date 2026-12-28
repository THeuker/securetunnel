// Package policy decides who may use which resource, with Cedar.
//
// Every organization has its own policy set, built from two sources:
//
//   - Built-in rules: each SSO resource gets a generated permit policy
//     ("resource/<name>") from its allow_emails, allow_domains and
//     allow_groups lists, or for every signed-in user when they are empty,
//     plus the service tokens in allow_service_tokens. A resource with
//     policy_only set gets none.
//   - Organization policies written by admins, validated against Schema.
//
// The principal is a User (a person who signed in) or a ServiceToken (a
// script or machine). Policies that read user attributes such as
// principal.email must check "principal is User" first, which the
// validator enforces.
//
// Cedar's rules then apply: access needs at least one matching permit and
// no matching forbid. So admins can narrow access with forbid policies
// (office IPs only, no writes for contractors) or replace the built-in rule
// entirely with policy_only and their own permits.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/ast"
	"github.com/cedar-policy/cedar-go/types"
	xast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema"
	"github.com/cedar-policy/cedar-go/x/exp/schema/validate"

	"github.com/THeuker/securetunnel/internal/api"
)

// Schema is what policies can refer to. It is published in the README and
// returned by the API.
const Schema = `// SecureTunnel policy schema.
entity Group;
entity Site;
entity User in [Group] {
  email: String,         // verified email, lowercase; "" if none
  email_domain: String,  // the part after @; "" if none
  name: String,
  subject: String,       // the identity provider's subject
  guest: Bool,           // signed in with a code by email, not an account
};
// A script or machine using a service token, by the token's name. Check
// "principal is User" before reading user attributes.
entity ServiceToken {
  name: String,
};
entity Resource in [Site] {
  name: String,
  hostname: String,
  site: String,
};
action access appliesTo {
  principal: [User, ServiceToken],
  resource: [Resource],
  context: {
    method: String,      // HTTP method, uppercase; CONNECT for TCP
    path: String,        // URL path, without the query; "/" for TCP
    ip: ipaddr,          // client address as the edge sees it
    now: datetime,       // request time
  }
};
`

var (
	typeUser     = types.EntityType("User")
	typeToken    = types.EntityType("ServiceToken")
	typeGroup    = types.EntityType("Group")
	typeSite     = types.EntityType("Site")
	typeResource = types.EntityType("Resource")
	actionAccess = types.NewEntityUID("Action", "access")
)

var validator = func() *validate.Validator {
	var s schema.Schema
	if err := s.UnmarshalCedar([]byte(Schema)); err != nil {
		panic(err)
	}
	r, err := s.Resolve()
	if err != nil {
		panic(err)
	}
	return validate.New(r)
}()

// Parse parses and validates one organization policy document, which may
// hold several statements. Policy IDs are name, or name/0, name/1, ...
func Parse(name, text string) ([]Named, error) {
	list, err := cedar.NewPolicyListFromBytes(name, []byte(text))
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("no policy statements")
	}
	out := make([]Named, 0, len(list))
	for i, p := range list {
		id := name
		if len(list) > 1 {
			id = fmt.Sprintf("%s/%d", name, i)
		}
		if err := validator.Policy(id, (*xast.Policy)(p.AST())); err != nil {
			if strings.Contains(err.Error(), "on entity type `ServiceToken` not found") {
				return nil, fmt.Errorf(`%s: %w (service tokens have only a name: check "principal is User" before reading user attributes)`, id, err)
			}
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		out = append(out, Named{ID: id, Policy: p})
	}
	return out, nil
}

// Named is a policy with its ID in the set.
type Named struct {
	ID     string
	Policy *cedar.Policy
}

// BuiltIn returns the generated permit policy for a resource, or nil. Users
// match the allow lists, or all get in when the lists are empty; service
// tokens get in only when allow_service_tokens names them.
func BuiltIn(r api.Resource) *cedar.Policy {
	if r.Access != "sso" || r.PolicyOnly {
		return nil
	}
	p := ast.Permit().
		ActionEq(actionAccess).
		ResourceEq(types.NewEntityUID(typeResource, types.String(r.Name)))
	var conds []ast.Node
	if len(r.AllowEmails) > 0 {
		conds = append(conds, stringSet(r.AllowEmails).Contains(ast.Principal().Access("email")))
	}
	if len(r.AllowDomains) > 0 {
		conds = append(conds, stringSet(r.AllowDomains).Contains(ast.Principal().Access("email_domain")))
	}
	if len(r.AllowGroups) > 0 {
		groups := make([]ast.Node, len(r.AllowGroups))
		for i, g := range r.AllowGroups {
			groups[i] = ast.EntityUID("Group", types.String(g))
		}
		conds = append(conds, ast.Principal().In(ast.Set(groups...)))
	}
	users := ast.Principal().Is(typeUser)
	if len(conds) > 0 {
		if len(r.AllowGuests) > 0 || r.PINID != "" {
			// Authorize only looks further for guests of this resource.
			conds = append(conds, ast.Principal().Access("guest"))
		}
		c := conds[0]
		for _, n := range conds[1:] {
			c = c.Or(n)
		}
		users = users.And(c)
	}
	when := users
	if len(r.AllowServiceTokens) > 0 {
		tokens := make([]ast.Node, len(r.AllowServiceTokens))
		for i, t := range r.AllowServiceTokens {
			tokens[i] = ast.EntityUID("ServiceToken", types.String(t))
		}
		when = when.Or(ast.Principal().In(ast.Set(tokens...)))
	}
	return cedar.NewPolicyFromAST(p.When(when))
}

func stringSet(v []string) ast.Node {
	n := make([]ast.Node, len(v))
	for i, s := range v {
		n[i] = ast.String(s)
	}
	return ast.Set(n...)
}

// Engine is one organization's compiled policy set.
type Engine struct {
	set       *cedar.PolicySet
	resources map[string]api.Resource // by name
}

// Build compiles an organization's resources and policies. Disabled
// policies are skipped. An invalid stored policy fails the whole build:
// callers deny everything for the organization rather than guess.
func Build(resources []api.Resource, policies []api.Policy) (*Engine, error) {
	e := &Engine{set: cedar.NewPolicySet(), resources: map[string]api.Resource{}}
	for _, r := range resources {
		if r.Type != "http" && r.Access != "sso" {
			continue // public TCP ports: no sign-in, no policies
		}
		e.resources[r.Name] = r
		if p := BuiltIn(r); p != nil {
			e.set.Add(types.PolicyID("resource/"+r.Name), p)
		}
	}
	for _, pol := range policies {
		if pol.Disabled {
			continue
		}
		named, err := Parse(pol.Name, pol.Text)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", pol.Name, err)
		}
		for _, n := range named {
			e.set.Add(types.PolicyID(n.ID), n.Policy)
		}
	}
	return e, nil
}

// GuestListed reports whether a list of guests has an email address or its
// domain.
func GuestListed(guests []string, email string) bool {
	email = strings.ToLower(email)
	at := strings.LastIndex(email, "@")
	return at > 0 && (slices.Contains(guests, email) || slices.Contains(guests, email[at+1:]))
}

// GuestOf reports whether r takes p, a guest: by email address, or because
// they used the PIN that it has now.
func GuestOf(r api.Resource, p Principal) bool {
	if api.PINResource(p.Subject) != "" {
		return r.PINID != "" && p.Subject == api.PINSubject(r.Name, r.PINID)
	}
	return GuestListed(r.AllowGuests, p.Email)
}

// OldPIN reports whether subject entered a PIN that the resource no longer
// has. They are to sign in again, not to be refused.
func (e *Engine) OldPIN(resource, subject string) bool {
	return e != nil && api.PINResource(subject) != "" && !GuestOf(e.resources[resource], Principal{Subject: subject})
}

// Principal is the signed-in user a decision is about, or with
// ServiceToken set, the service token of that name.
type Principal struct {
	ID      string
	Email   string
	Name    string
	Subject string
	Groups  []string
	Guest   bool

	ServiceToken string
}

// Request is the HTTP request a decision is about.
type Request struct {
	Method string
	Path   string
	IP     netip.Addr
	Time   time.Time
}

// Decision is the outcome with the policies that determined it.
type Decision struct {
	Allowed bool
	// Policies are the IDs of the permits that allowed, or the forbids
	// that denied; empty for a denial because nothing permitted.
	Policies []string
	Errors   []string
}

// RefusedAddress is the Refusal of a resource's own list of addresses.
const RefusedAddress = "This address is not allowed"

// Refusal says for the access log why d refused the named resource.
func (d Decision) Refusal(resource string) string {
	if len(d.Policies) == 0 {
		return "No rule lets them in"
	}
	if slices.Contains(d.Policies, AddressPolicyID(resource)) {
		return RefusedAddress
	}
	return "Refused by policy " + strings.Join(d.Policies, ", ")
}

// Authorize decides whether p may use the named resource for req.
func (e *Engine) Authorize(p Principal, resource string, req Request) Decision {
	r, ok := e.resources[resource]
	if !ok {
		return Decision{Errors: []string{"unknown resource " + resource}}
	}
	if p.Guest && !GuestOf(r, p) {
		return Decision{}
	}
	entities := types.EntityMap{}
	var principal types.EntityUID
	if p.ServiceToken != "" {
		principal = types.NewEntityUID(typeToken, types.String(p.ServiceToken))
		entities[principal] = types.Entity{
			UID:        principal,
			Attributes: types.NewRecord(types.RecordMap{"name": types.String(p.ServiceToken)}),
		}
	} else {
		groups := make([]types.EntityUID, 0, len(p.Groups))
		for _, g := range p.Groups {
			uid := types.NewEntityUID(typeGroup, types.String(g))
			groups = append(groups, uid)
			entities[uid] = types.Entity{UID: uid}
		}
		email := strings.ToLower(p.Email)
		_, domain, _ := strings.Cut(email, "@")
		principal = types.NewEntityUID(typeUser, types.String(p.ID))
		entities[principal] = types.Entity{
			UID:     principal,
			Parents: types.NewEntityUIDSet(groups...),
			Attributes: types.NewRecord(types.RecordMap{
				"email": types.String(email), "email_domain": types.String(domain),
				"name": types.String(p.Name), "subject": types.String(p.Subject),
				"guest": types.Boolean(p.Guest),
			}),
		}
	}
	dec, diag := e.set.IsAuthorized(entities, types.Request{
		Principal: principal,
		Action:    actionAccess,
		Resource:  addResource(entities, r),
		Context:   types.NewRecord(contextOf(req)),
	})
	out := Decision{Allowed: dec == types.Allow}
	for _, r := range diag.Reasons {
		out.Policies = append(out.Policies, string(r.PolicyID))
	}
	for _, e := range diag.Errors {
		out.Errors = append(out.Errors, e.String())
	}
	return out
}

// addResource adds a resource and its site to entities.
func addResource(entities types.EntityMap, r api.Resource) types.EntityUID {
	site := types.NewEntityUID(typeSite, types.String(r.Site))
	entities[site] = types.Entity{UID: site}
	res := types.NewEntityUID(typeResource, types.String(r.Name))
	entities[res] = types.Entity{
		UID:     res,
		Parents: types.NewEntityUIDSet(site),
		Attributes: types.NewRecord(types.RecordMap{
			"name": types.String(r.Name), "hostname": types.String(r.Hostname), "site": types.String(r.Site),
		}),
	}
	return res
}

func contextOf(req Request) types.RecordMap {
	ip := req.IP
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	now := req.Time
	if now.IsZero() {
		now = time.Now()
	}
	return types.RecordMap{
		"method": types.String(strings.ToUpper(req.Method)),
		"path":   types.String(req.Path),
		"ip":     types.IPAddr(netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())),
		"now":    types.NewDatetime(now),
	}
}
