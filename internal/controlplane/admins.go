package controlplane

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/store"
	"github.com/THeuker/securetunnel/internal/version"
)

// Who may call the admin API, and what they may do.
//
// Callers are admins (people, signed in to the console, or using a personal
// token from "st admin login") or API tokens. Each has a scope, provider
// staff (every organization) or one organization, and a role: viewer,
// operator or admin. Every route states the scope it needs and the least
// role. Organization routes are open to provider staff and to that
// organization's own admins; anything in another organization answers 404,
// as if it did not exist.

type scope int

const (
	scopeAny      scope = iota // any authenticated caller
	scopeProvider              // provider staff only
	scopeOrg                   // the {org} in the path
)

type actor struct {
	Label   string // for the audit log: staff:<email>, admin:<email>, staff-token:<name>, token:<name>
	Kind    string // "admin" or "token"
	OrgSlug string // "" for provider scope
	Role    string
	AdminID string
	Email   string
	Name    string
	Tour    bool         // has not seen the tour
	how     store.SignIn // with a console session; otherwise empty
}

func (a actor) provider() bool { return a.OrgSlug == "" }

type actorKey struct{}
type consoleKey struct{}

func actorOf(r *http.Request) actor {
	a, _ := r.Context().Value(actorKey{}).(actor)
	return a
}

func adminActor(a api.Admin) actor {
	label := "staff:" + a.Email
	if a.Org != "" {
		label = "admin:" + a.Email
	}
	return actor{Label: label, Kind: "admin", OrgSlug: a.Org, Role: a.Role, AdminID: a.ID, Email: a.Email, Name: a.Name, Tour: !a.TourSeen}
}

const (
	consoleCookie  = "__Host-st_console"
	consoleCSRFHdr = "X-St-Console"
)

var errUnauthenticated = errors.New("unauthenticated")

// authenticate finds the caller: a bearer token, or on the console host a
// session cookie.
func (s *Server) authenticate(r *http.Request) (actor, error) {
	ctx := r.Context()
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && tok != "" {
		g, err := s.store.CheckAPIToken(ctx, tok)
		if err != nil {
			return actor{}, errUnauthenticated
		}
		if g.AdminID != "" {
			a, err := s.store.GetAdmin(ctx, g.AdminID)
			if err != nil {
				return actor{}, errUnauthenticated
			}
			return adminActor(a), nil
		}
		act := actor{Kind: "token", Role: g.Token.Role, Label: "staff-token:" + g.Token.Name}
		if g.OrgID != "" {
			o, err := s.store.GetOrgByID(ctx, g.OrgID)
			if err != nil {
				return actor{}, errUnauthenticated
			}
			act.OrgSlug, act.Label = o.Slug, "token:"+g.Token.Name
		}
		return act, nil
	}
	if ctx.Value(consoleKey{}) == nil {
		return actor{}, errUnauthenticated
	}
	c, err := r.Cookie(consoleCookie)
	if err != nil {
		return actor{}, errUnauthenticated
	}
	a, how, err := s.store.AdminSession(ctx, c.Value)
	if err != nil {
		return actor{}, errUnauthenticated
	}
	act := adminActor(a)
	act.how = how
	return act, nil
}

// consoleWriteAllowed blocks cross-site requests that ride on the console
// cookie: changes need a custom header, which other sites cannot send
// without a CORS preflight that the console never grants.
func (s *Server) consoleWriteAllowed(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return true
	}
	if r.Header.Get(consoleCSRFHdr) != "1" {
		return false
	}
	o := r.Header.Get("Origin")
	return o == "" || o == s.cfg.ConsoleURL
}

func (s *Server) adminAuth(sc scope, need string, h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		act, err := s.authenticate(r)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "sign in or send a valid bearer token")
			return
		}
		if r.Context().Value(consoleKey{}) != nil && !s.consoleWriteAllowed(r) {
			writeErr(w, http.StatusForbidden, "changes from the console need the "+consoleCSRFHdr+": 1 header")
			return
		}
		switch sc {
		case scopeProvider:
			if !act.provider() {
				writeErr(w, http.StatusForbidden, "only provider staff can do this")
				return
			}
		case scopeOrg:
			if !act.provider() && act.OrgSlug != r.PathValue("org") {
				writeErr(w, http.StatusNotFound, "organization not found")
				return
			}
		}
		if api.RoleRank(act.Role) < api.RoleRank(need) {
			writeErr(w, http.StatusForbidden, "this needs the "+need+" role; you have "+act.Role)
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, act)), act.Label)
	}
}

// --- who am I ---

func (s *Server) whoami(w http.ResponseWriter, r *http.Request, _ string) {
	a := actorOf(r)
	writeJSON(w, http.StatusOK, api.Whoami{Actor: a.Label, Kind: a.Kind, Org: a.OrgSlug, Role: a.Role, Email: a.Email, Name: a.Name, Tour: a.Tour, Address: ownAddress(s.clientIP(r)), Methods: a.how.Methods, MFA: a.how.MFA})
}

// ownAddress is what to allow for someone at ip.
func ownAddress(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	if !ip.Is6() {
		if !ip.IsValid() {
			return ""
		}
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

// --- admins ---

// adminScope is the organization of an /orgs/{org}/... route, or nil for
// the provider routes.
func (s *Server) adminScope(w http.ResponseWriter, r *http.Request) (*api.Organization, bool) {
	if r.PathValue("org") == "" {
		return nil, true
	}
	o, ok := s.org(w, r)
	if !ok {
		return nil, false
	}
	return &o, true
}

func scopeName(org *api.Organization) string {
	if org == nil {
		return ""
	}
	return org.Slug
}

func scopeID(org *api.Organization) string {
	if org == nil {
		return ""
	}
	return org.ID
}

func (s *Server) listAdmins(w http.ResponseWriter, r *http.Request, _ string) {
	org, ok := s.adminScope(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListAdmins(r.Context(), org)
	if err != nil {
		storeErr(w, err, "admin")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) addAdmin(w http.ResponseWriter, r *http.Request, actor string) {
	org, ok := s.adminScope(w, r)
	if !ok {
		return
	}
	var in api.Admin
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if local, domain, ok := strings.Cut(in.Email, "@"); !ok || local == "" || !strings.Contains(domain, ".") {
		writeErr(w, http.StatusBadRequest, "email must be an email address")
		return
	}
	if api.RoleRank(in.Role) == 0 {
		writeErr(w, http.StatusBadRequest, "role must be viewer, operator or admin")
		return
	}
	a, err := s.store.AddAdmin(r.Context(), org, in.Email, in.Role)
	if err != nil {
		storeErr(w, err, "admin")
		return
	}
	s.audit(r.Context(), actor, scopeID(org), "admin.add", a.Email, a.Role)
	writeJSON(w, http.StatusCreated, a)
}

// scopedAdmin loads the {id} admin if it belongs to the route's scope, and
// refuses to let callers change their own account.
func (s *Server) scopedAdmin(w http.ResponseWriter, r *http.Request) (*api.Organization, api.Admin, bool) {
	org, ok := s.adminScope(w, r)
	if !ok {
		return nil, api.Admin{}, false
	}
	a, err := s.store.GetAdmin(r.Context(), r.PathValue("id"))
	if err != nil || a.Org != scopeName(org) {
		writeErr(w, http.StatusNotFound, "admin not found")
		return nil, api.Admin{}, false
	}
	if a.ID == actorOf(r).AdminID {
		writeErr(w, http.StatusForbidden, "you cannot change or remove your own account; ask another admin")
		return nil, api.Admin{}, false
	}
	return org, a, true
}

func (s *Server) updateAdmin(w http.ResponseWriter, r *http.Request, actor string) {
	org, a, ok := s.scopedAdmin(w, r)
	if !ok {
		return
	}
	var in api.Admin
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if api.RoleRank(in.Role) == 0 {
		writeErr(w, http.StatusBadRequest, "role must be viewer, operator or admin")
		return
	}
	if err := s.store.SetAdminRole(r.Context(), a.ID, in.Role); err != nil {
		storeErr(w, err, "admin")
		return
	}
	s.audit(r.Context(), actor, scopeID(org), "admin.role", a.Email, a.Role+" -> "+in.Role)
	a.Role = in.Role
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) removeAdmin(w http.ResponseWriter, r *http.Request, actor string) {
	org, a, ok := s.scopedAdmin(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteAdmin(r.Context(), a.ID); err != nil {
		storeErr(w, err, "admin")
		return
	}
	s.audit(r.Context(), actor, scopeID(org), "admin.remove", a.Email, "sessions and personal tokens revoked")
	w.WriteHeader(http.StatusNoContent)
}

// --- API tokens ---

const maxPersonalTokenTTL = 30 * 24 * time.Hour

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, _ string) {
	org, ok := s.adminScope(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListAPITokens(r.Context(), org)
	if err != nil {
		storeErr(w, err, "token")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func parseTTL(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute {
		return 0, errors.New("ttl must be a duration of at least 1m, such as 720h")
	}
	return d, nil
}

// createToken makes an API token for the route's scope.
func (s *Server) createToken(w http.ResponseWriter, r *http.Request, actor string) {
	org, ok := s.adminScope(w, r)
	if !ok {
		return
	}
	var in api.APIToken
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 100 {
		writeErr(w, http.StatusBadRequest, "name is required (up to 100 characters)")
		return
	}
	if api.RoleRank(in.Role) == 0 {
		writeErr(w, http.StatusBadRequest, "role must be viewer, operator or admin")
		return
	}
	if api.RoleRank(in.Role) > api.RoleRank(actorOf(r).Role) {
		writeErr(w, http.StatusForbidden, "a token cannot have a higher role than yours")
		return
	}
	ttl, err := parseTTL(in.TTL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.store.NewAPIToken(r.Context(), api.APIToken{Name: in.Name, Role: in.Role}, org, "", ttl)
	if err != nil {
		storeErr(w, err, "token")
		return
	}
	s.audit(r.Context(), actor, scopeID(org), "token.create", t.Name, t.Role)
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request, actor string) {
	org, ok := s.adminScope(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteAPIToken(r.Context(), org, r.PathValue("id")); err != nil {
		storeErr(w, err, "token")
		return
	}
	s.audit(r.Context(), actor, scopeID(org), "token.delete", r.PathValue("id"), "")
	w.WriteHeader(http.StatusNoContent)
}

// createPersonalToken gives a signed-in admin a token that acts as them.
func (s *Server) createPersonalToken(w http.ResponseWriter, r *http.Request, actor string) {
	act := actorOf(r)
	if act.Kind != "admin" {
		writeErr(w, http.StatusForbidden, "only admins have personal tokens; create a service token instead")
		return
	}
	var in api.APIToken
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ttl, err := parseTTL(in.TTL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if ttl == 0 {
		ttl = s.cfg.SessionLifetime
	}
	if ttl > maxPersonalTokenTTL {
		writeErr(w, http.StatusBadRequest, "personal tokens last at most 720h")
		return
	}
	if in.Name == "" {
		in.Name = "personal"
	}
	t, err := s.personalToken(r.Context(), act.AdminID, in.Name, ttl)
	if err != nil {
		storeErr(w, err, "token")
		return
	}
	s.audit(r.Context(), actor, s.orgIDOf(r.Context(), act.OrgSlug), "token.personal", t.Name, t.ExpiresAt.Format(time.RFC3339))
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) personalToken(ctx context.Context, adminID, name string, ttl time.Duration) (api.APIToken, error) {
	t, err := s.store.NewAPIToken(ctx, api.APIToken{Name: name, Role: api.RoleViewer}, nil, adminID, ttl)
	t.Role = "" // acts with the admin's current role
	return t, err
}

func (s *Server) orgIDOf(ctx context.Context, slug string) string {
	if slug == "" {
		return ""
	}
	o, err := s.store.GetOrg(ctx, slug)
	if err != nil {
		return ""
	}
	return o.ID
}

// --- the provider's identity provider ---

func (s *Server) getProviderIdP(w http.ResponseWriter, r *http.Request, _ string) {
	p, err := s.store.ProviderIdentityProvider(r.Context())
	if err != nil {
		storeErr(w, err, "identity provider")
		return
	}
	p.ClientSecret = ""
	p.RedirectURI = s.consoleCallbackURL()
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) putProviderIdP(w http.ResponseWriter, r *http.Request, actor string) {
	if s.cfg.ConsoleURL == "" {
		writeErr(w, http.StatusBadRequest, "staff sign in on the console: set console_url in the server config first")
		return
	}
	var in api.IdentityProvider
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkIdP(r.Context(), &in, false); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	was, err := s.store.ProviderIdentityProvider(r.Context())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		storeErr(w, err, "identity provider")
		return
	}
	other := otherIdP(was, in)
	if other && was.RequireMFA {
		writeErr(w, http.StatusConflict, errMFARequired.Error())
		return
	}
	if err := s.store.PutProviderIdentityProvider(r.Context(), in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if other {
		if err := s.store.ForgetMFA(r.Context(), nil); err != nil {
			storeErr(w, err, "sessions")
			return
		}
	}
	s.audit(r.Context(), actor, "", "provider.idp.set", in.Issuer, "")
	s.getProviderIdP(w, r, actor)
}

func (s *Server) deleteProviderIdP(w http.ResponseWriter, r *http.Request, actor string) {
	if err := s.store.DeleteProviderIdentityProvider(r.Context()); err != nil {
		storeErr(w, err, "identity provider")
		return
	}
	s.audit(r.Context(), actor, "", "provider.idp.delete", "", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request, _ string) {
	out := api.Settings{AuthURL: s.cfg.AuthURL, ConsoleURL: s.cfg.ConsoleURL, Server: s.apiURL(), DefaultDomain: s.cfg.DefaultDomain, EdgeHost: s.EdgeHostname(), AnyHostname: s.cfg.AllowUnverifiedHostnames, Version: version.Get(), Email: s.cfg.SMTP != nil}
	in, _, err := s.instance(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the settings")
		return
	}
	if actorOf(r).provider() {
		out.Instance = in
	} else {
		out.Instance.Type = in.Type
	}
	if s.cfg.AuthURL != "" {
		out.RedirectURI = s.callbackURL()
	}
	if s.cfg.ConsoleURL != "" {
		out.ConsoleRedirectURI = s.consoleCallbackURL()
	}
	writeJSON(w, http.StatusOK, out)
}
