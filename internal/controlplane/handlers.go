package controlplane

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/notify"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/store"
	"github.com/THeuker/securetunnel/internal/version"
)

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	// For Docker, systemd and load balancers: no authentication, and only
	// whether the database answers.
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := s.store.Ping(ctx); err != nil {
			s.log.Error("health check: database", "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "database unavailable", "version": version.Get()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version.Get()})
	})

	s.adminRoutes(mux)

	// Machine API.
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/renew", s.machineAuth(s.renew))
	mux.HandleFunc("GET /v1/edge/config", s.machineAuth(s.edgeConfig))
	mux.HandleFunc("GET /v1/edge/settings", s.machineAuth(s.edgeSettings))
	mux.HandleFunc("POST /v1/edge/storage", s.machineAuth(s.edgeStorage))
	mux.HandleFunc("GET /v1/connector/allowlist", s.machineAuth(s.connectorAllowlist))
	mux.HandleFunc("POST /v1/edge/sessions/redeem", s.machineAuth(s.redeemHandler))
	mux.HandleFunc("POST /v1/edge/sessions/signout", s.machineAuth(s.signOutHandler))
	mux.HandleFunc("POST /v1/edge/access-log", s.machineAuth(s.accessLogHandler))
	mux.HandleFunc("POST /v1/edge/service-tokens/used", s.machineAuth(s.serviceTokensUsedHandler))

	// The login host, for remote edges that proxy it here.
	s.authRoutes(mux)
	return mux
}

// adminRoutes registers the admin API with the scope and least role each
// route needs. The console serves the same routes under /api.
func (s *Server) adminRoutes(mux *http.ServeMux) {
	const v, o, a = api.RoleViewer, api.RoleOperator, api.RoleAdmin
	route := func(pattern string, sc scope, need string, h func(http.ResponseWriter, *http.Request, string)) {
		mux.HandleFunc(pattern, s.adminAuth(sc, need, h))
	}
	// Anyone signed in.
	route("GET /v1/me", scopeAny, v, s.whoami)
	route("POST /v1/me/tokens", scopeAny, v, s.createPersonalToken)
	route("POST /v1/me/tour", scopeAny, v, s.tourSeen)
	route("GET /v1/policy-schema", scopeAny, v, s.policySchema)
	route("GET /v1/settings", scopeAny, v, s.settings)
	route("GET /v1/orgs", scopeAny, v, s.listOrgs)

	// Provider staff.
	route("POST /v1/orgs", scopeProvider, a, s.createOrg)
	route("PATCH /v1/instance", scopeProvider, a, s.updateInstance)
	route("POST /v1/reset", scopeProvider, a, s.reset)
	route("GET /v1/checklist", scopeProvider, v, s.checklist)
	route("GET /v1/audit", scopeProvider, v, s.listAudit)
	route("GET /v1/edges", scopeProvider, v, s.listEdges)
	route("POST /v1/edges/enrollment-tokens", scopeProvider, a, s.createEdgeToken)
	route("GET /v1/edges/dns", scopeProvider, v, s.edgesDNS)
	route("PATCH /v1/edges/{name}", scopeProvider, a, s.updateEdge)
	route("DELETE /v1/edges/{name}", scopeProvider, a, s.revokeEdge)
	route("GET /v1/policy-templates", scopeProvider, v, s.listPolicyTemplates)
	route("GET /v1/policy-templates/{name}", scopeProvider, v, s.getPolicyTemplate)
	route("PUT /v1/policy-templates/{name}", scopeProvider, a, s.putPolicyTemplate)
	route("DELETE /v1/policy-templates/{name}", scopeProvider, a, s.deletePolicyTemplate)
	route("GET /v1/admins", scopeProvider, a, s.listAdmins)
	route("POST /v1/admins", scopeProvider, a, s.addAdmin)
	route("PATCH /v1/admins/{id}", scopeProvider, a, s.updateAdmin)
	route("DELETE /v1/admins/{id}", scopeProvider, a, s.removeAdmin)
	route("GET /v1/tokens", scopeProvider, a, s.listTokens)
	route("POST /v1/tokens", scopeProvider, a, s.createToken)
	route("DELETE /v1/tokens/{id}", scopeProvider, a, s.deleteToken)
	route("GET /v1/provider/identity-provider", scopeProvider, a, s.getProviderIdP)
	route("PUT /v1/provider/identity-provider", scopeProvider, a, s.putProviderIdP)
	route("DELETE /v1/provider/identity-provider", scopeProvider, a, s.deleteProviderIdP)

	// One organization: provider staff, or the organization's own admins.
	route("GET /v1/orgs/{org}", scopeOrg, v, s.getOrg)
	route("PATCH /v1/orgs/{org}", scopeOrg, o, s.renameOrg)
	route("PUT /v1/orgs/{org}/office-ips", scopeProvider, a, s.setOfficeIPs)
	route("PUT /v1/orgs/{org}/staff-sign-in", scopeProvider, a, s.setStaffSignIn)
	route("DELETE /v1/orgs/{org}", scopeProvider, a, s.deleteOrg)
	route("GET /v1/orgs/{org}/contents", scopeOrg, v, s.orgContents)
	route("GET /v1/orgs/{org}/sites", scopeOrg, v, s.listSites)
	route("POST /v1/orgs/{org}/sites", scopeOrg, o, s.createSite)
	route("DELETE /v1/orgs/{org}/sites/{site}", scopeOrg, o, s.deleteSite)
	route("POST /v1/orgs/{org}/sites/{site}/enrollment-tokens", scopeOrg, o, s.createConnectorToken)
	route("GET /v1/orgs/{org}/sites/{site}/connectors", scopeOrg, v, s.listConnectors)
	route("DELETE /v1/orgs/{org}/sites/{site}/connectors/{name}", scopeOrg, o, s.revokeConnector)
	route("GET /v1/orgs/{org}/resources", scopeOrg, v, s.listResources)
	route("POST /v1/orgs/{org}/resources", scopeOrg, o, s.createResource)
	route("POST /v1/orgs/{org}/resources/{name}/check", scopeOrg, o, s.checkTarget)
	route("PUT /v1/orgs/{org}/resources/{name}", scopeOrg, o, s.updateResource)
	route("DELETE /v1/orgs/{org}/resources/{name}", scopeOrg, o, s.deleteResource)
	route("GET /v1/orgs/{org}/audit", scopeOrg, v, s.listOrgAudit)
	route("GET /v1/orgs/{org}/access-log", scopeOrg, v, s.listAccessLog)
	s.alertRoutes(route)
	route("GET /v1/orgs/{org}/identity-provider", scopeOrg, v, s.getIdP)
	route("PUT /v1/orgs/{org}/identity-provider", scopeOrg, a, s.putIdP)
	route("DELETE /v1/orgs/{org}/identity-provider", scopeOrg, a, s.deleteIdP)
	route("GET /v1/orgs/{org}/users", scopeOrg, v, s.listUsers)
	route("DELETE /v1/orgs/{org}/users/{id}/sessions", scopeOrg, o, s.revokeUserSessions)
	route("GET /v1/orgs/{org}/domains", scopeOrg, v, s.listDomains)
	route("POST /v1/orgs/{org}/domains", scopeOrg, o, s.addDomain)
	route("GET /v1/orgs/{org}/domains/{name}/dns", scopeOrg, v, s.domainDNS)
	route("POST /v1/orgs/{org}/domains/{name}/verify", scopeOrg, o, s.verifyDomain)
	route("DELETE /v1/orgs/{org}/domains/{name}", scopeOrg, o, s.deleteDomain)
	route("GET /v1/orgs/{org}/policy-templates", scopeOrg, v, s.listOrgPolicyTemplates)
	route("GET /v1/orgs/{org}/policies", scopeOrg, v, s.listPolicies)
	route("POST /v1/orgs/{org}/policies/test", scopeOrg, v, s.testPolicy)
	route("GET /v1/orgs/{org}/policies/{name}", scopeOrg, v, s.getPolicy)
	route("PUT /v1/orgs/{org}/policies/{name}", scopeOrg, o, s.putPolicy)
	route("DELETE /v1/orgs/{org}/policies/{name}", scopeOrg, o, s.deletePolicy)
	route("GET /v1/orgs/{org}/service-tokens", scopeOrg, v, s.listServiceTokens)
	route("POST /v1/orgs/{org}/service-tokens", scopeOrg, o, s.createServiceToken)
	route("DELETE /v1/orgs/{org}/service-tokens/{name}", scopeOrg, o, s.deleteServiceToken)
	route("GET /v1/orgs/{org}/admins", scopeOrg, a, s.listAdmins)
	route("POST /v1/orgs/{org}/admins", scopeOrg, a, s.addAdmin)
	route("PATCH /v1/orgs/{org}/admins/{id}", scopeOrg, a, s.updateAdmin)
	route("DELETE /v1/orgs/{org}/admins/{id}", scopeOrg, a, s.removeAdmin)
	route("GET /v1/orgs/{org}/tokens", scopeOrg, a, s.listTokens)
	route("POST /v1/orgs/{org}/tokens", scopeOrg, a, s.createToken)
	route("DELETE /v1/orgs/{org}/tokens/{id}", scopeOrg, a, s.deleteToken)
}

// --- authentication ---

// machine is an authenticated edge or connector.
type machine struct {
	id        pki.Identity
	subjectID string // database ID of the connector or edge
	orgID     string
	siteID    string
	cert      *x509.Certificate
}

// machineAuth requires a client certificate from the CA whose subject is
// still active.
func (s *Server) machineAuth(h func(http.ResponseWriter, *http.Request, machine)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			writeErr(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		id, err := pki.ParseIdentity(cert)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		m := machine{id: id, cert: cert}
		switch id.Kind {
		case pki.KindConnector:
			ref, err := s.store.GetConnector(r.Context(), id.Org, id.Site, id.Name)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusInternalServerError, "database error")
				return
			}
			if err != nil || ref.Status != "active" {
				writeErr(w, http.StatusForbidden, "connector is not active")
				return
			}
			m.subjectID, m.orgID, m.siteID = ref.ID, ref.OrgID, ref.SiteID
		case pki.KindEdge:
			eid, status, err := s.store.GetEdge(r.Context(), id.Name)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusInternalServerError, "database error")
				return
			}
			if err != nil || status != "active" {
				writeErr(w, http.StatusForbidden, "edge is not active")
				return
			}
			m.subjectID = eid
		}
		// The subject may be active again after re-enrolling; certificates
		// from before a revocation stay refused.
		ok, err := s.store.CertificateUsable(r.Context(), pki.SerialHex(cert), id.Kind, m.subjectID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "database error")
			return
		}
		if !ok {
			writeErr(w, http.StatusForbidden, "certificate is revoked or unknown")
			return
		}
		h(w, r, m)
	}
}

// --- organizations and sites ---

func (s *Server) org(w http.ResponseWriter, r *http.Request) (api.Organization, bool) {
	o, err := s.store.GetOrg(r.Context(), r.PathValue("org"))
	if err != nil {
		storeErr(w, err, "organization")
		return o, false
	}
	return o, true
}

func (s *Server) site(w http.ResponseWriter, r *http.Request, o api.Organization) (api.Site, bool) {
	st, err := s.store.GetSite(r.Context(), o, r.PathValue("site"))
	if err != nil {
		storeErr(w, err, "site")
		return st, false
	}
	return st, true
}

func (s *Server) listOrgs(w http.ResponseWriter, r *http.Request, _ string) {
	orgs, err := s.store.ListOrgs(r.Context())
	if err != nil {
		storeErr(w, err, "organization")
		return
	}
	if act := actorOf(r); !act.provider() {
		mine := orgs[:0]
		for _, o := range orgs {
			if o.Slug == act.OrgSlug {
				mine = append(mine, o)
			}
		}
		orgs = mine
	}
	writeJSON(w, http.StatusOK, orgs)
}

func (s *Server) createOrg(w http.ResponseWriter, r *http.Request, actor string) {
	var in api.Organization
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !pki.ValidName(in.Slug) {
		writeErr(w, http.StatusBadRequest, "slug must be lowercase letters, digits and dashes, up to 63 characters")
		return
	}
	if s.reservedSlug(in.Slug) {
		writeErr(w, http.StatusBadRequest, reservedMsg(in.Slug))
		return
	}
	if in.Name == "" {
		in.Name = in.Slug
	}
	o, err := s.store.CreateOrg(r.Context(), in.Slug, in.Name)
	if err != nil {
		storeErr(w, err, "organization")
		return
	}
	if _, _, err := s.store.IdentityKey(r.Context(), o.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "create identity key")
		return
	}
	s.audit(r.Context(), actor, o.ID, "org.create", o.Slug, "")
	writeJSON(w, http.StatusCreated, o)
}

func (s *Server) getOrg(w http.ResponseWriter, r *http.Request, _ string) {
	if o, ok := s.org(w, r); ok {
		writeJSON(w, http.StatusOK, o)
	}
}

func (s *Server) listSites(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	sites, err := s.store.ListSites(r.Context(), o)
	if err != nil {
		storeErr(w, err, "site")
		return
	}
	writeJSON(w, http.StatusOK, sites)
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in api.Site
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !pki.ValidName(in.Name) {
		writeErr(w, http.StatusBadRequest, "name must be lowercase letters, digits and dashes, up to 63 characters")
		return
	}
	st, err := s.store.CreateSite(r.Context(), o, in.Name)
	if err != nil {
		storeErr(w, err, "site")
		return
	}
	s.audit(r.Context(), actor, o.ID, "site.create", st.Name, "")
	writeJSON(w, http.StatusCreated, st)
}

// --- connectors and edges ---

func (s *Server) createConnectorToken(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	st, ok := s.site(w, r, o)
	if !ok {
		return
	}
	var in api.CreateEnrollmentToken
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !pki.ValidName(in.Name) {
		writeErr(w, http.StatusBadRequest, "connector name must be lowercase letters, digits and dashes")
		return
	}
	tok, err := s.store.CreateEnrollmentToken(r.Context(), pki.KindConnector, &o, &st, in.Name, "", s.cfg.TokenLifetime)
	if err != nil {
		storeErr(w, err, "token")
		return
	}
	tok.CAPin = s.CAPin()
	tok.Server = s.apiURL()
	s.audit(r.Context(), actor, o.ID, "connector.token.create", st.Name+"/"+in.Name, "expires "+tok.ExpiresAt.Format(time.RFC3339))
	writeJSON(w, http.StatusCreated, tok)
}

func (s *Server) listConnectors(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	st, ok := s.site(w, r, o)
	if !ok {
		return
	}
	list, err := s.store.ListConnectors(r.Context(), o, st)
	if err != nil {
		storeErr(w, err, "connector")
		return
	}
	cur := s.notify.current()
	for i := range list {
		markCurrent(&list[i].AgentStatus, cur)
	}
	// A connector reports its tunnels about once a minute. The edge in this
	// process knows its own at once, so a new connector shows right away.
	if e := s.localEdge.Load(); e != nil {
		live := (*e).Tunnels(o.Slug, st.Name)
		for i := range list {
			c := &list[i]
			if n := live[c.Name]; c.Status == "active" && n > 0 && (c.Tunnels == nil || *c.Tunnels < n) {
				c.Tunnels = &n
			}
		}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) revokeConnector(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	st, ok := s.site(w, r, o)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.store.RevokeConnector(r.Context(), o, st, name); err != nil {
		storeErr(w, err, "connector")
		return
	}
	s.audit(r.Context(), actor, o.ID, "connector.revoke", st.Name+"/"+name, "")
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// renameOrg changes an organization's display name; its short name stays.
func (s *Server) renameOrg(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 {
		writeErr(w, http.StatusBadRequest, "name must be 1 to 200 characters")
		return
	}
	if in.Name != o.Name {
		if err := s.store.RenameOrg(r.Context(), o, in.Name); err != nil {
			storeErr(w, err, "organization")
			return
		}
		s.audit(r.Context(), actor, o.ID, "org.update", o.Slug, "name "+orNone(o.Name)+" -> "+in.Name)
	}
	o.Name = in.Name
	writeJSON(w, http.StatusOK, o)
}

// orgContents counts what an organization holds, for the console's warning
// before it is deleted.
func (s *Server) orgContents(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	c, err := s.store.CountOrg(r.Context(), o)
	if err != nil {
		storeErr(w, err, "organization")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// deleteOrg deletes an organization and everything in it. Its connectors'
// certificates are revoked and its sessions ended, so nothing of it works
// again, even if a new organization takes the same short name.
func (s *Server) deleteOrg(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	c, err := s.store.DeleteOrg(r.Context(), o)
	if err != nil {
		storeErr(w, err, "organization")
		return
	}
	s.audit(r.Context(), actor, "", "org.delete", o.Slug, orNone(o.Name)+": "+c.String())
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// deleteSite deletes an empty site.
func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	name := r.PathValue("site")
	err := s.store.DeleteSite(r.Context(), o, name)
	var inUse *store.SiteInUseError
	if errors.As(err, &inUse) {
		writeErr(w, http.StatusConflict, inUse.Error())
		return
	}
	if err != nil {
		storeErr(w, err, "site")
		return
	}
	s.audit(r.Context(), actor, o.ID, "site.delete", name, "")
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) revokeEdge(w http.ResponseWriter, r *http.Request, actor string) {
	name := r.PathValue("name")
	if err := s.store.RevokeEdge(r.Context(), name); err != nil {
		storeErr(w, err, "edge")
		return
	}
	s.audit(r.Context(), actor, "", "edge.revoke", name, "")
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// --- resources ---

var hostnamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// serverNamePattern is what may go into a TLS handshake as the server name:
// also a name without dots, which internal servers have.
var serverNamePattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)

func validateResource(in *api.Resource) error {
	if !pki.ValidName(in.Name) {
		return errors.New("name must be lowercase letters, digits and dashes")
	}
	if in.Label = strings.TrimSpace(in.Label); in.Label == in.Name {
		in.Label = ""
	}
	if utf8.RuneCountInString(in.Label) > 100 || strings.ContainsFunc(in.Label, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return errors.New("label must be at most 100 characters, on one line")
	}
	if !pki.ValidName(in.Site) {
		return errors.New("site is required")
	}
	host, port, err := net.SplitHostPort(in.Target)
	if err != nil || host == "" {
		return errors.New("target must be host:port")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return errors.New("target port must be 1-65535")
	}
	switch in.Type {
	case "", "http":
		in.Type = "http"
		in.Hostname = strings.ToLower(in.Hostname)
		if !hostnamePattern.MatchString(in.Hostname) {
			return errors.New("http resources need a valid hostname")
		}
		if in.ListenPort != 0 {
			return errors.New("listen_port is only for tcp and udp resources")
		}
		switch in.Access {
		case "":
			in.Access = "sso"
		case "sso", "public":
		default:
			return errors.New(`access must be "sso" or "public"`)
		}
		switch in.Scheme {
		case "":
			in.Scheme = "http"
		case "http", "https":
		default:
			return errors.New("scheme must be http or https")
		}
		if in.ServerName != "" && !serverNamePattern.MatchString(in.ServerName) {
			return errors.New("the server name must be a name such as nas.local")
		}
	case "tcp":
		in.Scheme = "http" // unused for tcp
		switch in.Access {
		case "", "sso":
			// Reached with "st access tcp <hostname>" through the edges'
			// HTTPS port, after signing in.
			in.Access = "sso"
			in.Hostname = strings.ToLower(in.Hostname)
			if !hostnamePattern.MatchString(in.Hostname) {
				return errors.New(`tcp resources behind sign-in need a hostname; for an open port on the edges set access "public" and listen_port`)
			}
			if in.ListenPort != 0 {
				return errors.New(`listen_port is only for public tcp resources; with sso, clients connect to the hostname`)
			}
		case "public":
			if in.ListenPort < 1 || in.ListenPort > 65535 {
				return errors.New("public tcp resources need listen_port 1-65535")
			}
			if in.Hostname != "" {
				return errors.New("public tcp resources have a listen_port, not a hostname")
			}
		default:
			return errors.New(`access must be "sso" or "public"`)
		}
	case "udp":
		in.Scheme = "http" // unused for udp
		switch {
		case in.Access != "public":
			return errors.New(`udp resources have no sign-in: set access "public", and allow_ips to limit who can reach it`)
		case in.ListenPort < 1 || in.ListenPort > 65535:
			return errors.New("udp resources need listen_port 1-65535")
		case in.ListenPort == 443:
			return errors.New("UDP port 443 is taken: connectors use it for their tunnels")
		case in.Hostname != "":
			return errors.New("udp resources have a listen_port, not a hostname")
		}
	default:
		return errors.New("type must be http, tcp or udp")
	}
	lists := len(in.AllowEmails) + len(in.AllowDomains) + len(in.AllowGroups) + len(in.AllowGuests) + len(in.AllowServiceTokens)
	if in.PIN != "" || in.PINID != "" {
		if in.PIN = cleanPIN(in.PIN); in.PIN != "" {
			if err := checkPIN(in.PIN); err != nil {
				return err
			}
		} else if in.PINID == "" {
			return errors.New("the PIN must have 8 to 64 digits or letters")
		}
		lists++
	}
	if in.Access != "sso" && (lists > 0 || in.PolicyOnly) {
		return errors.New("allow_emails, allow_domains, allow_groups, allow_guests, pin, allow_service_tokens and policy_only need access sso")
	}
	if in.PolicyOnly && lists > 0 {
		return errors.New("policy_only resources ignore allow lists and the PIN; leave them out")
	}
	if in.ShareConnections && in.Type != "http" {
		return errors.New("share_connections is for web services: others never share a connection")
	}
	if l := in.RateLimit; l != 0 && l != -1 && (l < api.MinRateLimit || l > api.MaxRateLimit) {
		return fmt.Errorf("rate_limit: want %d to %d requests a minute, 0 for the default or -1 for no limit", api.MinRateLimit, api.MaxRateLimit)
	}
	for i, a := range in.AllowIPs {
		p, err := parsePrefix(a)
		if err != nil {
			return fmt.Errorf("allow_ips: %q is not an address or CIDR", a)
		}
		in.AllowIPs[i] = p.String()
	}
	for _, t := range in.AllowServiceTokens {
		if !pki.ValidName(t) {
			return errors.New("allow_service_tokens: names are lowercase letters, digits and dashes")
		}
	}
	for i, e := range in.AllowEmails {
		in.AllowEmails[i] = strings.ToLower(strings.TrimSpace(e))
		if !strings.Contains(in.AllowEmails[i], "@") {
			return fmt.Errorf("allow_emails: %q is not an email address", e)
		}
	}
	for i, g := range in.AllowGuests {
		g = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(g), "@"))
		if in.AllowGuests[i] = g; !guestEmail.MatchString(g) && !hostnamePattern.MatchString(g) {
			return fmt.Errorf("allow_guests: %q is not an email address or a domain", g)
		}
	}
	for i, d := range in.AllowDomains {
		in.AllowDomains[i] = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if !hostnamePattern.MatchString(in.AllowDomains[i]) {
			return fmt.Errorf("allow_domains: %q is not a domain", d)
		}
	}
	for _, g := range in.AllowGroups {
		if strings.TrimSpace(g) == "" {
			return errors.New("allow_groups: empty group name")
		}
	}
	return nil
}

// parsePrefix reads an address or a CIDR; an address is a /32 or /128.
func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (s *Server) listResources(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListResources(r.Context(), o)
	if err != nil {
		storeErr(w, err, "resource")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) createResource(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in api.Resource
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	st, ok := s.checkResource(w, r, o, &in, "")
	if !ok {
		return
	}
	res, err := s.store.CreateResource(r.Context(), o, st, in)
	if err != nil {
		storeErr(w, err, "resource (name, hostname or listen port)")
		return
	}
	s.audit(r.Context(), actor, o.ID, "resource.create", res.Name, labelled(res)+res.Type+" "+res.Hostname+" -> "+st.Name+" "+res.Target)
	s.changed(r.Context())
	writeJSON(w, http.StatusCreated, res)
}

// checkTarget tries a resource's target through the built-in edge, so
// whoever publishes it sees at once whether it answers.
func (s *Server) checkTarget(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	res, err := s.store.GetResource(r.Context(), o, r.PathValue("name"))
	if err != nil {
		storeErr(w, err, "resource")
		return
	}
	e := s.localEdge.Load()
	if e == nil {
		writeJSON(w, http.StatusOK, api.ResourceCheck{Result: api.CheckUnavailable})
		return
	}
	writeJSON(w, http.StatusOK, (*e).Check(r.Context(), res))
}

// checkResource validates a resource to create or, with oldHost set to its
// current hostname, to update, and finds its site. On failure it has
// written the response.
func (s *Server) checkResource(w http.ResponseWriter, r *http.Request, o api.Organization, in *api.Resource, oldHost string) (api.Site, bool) {
	if err := validateResource(in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return api.Site{}, false
	}
	if len(in.AllowGuests) > 0 && s.cfg.SMTP == nil {
		writeErr(w, http.StatusBadRequest, "guests get their sign-in code by email, and email is not set up on this server: add smtp to its config, or leave out the guests")
		return api.Site{}, false
	}
	if in.Access == "sso" && s.cfg.AuthURL == "" {
		writeErr(w, http.StatusBadRequest, `access "sso" needs auth_url in the server config; use "public" or set it`)
		return api.Site{}, false
	}
	if h := strings.ToLower(in.Hostname); h != "" && (h == strings.ToLower(hostOnly(strings.TrimPrefix(s.cfg.AuthURL, "https://"))) || h == s.consoleHost) {
		writeErr(w, http.StatusBadRequest, "hostname is the login or console host")
		return api.Site{}, false
	}
	// A hostname the resource already has stays allowed, even if its
	// domain was removed since: editing other fields must not break.
	if in.Hostname != "" && in.Hostname != oldHost {
		why, err := s.hostnameAllowed(r.Context(), o, in.Hostname)
		if err != nil {
			storeErr(w, err, "domain")
			return api.Site{}, false
		}
		if why != "" {
			writeErr(w, http.StatusForbidden, why)
			return api.Site{}, false
		}
	}
	st, err := s.store.GetSite(r.Context(), o, in.Site)
	if err != nil {
		storeErr(w, err, "site")
		return api.Site{}, false
	}
	return st, true
}

// updateResource changes a resource in place. Its name and type stay:
// policies name resources, and the type decides between hostname and port.
func (s *Server) updateResource(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	old, err := s.store.GetResource(r.Context(), o, r.PathValue("name"))
	if err != nil {
		storeErr(w, err, "resource")
		return
	}
	var in api.Resource
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Name != "" && in.Name != old.Name {
		writeErr(w, http.StatusBadRequest, "a resource cannot be renamed: policies refer to it by name; change its label instead")
		return
	}
	if in.Type != "" && in.Type != old.Type {
		writeErr(w, http.StatusBadRequest, "a resource cannot change type; add a new one instead")
		return
	}
	in.Name, in.Type = old.Name, old.Type
	if in.PINID != "" { // keep the PIN, if it still has one
		in.PINID = old.PINID
	}
	in.Hostname = strings.ToLower(in.Hostname)
	st, ok := s.checkResource(w, r, o, &in, old.Hostname)
	if !ok {
		return
	}
	res, err := s.store.UpdateResource(r.Context(), o, st, in)
	if err != nil {
		storeErr(w, err, "resource (hostname or listen port)")
		return
	}
	if res.PINID != old.PINID {
		s.retirePIN(r.Context(), o, old)
	}
	changes := resourceChanges(old, res)
	if changes == "" {
		writeJSON(w, http.StatusOK, res)
		return
	}
	s.audit(r.Context(), actor, o.ID, "resource.update", res.Name, changes)
	s.changed(r.Context())
	writeJSON(w, http.StatusOK, res)
}

// labelled is what people call a resource, for the audit log, which
// otherwise has only its name.
func labelled(r api.Resource) string {
	if r.Label == "" {
		return ""
	}
	return strconv.Quote(r.Label) + " "
}

// resourceChanges says what an update changed, for the audit log.
func resourceChanges(a, b api.Resource) string {
	var out []string
	add := func(field, from, to string) {
		if from != to {
			out = append(out, field+" "+orNone(from)+" -> "+orNone(to))
		}
	}
	list := func(v []string) string { return strings.Join(v, ",") }
	add("label", a.Label, b.Label)
	add("site", a.Site, b.Site)
	add("hostname", a.Hostname, b.Hostname)
	add("port", portString(a.ListenPort), portString(b.ListenPort))
	add("target", a.Target, b.Target)
	add("scheme", a.Scheme, b.Scheme)
	add("server_name", a.ServerName, b.ServerName)
	add("insecure_skip_verify", strconv.FormatBool(a.InsecureSkipVerify), strconv.FormatBool(b.InsecureSkipVerify))
	add("access", a.Access, b.Access)
	add("policy_only", strconv.FormatBool(a.PolicyOnly), strconv.FormatBool(b.PolicyOnly))
	add("emails", list(a.AllowEmails), list(b.AllowEmails))
	add("domains", list(a.AllowDomains), list(b.AllowDomains))
	add("groups", list(a.AllowGroups), list(b.AllowGroups))
	add("guests", list(a.AllowGuests), list(b.AllowGuests))
	switch {
	case a.PINID == b.PINID:
	case a.PINID == "":
		out = append(out, "PIN set")
	case b.PINID == "":
		out = append(out, "PIN removed")
	default:
		out = append(out, "PIN changed")
	}
	add("service_tokens", list(a.AllowServiceTokens), list(b.AllowServiceTokens))
	add("ips", list(a.AllowIPs), list(b.AllowIPs))
	add("rate_limit", strconv.Itoa(a.RateLimit), strconv.Itoa(b.RateLimit))
	add("share_connections", strconv.FormatBool(a.ShareConnections), strconv.FormatBool(b.ShareConnections))
	return strings.Join(out, "; ")
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func portString(p int) string {
	if p == 0 {
		return ""
	}
	return strconv.Itoa(p)
}

func (s *Server) deleteResource(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	old, err := s.store.GetResource(r.Context(), o, name)
	if err == nil {
		err = s.store.DeleteResource(r.Context(), o, name)
	}
	if err != nil {
		storeErr(w, err, "resource")
		return
	}
	s.retirePIN(r.Context(), o, old)
	s.audit(r.Context(), actor, o.ID, "resource.delete", name, strings.TrimSpace(labelled(old)))
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// --- audit ---

func (s *Server) audit(ctx context.Context, actor, orgID, action, target, detail string) {
	if err := s.store.Audit(ctx, actor, orgID, action, target, detail); err != nil {
		s.log.Error("write audit event", "err", err)
	}
}

func auditLimit(r *http.Request) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n <= 0 || n > 2000 {
		return 100
	}
	return n
}

func (s *Server) listOrgAudit(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	ev, err := s.store.ListAudit(r.Context(), &o, auditLimit(r))
	if err != nil {
		storeErr(w, err, "audit")
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, _ string) {
	ev, err := s.store.ListAudit(r.Context(), nil, auditLimit(r))
	if err != nil {
		storeErr(w, err, "audit")
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

// --- machine API ---

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var in api.EnrollRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	csr, err := pki.ParseCSR([]byte(in.CSR))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	g, err := s.store.ConsumeEnrollmentToken(ctx, in.Token)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "enrollment token is invalid, expired or already used")
			return
		}
		storeErr(w, err, "token")
		return
	}
	resp := api.EnrollResponse{
		CA:         string(s.ca.CertPEM),
		SigningKey: base64.StdEncoding.EncodeToString(s.SigningPublicKey()),
		Kind:       g.Kind,
		Name:       g.Name,
	}
	var id pki.Identity
	var subjectID, orgID string
	switch g.Kind {
	case pki.KindConnector:
		id = pki.Identity{Kind: pki.KindConnector, Org: g.OrgSlug, Site: g.Site, Name: g.Name}
		subjectID, err = s.store.UpsertConnector(ctx, g.OrgID, g.SiteID, g.Name)
		orgID = g.OrgID
		resp.Org, resp.Site, resp.EdgeAddress = g.OrgSlug, g.Site, s.cfg.EdgeAddress
	case pki.KindEdge:
		id = pki.Identity{Kind: pki.KindEdge, Name: g.Name}
		subjectID, err = s.store.UpsertEdge(ctx, g.Name, g.Address)
	}
	if err != nil {
		storeErr(w, err, g.Kind)
		return
	}
	issued, err := s.ca.SignClient(csr.PublicKey, id, s.cfg.CertLifetime)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "issue certificate")
		return
	}
	if err := s.store.RecordCertificate(ctx, issued.Serial, g.Kind, subjectID, issued.NotAfter); err != nil {
		writeErr(w, http.StatusInternalServerError, "record certificate")
		return
	}
	resp.Certificate, resp.NotAfter = string(issued.PEM), issued.NotAfter
	s.audit(ctx, g.Kind+":"+id.String(), orgID, g.Kind+".enroll", id.String(), "serial "+issued.Serial)
	// Re-enrolling a revoked name reactivates it, which changes the
	// revocation list edges hold.
	s.changed(ctx)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request, m machine) {
	var in api.RenewRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	csr, err := pki.ParseCSR([]byte(in.CSR))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	issued, err := s.ca.SignClient(csr.PublicKey, m.id, s.cfg.CertLifetime)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "issue certificate")
		return
	}
	if err := s.store.RecordCertificate(r.Context(), issued.Serial, m.id.Kind, m.subjectID, issued.NotAfter); err != nil {
		writeErr(w, http.StatusInternalServerError, "record certificate")
		return
	}
	s.audit(r.Context(), m.id.Kind+":"+m.id.String(), m.orgID, m.id.Kind+".renew", m.id.String(), "serial "+issued.Serial)
	writeJSON(w, http.StatusOK, api.RenewResponse{Certificate: string(issued.PEM), NotAfter: issued.NotAfter})
}

func markCurrent(a *api.AgentStatus, current int64) {
	a.ConfigCurrent = a.ConfigVersion != nil && *a.ConfigVersion >= current
}

// agentReport reads what an edge or connector says about itself on a
// config poll: ?applied=<version>&error=<why the newest was rejected>&version=<software>.
// Agents from before reports existed send none: nil.
func agentReport(r *http.Request) *store.AgentReport {
	q := r.URL.Query()
	if !q.Has("applied") {
		return nil
	}
	v, err := strconv.ParseInt(q.Get("applied"), 10, 64)
	if err != nil || v < -1 {
		v = -1
	}
	rep := &store.AgentReport{ConfigVersion: v, ConfigError: clip(q.Get("error"), 500), Version: clip(q.Get("version"), 64)}
	if n, err := strconv.Atoi(q.Get("tunnels")); err == nil && n >= 0 && n < 1000 {
		rep.Tunnels = &n
	}
	if q.Has("edges") {
		rep.EdgeTunnels = map[string]int{}
		for _, part := range strings.Split(q.Get("edges"), ",") {
			name, count, _ := strings.Cut(part, ":")
			if n, err := strconv.Atoi(count); err == nil && n >= 0 && n < 1000 && pki.ValidName(name) && len(rep.EdgeTunnels) < 100 {
				rep.EdgeTunnels[name] = n
			}
		}
	}
	if q.Has("no_certs") {
		hosts := []string{}
		for _, h := range strings.Split(q.Get("no_certs"), ",") {
			if hostnamePattern.MatchString(h) && len(hosts) < 50 {
				hosts = append(hosts, h)
			}
		}
		rep.NoCerts = &hosts
	}
	return rep
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// longPoll waits until the config version is newer than ?after= or the wait
// ends. It returns false (after answering 204) when nothing changed.
func (s *Server) longPoll(w http.ResponseWriter, r *http.Request) bool {
	after, err := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	if err != nil {
		after = -1
	}
	wait := 50 * time.Second
	if v, err := strconv.Atoi(r.URL.Query().Get("wait")); err == nil && v >= 0 && v <= 60 {
		wait = time.Duration(v) * time.Second
	}
	if s.cfg.MaxPollWait > 0 && wait > s.cfg.MaxPollWait {
		wait = s.cfg.MaxPollWait
	}
	if s.notify.wait(r.Context(), after, wait) <= after {
		w.WriteHeader(http.StatusNoContent)
		return false
	}
	return true
}

func (s *Server) edgeConfig(w http.ResponseWriter, r *http.Request, m machine) {
	if m.id.Kind != pki.KindEdge {
		writeErr(w, http.StatusForbidden, "edges only")
		return
	}
	_ = s.store.TouchEdge(r.Context(), m.subjectID, agentReport(r))
	if !s.longPoll(w, r) {
		return
	}
	cfg, err := s.EdgeConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "build config")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) connectorAllowlist(w http.ResponseWriter, r *http.Request, m machine) {
	if m.id.Kind != pki.KindConnector {
		writeErr(w, http.StatusForbidden, "connectors only")
		return
	}
	_ = s.store.TouchConnector(r.Context(), m.subjectID, agentReport(r))
	if !s.longPoll(w, r) {
		return
	}
	v, err := s.store.ConfigVersion(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config version")
		return
	}
	targets, err := s.store.SiteTargets(r.Context(), m.orgID, m.siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "allowlist")
		return
	}
	edges, err := s.connectorEdges(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "edges")
		return
	}
	signed, err := api.SignAllowlist(s.signKey, api.Allowlist{
		Version: v, Org: m.id.Org, Site: m.id.Site, Targets: targets, Edges: edges, IssuedAt: time.Now().UTC(),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "sign allowlist")
		return
	}
	writeJSON(w, http.StatusOK, signed)
}

// --- single sign-on admin ---

func (s *Server) getIdP(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	p, own, err := s.identityProvider(r.Context(), o.ID)
	if err != nil {
		storeErr(w, err, "identity provider")
		return
	}
	p.ClientSecret, p.Staff = "", !own
	p.RedirectURI = s.callbackURL()
	if s.cfg.ConsoleURL != "" {
		p.ConsoleRedirectURI = s.consoleCallbackURL()
	}
	writeJSON(w, http.StatusOK, p)
}

// checkIdP validates a provider and checks it answers before saving, so
// typos show up now.
func (s *Server) checkIdP(ctx context.Context, in *api.IdentityProvider, own bool) error {
	in.Issuer = strings.TrimSpace(in.Issuer)
	in.SecretExpires = strings.TrimSpace(in.SecretExpires)
	if in.SecretExpires != "" {
		if _, err := time.Parse(time.DateOnly, in.SecretExpires); err != nil {
			return errors.New("secret_expires must be a date: YYYY-MM-DD")
		}
	}
	if !strings.HasPrefix(in.Issuer, "https://") || in.ClientID == "" {
		return errors.New("issuer (https://...) and client_id are required")
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := oidc.Discover(dctx, s.idpClient(own), oidc.Config{Issuer: in.Issuer, ClientID: in.ClientID})
	if errors.Is(err, notify.ErrBlocked) {
		return errors.New("the issuer is on a private or local address: the provider must allow that first, with allow_private_identity_providers in the server config")
	}
	return err
}

func (s *Server) putIdP(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	if s.cfg.AuthURL == "" {
		writeErr(w, http.StatusBadRequest, "set auth_url in the server config first")
		return
	}
	var in api.IdentityProvider
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkIdP(r.Context(), &in, true); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.PutIdentityProvider(r.Context(), o, in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r.Context(), actor, o.ID, "idp.put", in.Issuer, "client "+in.ClientID)
	s.getIdP(w, r, actor)
}

func (s *Server) deleteIdP(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteIdentityProvider(r.Context(), o.ID); err != nil {
		storeErr(w, err, "identity provider")
		return
	}
	s.audit(r.Context(), actor, o.ID, "idp.delete", "", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListUsers(r.Context(), o)
	if err != nil {
		storeErr(w, err, "user")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) revokeUserSessions(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	n, err := s.store.RevokeUserSessions(r.Context(), o, r.PathValue("id"))
	if err != nil {
		storeErr(w, err, "user")
		return
	}
	s.audit(r.Context(), actor, o.ID, "user.sessions.revoke", r.PathValue("id"), fmt.Sprintf("%d sessions; has to sign in again", n))
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// --- machine API: sessions ---

func (s *Server) redeemHandler(w http.ResponseWriter, r *http.Request, m machine) {
	if m.id.Kind != pki.KindEdge {
		writeErr(w, http.StatusForbidden, "edges only")
		return
	}
	var in api.RedeemRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := s.Redeem(r.Context(), in.Code, in.Verifier, in.Host)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) signOutHandler(w http.ResponseWriter, r *http.Request, m machine) {
	if m.id.Kind != pki.KindEdge {
		writeErr(w, http.StatusForbidden, "edges only")
		return
	}
	var in api.SignOutRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.SignOut(r.Context(), in.Token); err != nil {
		writeErr(w, http.StatusInternalServerError, "sign out")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- policies ---

func (s *Server) policySchema(w http.ResponseWriter, _ *http.Request, _ string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, policy.Schema)
}

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListPolicies(r.Context(), o)
	if err != nil {
		storeErr(w, err, "policy")
		return
	}
	for i := range list {
		checkPolicy(&list[i])
	}
	writeJSON(w, http.StatusOK, list)
}

// checkPolicy sets p.Error when a stored policy no longer validates.
func checkPolicy(p *api.Policy) {
	if _, err := policy.Parse(p.Name, p.Text); err != nil {
		p.Error = err.Error()
	}
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	p, err := s.store.GetPolicy(r.Context(), o, r.PathValue("name"))
	if err != nil {
		storeErr(w, err, "policy")
		return
	}
	checkPolicy(&p)
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in api.Policy
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		writeErr(w, http.StatusBadRequest, "name in the body does not match the URL")
		return
	}
	in.Name = name
	if !pki.ValidName(name) {
		writeErr(w, http.StatusBadRequest, "name must be lowercase letters, digits and dashes")
		return
	}
	if _, err := policy.Parse(name, in.Text); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid policy: "+err.Error())
		return
	}
	// The organization's whole set must still compile with it.
	if _, err := s.orgEngine(r.Context(), o, []api.Policy{in}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.store.PutPolicy(r.Context(), o, in)
	if err != nil {
		storeErr(w, err, "policy")
		return
	}
	action, status := "policy.update", http.StatusOK
	if created {
		action, status = "policy.create", http.StatusCreated
	}
	detail := ""
	if in.Disabled {
		detail = "disabled"
	}
	s.audit(r.Context(), actor, o.ID, action, name, detail)
	s.changed(r.Context())
	p, err := s.store.GetPolicy(r.Context(), o, name)
	if err != nil {
		storeErr(w, err, "policy")
		return
	}
	writeJSON(w, status, p)
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	if err := s.store.DeletePolicy(r.Context(), o, r.PathValue("name")); err != nil {
		storeErr(w, err, "policy")
		return
	}
	s.audit(r.Context(), actor, o.ID, "policy.delete", r.PathValue("name"), "")
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// testPolicy answers "would this user get in?" without anyone signing in,
// optionally with draft policies that are not saved.
func (s *Server) testPolicy(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in api.PolicyTest
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req := policy.Request{Method: in.Method, Path: in.Path, Time: time.Now()}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.Path == "" {
		req.Path = "/"
	}
	if in.IP != "" {
		a, err := netip.ParseAddr(in.IP)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "ip: "+err.Error())
			return
		}
		req.IP = a
	}
	if in.Time != "" {
		t, err := time.Parse(time.RFC3339, in.Time)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "time: "+err.Error())
			return
		}
		req.Time = t
	}
	for _, d := range in.WithPolicies {
		if !pki.ValidName(d.Name) {
			writeErr(w, http.StatusBadRequest, "with_policies: name must be lowercase letters, digits and dashes")
			return
		}
	}
	drafts := in.WithPolicies
	if t := in.WithTemplate; t != nil {
		if t.Name == "" {
			t.Name = "draft"
		}
		if err := completeTemplate(t); err != nil {
			writeErr(w, http.StatusBadRequest, "with_template: "+err.Error())
			return
		}
		if *t = policy.ForOrg(*t, o); t.Missing {
			writeErr(w, http.StatusBadRequest, "with_template: this organization has no office addresses, so the template does not apply to it")
			return
		}
		drafts = append(drafts, api.Policy{Name: policy.TemplatePolicyID(t.Name), Text: t.Text})
	}
	eng, err := s.orgEngine(r.Context(), o, drafts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.store.ListResources(r.Context(), o)
	if err != nil {
		storeErr(w, err, "resource")
		return
	}
	found := false
	for _, x := range res {
		found = found || (x.Name == in.Resource && x.Access == "sso")
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no sso resource named "+in.Resource)
		return
	}
	p := policy.Principal{ID: "policy-test", Email: in.Email, Name: in.Name, Groups: in.Groups, Guest: in.Guest}
	switch {
	case in.ServiceToken != "":
		if !pki.ValidName(in.ServiceToken) {
			writeErr(w, http.StatusBadRequest, "service_token must be a token name")
			return
		}
		p = policy.Principal{ServiceToken: in.ServiceToken}
	case in.Email == "":
		writeErr(w, http.StatusBadRequest, "email or service_token is required")
		return
	}
	dec := eng.Authorize(p, in.Resource, req)
	if dec.Policies == nil {
		dec.Policies = []string{}
	}
	writeJSON(w, http.StatusOK, api.PolicyTestResult{Allowed: dec.Allowed, Policies: dec.Policies, Errors: dec.Errors})
}
