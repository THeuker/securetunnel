package controlplane

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/notify"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/page"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/store"
)

// The login flow, served on the login host (auth_url) by every edge:
//
//  1. An edge sees a request for an SSO resource without a valid session
//     cookie and redirects to /auth/start?rd=<original URL>.
//  2. /auth/start finds the resource's organization. If the browser has a
//     central session for it, skip to 5; otherwise redirect to the
//     organization's identity provider (code flow with PKCE, state bound to
//     this browser by a cookie).
//  3. The provider redirects to /auth/callback; the control plane exchanges
//     the code and verifies the ID token.
//  4. It records the user, starts a session and sets the central session
//     cookie on the login host.
//  5. If the resource's rules let the user in, it issues a one-time code
//     (60 s) and redirects to https://<app host>/.st/auth/callback.
//  6. The edge redeems the code for a session cookie scoped to that host
//     only, and redirects to the original path.
//
// Cookies never cross hostnames, so one app cannot read another's session.
//
// "st access login <host>" for a TCP resource runs the same flow from
// https://<host>/.st/auth/cli with a loopback port, a state and a PKCE
// challenge. In step 5 the code goes to http://127.0.0.1:<port>/callback
// instead, and the command redeems it at the edge with its verifier for a
// session token on that host, which it sends with every connection.

const (
	// cliLoginPath on a TCP resource's hostname starts "st access login".
	cliLoginPath  = "/.st/auth/cli"
	loginCookie   = "st_login"
	codeLifetime  = 60 * time.Second
	stateLifetime = 10 * time.Minute
	maxGroups     = 64 // keeps session cookies well under browser limits
)

// The __Host- prefix makes browsers refuse the cookie unless it is Secure,
// has Path=/ and no Domain: it can only ever belong to the login host.
func centralCookie(org string) string { return "__Host-st_auth_" + org }

// ErrInvalidCode is returned by Redeem for unknown, expired, reused or
// misdirected codes, and for users no longer allowed in.
var ErrInvalidCode = errors.New("login code is invalid, expired or already used")

func (s *Server) authRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/start", s.authStart)
	mux.HandleFunc("GET /auth/callback", s.authCallback)
	mux.HandleFunc("POST /auth/email", s.guestEmail)
	mux.HandleFunc("POST /auth/email/code", s.guestCode)
	mux.HandleFunc("POST /auth/pin", s.enterPIN)
	mux.HandleFunc("GET /auth/signed-out", func(w http.ResponseWriter, r *http.Request) {
		page.Write(w, http.StatusOK, "Signed out", "You have been signed out.")
	})
	mux.HandleFunc("GET /o/{org}/jwks.json", s.jwks)
}

// ServeAuth serves the login and console hosts. An embedded edge calls it
// directly; remote edges proxy to the control plane API, keeping the Host.
func (s *Server) ServeAuth(w http.ResponseWriter, r *http.Request) {
	if s.isConsole(r) {
		s.consoleMux.ServeHTTP(w, r)
		return
	}
	s.authMux.ServeHTTP(w, r)
}

func (s *Server) authStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rd, res, ok := s.redirectTarget(ctx, w, r.URL.Query().Get("rd"))
	if !ok {
		return
	}
	org, err := s.store.GetOrg(ctx, res.Org)
	if err != nil {
		page.Write(w, http.StatusNotFound, "Unknown application", "This application does not exist.")
		return
	}
	// account is whoever chose to sign in with an account, not as a guest.
	account := r.URL.Query().Get("with") == "account"
	var again time.Time // set to have the provider ask for a new sign-in
	// Already signed in to this organization on the login host?
	if c, err := r.Cookie(centralCookie(org.Slug)); err == nil {
		if claims, err := api.VerifySession(s.SigningPublicKey(), c.Value); err == nil && claims.Kind == api.SessionCentral && claims.Org == org.Slug {
			if ss, err := s.store.ActiveSession(ctx, claims.SID); err == nil && ss.OrgID == org.ID &&
				// A guest of another service may have an account for this one.
				(!ss.User.Guest || !account && policy.GuestOf(res, principalOf(ss.User))) {
				s.finishLogin(w, r, ss, res, rd)
				return
			} else if err != nil {
				// Saves whoever was signed out everywhere a detour.
				if v, err := s.judgeSignIn(ctx, r, org, &oidc.Claims{Subject: claims.Subject}, again); err == nil && v == signInAgain {
					again = time.Now()
				}
			}
		}
	}
	// Signing in cannot help when nobody gets in from here. Edges check this
	// too; ones before v0.1.8 do not. An error shows after sign-in.
	if eng, err := s.orgEngine(ctx, org, nil); err == nil {
		if refused, network := eng.RefusesEveryone(res.Name, s.accessRequest(r, rd)); refused {
			why := "You do not have access to " + res.Hostname + "."
			if network {
				why = res.Hostname + " cannot be opened from this network."
			}
			page.Write(w, http.StatusForbidden, page.NoAccess, why)
			return
		}
	}
	if (s.takesGuests(res) || res.PINID != "") && !account {
		s.guestStart(w, r, org, res, rd)
		return
	}
	prov, err := s.provider(ctx, org.ID)
	if err != nil {
		s.log.Warn("sign-in unavailable", "org", org.Slug, "err", err)
		page.Write(w, http.StatusServiceUnavailable, "Sign-in unavailable", "Single sign-on is not set up for this organization, or its identity provider cannot be reached.")
		return
	}
	s.startLogin(w, r, prov, store.LoginState{OrgID: org.ID, Redirect: rd.String(), Again: again})
}

// startLogin remembers a sign-in and sends the browser to the identity
// provider.
func (s *Server) startLogin(w http.ResponseWriter, r *http.Request, prov *oidc.Provider, ls store.LoginState) {
	state, nonce, browser := oidc.RandomString(24), oidc.RandomString(24), oidc.RandomString(24)
	verifier, challenge := oidc.NewPKCE()
	ls.Nonce, ls.Verifier = nonce, verifier
	if err := s.store.SaveLoginState(r.Context(), state, browser, ls, stateLifetime); err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not start sign-in.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: browser, Path: "/auth/callback", MaxAge: int(stateLifetime / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, prov.AuthCodeURL(s.callbackURL(), state, nonce, challenge, !ls.Again.IsZero()), http.StatusFound)
}

func (s *Server) authCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		page.Write(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider reported: "+e+" "+q.Get("error_description"))
		return
	}
	bc, err := r.Cookie(loginCookie)
	if err != nil {
		page.Write(w, http.StatusBadRequest, "Sign-in expired", "Your sign-in took too long or started in another browser. Open the application again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Path: "/auth/callback", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	ls, err := s.store.TakeLoginState(ctx, q.Get("state"), bc.Value)
	if err != nil {
		page.Write(w, http.StatusBadRequest, "Sign-in expired", "Your sign-in took too long or started in another browser. Open the application again.")
		return
	}
	org, err := s.store.GetOrgByID(ctx, ls.OrgID)
	if err != nil {
		page.Write(w, http.StatusNotFound, "Unknown organization", "This organization no longer exists.")
		return
	}
	prov, err := s.provider(ctx, org.ID)
	if err != nil {
		page.Write(w, http.StatusServiceUnavailable, "Sign-in unavailable", "The identity provider cannot be reached.")
		return
	}
	claims, err := prov.Exchange(ctx, q.Get("code"), s.callbackURL(), ls.Verifier, ls.Nonce)
	if err != nil {
		s.log.Warn("sign-in rejected", "org", org.Slug, "err", err)
		s.audit(ctx, "anonymous", org.ID, "user.login.failed", "", err.Error())
		page.Write(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider's answer could not be verified.")
		return
	}
	if strings.HasPrefix(claims.Subject, api.GuestSubject) {
		s.audit(ctx, "anonymous", org.ID, "user.login.failed", "", "the subject is reserved for guests")
		page.Write(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider's answer could not be verified.")
		return
	}
	verdict, err := s.judgeSignIn(ctx, r, org, claims, ls.Again)
	switch {
	case err != nil:
		page.Write(w, http.StatusInternalServerError, "Error", "Could not check the sign-in.")
		return
	case verdict == signInAgain:
		s.startLogin(w, r, prov, store.LoginState{OrgID: org.ID, Redirect: ls.Redirect, Again: time.Now()})
		return
	case verdict == signInStale:
		s.audit(ctx, "anonymous", org.ID, "user.login.failed", firstNonEmpty(claims.Email, claims.Subject), "the identity provider did not ask for a new sign-in")
		page.Write(w, http.StatusUnauthorized, "Sign in again", staleSignIn)
		return
	}
	groups := claims.Groups
	if len(groups) > maxGroups {
		groups = groups[:maxGroups]
	}
	u, err := s.store.UpsertUser(ctx, org.ID, org.Slug, claims.Subject, claims.Email, claims.Name, groups)
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not record the sign-in.")
		return
	}
	sid, exp, err := s.store.CreateSession(ctx, org.ID, u.ID, s.cfg.SessionLifetime, !ls.Again.IsZero())
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not start a session.")
		return
	}
	s.audit(ctx, "user:"+userLabel(u), org.ID, "user.login", userLabel(u), "")
	s.setCentral(w, org, u, sid, exp)
	if !ls.Again.IsZero() {
		s.setAgain(w, org, u.ID, ls.Again)
	}

	rd, res, ok := s.redirectTarget(ctx, w, ls.Redirect)
	if !ok {
		return
	}
	ss, err := s.store.ActiveSession(ctx, sid)
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Session not found.")
		return
	}
	s.finishLogin(w, r, ss, res, rd)
}

// setCentral gives the browser its session on the login host.
func (s *Server) setCentral(w http.ResponseWriter, org api.Organization, u api.User, sid string, exp time.Time) {
	central := api.SignSession(s.signKey, api.SessionClaims{SID: sid, Kind: api.SessionCentral, Org: org.Slug, User: u.ID, Subject: u.Subject,
		Email: u.Email, Name: u.Name, Expires: exp.Unix()})
	http.SetCookie(w, &http.Cookie{Name: centralCookie(org.Slug), Value: central, Path: "/", MaxAge: int(time.Until(exp) / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// finishLogin checks the resource's rules and hands a one-time code to the
// app host.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, ss store.Session, res api.Resource, rd *url.URL) {
	if res.Org != ss.OrgSlug {
		page.Write(w, http.StatusForbidden, page.NoAccess, "This application belongs to another organization.")
		return
	}
	cli := rd.Path == cliLoginPath
	if res.Type == "tcp" && !cli {
		page.Write(w, http.StatusBadRequest, "Use st access", res.Hostname+" is a TCP resource. Connect with: st access tcp "+res.Hostname)
		return
	}
	var port int
	var state, challenge string
	if cli {
		q := rd.Query()
		var err error
		port, err = strconv.Atoi(q.Get("port"))
		state, challenge = q.Get("state"), q.Get("challenge")
		if res.Type != "tcp" || err != nil || port < 1024 || port > 65535 || !challengePattern.MatchString(challenge) || len(state) < 16 || len(state) > 128 {
			page.Write(w, http.StatusBadRequest, "Bad request", "This sign-in link is not valid. Run st access login again.")
			return
		}
	}
	dec, err := s.decide(r.Context(), ss, res, s.accessRequest(r, rd))
	if err != nil {
		s.log.Error("policy evaluation", "org", ss.OrgSlug, "err", err)
		page.Write(w, http.StatusServiceUnavailable, "Access check failed", "Access rules for this organization could not be evaluated.")
		return
	}
	if !dec.Allowed {
		s.audit(r.Context(), "user:"+userLabel(ss.User), ss.OrgID, "access.denied", res.Name, res.Hostname+" "+strings.Join(dec.Policies, ","))
		s.logRefusal(r, ss, res, rd, dec)
		why := "you do not have access to " + res.Hostname + "."
		if slices.Contains(dec.Policies, policy.AddressPolicyID(res.Name)) {
			why = res.Hostname + " cannot be opened from this network."
		}
		page.Write(w, http.StatusForbidden, page.NoAccess, "You are signed in as "+userLabel(ss.User)+", but "+why)
		return
	}
	code, err := s.store.CreateAuthCode(r.Context(), ss.ID, res.Hostname, challenge, codeLifetime)
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not finish sign-in.")
		return
	}
	if cli {
		s.audit(r.Context(), "user:"+userLabel(ss.User), ss.OrgID, "user.access.cli", res.Name, res.Hostname)
		back := url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port), Path: "/callback",
			RawQuery: url.Values{"code": {code}, "state": {state}}.Encode()}
		http.Redirect(w, r, back.String(), http.StatusFound)
		return
	}
	back := rd.EscapedPath()
	if back == "" {
		back = "/"
	}
	if rd.RawQuery != "" {
		back += "?" + rd.RawQuery
	}
	target := url.URL{Scheme: "https", Host: rd.Host, Path: "/.st/auth/callback",
		RawQuery: url.Values{"code": {code}, "rd": {back}}.Encode()}
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// redirectTarget validates where a login returns to: an https URL on the
// hostname of an SSO resource. Anything else would make the login host an
// open redirector.
func (s *Server) redirectTarget(ctx context.Context, w http.ResponseWriter, raw string) (*url.URL, api.Resource, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		page.Write(w, http.StatusBadRequest, "Bad request", "Missing or invalid return address.")
		return nil, api.Resource{}, false
	}
	res, err := s.store.ResourceByHostname(ctx, strings.ToLower(u.Hostname()))
	if err != nil || res.Access != "sso" {
		page.Write(w, http.StatusBadRequest, "Bad request", "The return address is not an application protected by sign-in.")
		return nil, api.Resource{}, false
	}
	return u, res, true
}

// accessRequest is the request to the resource that a sign-in is for.
func (s *Server) accessRequest(r *http.Request, rd *url.URL) policy.Request {
	req := policy.Request{Method: http.MethodGet, Path: rd.Path, IP: s.clientIP(r), Time: time.Now()}
	if rd.Path == cliLoginPath {
		req.Method, req.Path = "CONNECT", "/"
	}
	return req
}

// decide evaluates the organization's policies for a signed-in user.
func (s *Server) decide(ctx context.Context, ss store.Session, res api.Resource, req policy.Request) (policy.Decision, error) {
	org, err := s.store.GetOrg(ctx, res.Org)
	if err != nil {
		return policy.Decision{}, err
	}
	eng, err := s.orgEngine(ctx, org, nil)
	if err != nil {
		return policy.Decision{}, err
	}
	return eng.Authorize(principalOf(ss.User), res.Name, req), nil
}

func principalOf(u api.User) policy.Principal {
	return policy.Principal{ID: u.ID, Email: u.Email, Name: u.Name, Subject: u.Subject, Groups: u.Groups, Guest: u.Guest}
}

// orgEngine compiles an organization's resources and policies; drafts
// replace saved policies of the same name.
func (s *Server) orgEngine(ctx context.Context, org api.Organization, drafts []api.Policy) (*policy.Engine, error) {
	resources, err := s.store.ListResources(ctx, org)
	if err != nil {
		return nil, err
	}
	saved, err := s.store.ListPolicies(ctx, org)
	if err != nil {
		return nil, err
	}
	templates, err := s.orgTemplates(ctx, org)
	if err != nil {
		return nil, err
	}
	for _, t := range templates {
		if t.Missing {
			continue
		}
		saved = append(saved, api.Policy{Name: policy.TemplatePolicyID(t.Name), Text: t.Text})
	}
	byName := map[string]int{}
	for i, p := range saved {
		byName[p.Name] = i
	}
	for _, d := range drafts {
		if i, ok := byName[d.Name]; ok {
			saved[i] = d
		} else {
			saved = append(saved, d)
		}
	}
	return policy.Build(resources, append(saved, policy.AddressRules(resources)...))
}

// clientIP is the browser's address. Behind a remote edge it is the last
// X-Forwarded-For hop, trusted only on connections authenticated with an
// edge certificate.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		if id, err := pki.ParseIdentity(r.TLS.VerifiedChains[0][0]); err == nil && id.Kind == pki.KindEdge {
			if v := r.Header.Values("X-Forwarded-For"); len(v) > 0 {
				hops := strings.Split(v[len(v)-1], ",")
				if a, err := netip.ParseAddr(strings.TrimSpace(hops[len(hops)-1])); err == nil {
					return a
				}
			}
		}
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr()
}

// Redeem trades a one-time code for an app session token on host. A code
// issued to "st access login" needs the verifier of its PKCE challenge; a
// browser's code must come without one. Either way the code is used up.
func (s *Server) Redeem(ctx context.Context, code, verifier, host string) (api.RedeemResponse, error) {
	host = strings.ToLower(hostOnly(host))
	sid, challenge, err := s.store.RedeemAuthCode(ctx, code, host)
	if err != nil {
		return api.RedeemResponse{}, ErrInvalidCode
	}
	if (challenge == "") != (verifier == "") {
		return api.RedeemResponse{}, ErrInvalidCode
	}
	if challenge != "" {
		sum := sha256.Sum256([]byte(verifier))
		if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) != 1 {
			return api.RedeemResponse{}, ErrInvalidCode
		}
	}
	ss, err := s.store.ActiveSession(ctx, sid)
	if err != nil {
		return api.RedeemResponse{}, ErrInvalidCode
	}
	res, err := s.store.ResourceByHostname(ctx, host)
	// Access itself is decided by the edge on every request, with the
	// request's own path, method and address.
	if err != nil || res.Access != "sso" || res.Org != ss.OrgSlug || (res.Type == "tcp") != (challenge != "") {
		return api.RedeemResponse{}, ErrInvalidCode
	}
	kind := api.SessionApp
	if ss.User.Guest {
		kind = api.SessionGuest
	}
	tok := api.SignSession(s.signKey, api.SessionClaims{SID: ss.ID, Kind: kind, Org: ss.OrgSlug, Host: host,
		User: ss.User.ID, Subject: ss.User.Subject, Email: ss.User.Email, Name: ss.User.Name, Groups: ss.User.Groups, Expires: ss.Expires.Unix()})
	return api.RedeemResponse{Token: tok, ExpiresAt: ss.Expires, Clean: ss.Clean}, nil
}

// SignOut ends the session a token belongs to, on every host.
func (s *Server) SignOut(ctx context.Context, token string) error {
	c, err := api.VerifySession(s.SigningPublicKey(), token)
	if err != nil {
		return nil // nothing valid to end
	}
	if err := s.store.RevokeSession(ctx, c.SID); err != nil {
		return err
	}
	org, _ := s.store.GetOrg(ctx, c.Org)
	s.audit(ctx, "user:"+firstNonEmpty(c.Email, c.Subject), org.ID, "user.logout", firstNonEmpty(c.Email, c.Subject), "")
	s.changed(ctx)
	return nil
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.AllIdentityKeys(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "keys")
		return
	}
	set := oidc.JWKS{Keys: []oidc.JWK{}}
	for _, k := range keys {
		if k.Org != r.PathValue("org") {
			continue
		}
		pk, err := store.ParseECKey(k.PrivateKey)
		if err != nil {
			continue
		}
		set.Keys = append(set.Keys, oidc.ECPublicJWK(&pk.PublicKey, k.Kid))
	}
	if len(set.Keys) == 0 {
		writeErr(w, http.StatusNotFound, "unknown organization")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, set)
}

// --- identity provider cache ---

type providerCache struct {
	mu sync.Mutex
	m  map[string]cachedProvider // by org ID
}

type cachedProvider struct {
	cfg  oidc.Config
	prov *oidc.Provider
}

// identityProvider returns the settings to sign in to an organization with,
// or with orgID "" for staff. An organization without its own that is set to
// use staff sign-in gets the provider's. own says the organization entered
// them itself.
func (s *Server) identityProvider(ctx context.Context, orgID string) (idp api.IdentityProvider, own bool, err error) {
	if orgID != "" {
		idp, err = s.store.IdentityProvider(ctx, orgID)
		if !errors.Is(err, store.ErrNotFound) {
			return idp, true, err
		}
		org, oerr := s.store.GetOrgByID(ctx, orgID)
		if oerr != nil || !org.StaffSignIn {
			return idp, true, err
		}
	}
	idp, err = s.store.ProviderIdentityProvider(ctx)
	return idp, false, err
}

// idpClient is the HTTP client for an identity provider. Ones that
// organizations enter themselves are kept off private addresses.
func (s *Server) idpClient(own bool) *http.Client {
	if own && !s.cfg.AllowPrivateIdentityProviders {
		return s.guarded
	}
	return s.cfg.HTTPClient
}

// warnPrivateProviders says at start which organizations cannot sign in
// because their identity provider is on a private address, which releases
// before 0.1.6 allowed.
func (s *Server) warnPrivateProviders() {
	if s.cfg.AllowPrivateIdentityProviders {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	orgs, err := s.store.ListOrgs(ctx)
	if err != nil {
		return
	}
	for _, o := range orgs {
		idp, err := s.store.IdentityProvider(ctx, o.ID)
		if err != nil {
			continue
		}
		u, err := url.Parse(idp.Issuer)
		if err != nil {
			continue
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
		if err != nil {
			continue
		}
		if slices.ContainsFunc(addrs, notify.Blocked) {
			s.log.Warn("sign-in is refused: this organization's identity provider is on a private address; if you trust it, set allow_private_identity_providers: true in the server config",
				"org", o.Slug, "issuer", idp.Issuer)
		}
	}
}

// provider returns an organization's OIDC provider, or with orgID "" the
// provider's own, for staff.
func (s *Server) provider(ctx context.Context, orgID string) (*oidc.Provider, error) {
	idp, own, err := s.identityProvider(ctx, orgID)
	if err != nil {
		return nil, err
	}
	cfg := oidc.Config{Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret, Scopes: idp.Scopes, GroupsClaim: idp.GroupsClaim}
	s.providers.mu.Lock()
	defer s.providers.mu.Unlock()
	if c, ok := s.providers.m[orgID]; ok && slices.Equal(c.cfg.Scopes, cfg.Scopes) &&
		c.cfg.Issuer == cfg.Issuer && c.cfg.ClientID == cfg.ClientID && c.cfg.ClientSecret == cfg.ClientSecret && c.cfg.GroupsClaim == cfg.GroupsClaim {
		return c.prov, nil
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := oidc.Discover(dctx, s.idpClient(own), cfg)
	if err != nil {
		return nil, err
	}
	s.providers.m[orgID] = cachedProvider{cfg: cfg, prov: p}
	return p, nil
}

func (s *Server) callbackURL() string { return s.cfg.AuthURL + "/auth/callback" }

// --- helpers ---

func userLabel(u api.User) string { return firstNonEmpty(u.Email, u.Name, u.Subject) }

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
