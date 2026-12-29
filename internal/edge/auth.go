package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/page"
	"github.com/THeuker/securetunnel/internal/policy"
)

const (
	// sessionCookie is host-only by construction: browsers accept a
	// __Host- cookie only with Secure, Path=/ and no Domain.
	sessionCookie = "__Host-st_session"
	// IdentityHeader carries a signed JWT about the signed-in user to apps.
	IdentityHeader   = "X-St-Identity"
	identityLifetime = 60 * time.Second
	callbackPath     = "/.st/auth/callback"
	logoutPath       = "/.st/auth/logout"
)

type identityCtxKey struct{}

// authorize runs before an SSO route is proxied. It returns false when it
// has answered the request itself (a redirect, an error, or the sign-in
// endpoints under /.st/auth/).
func (e *Edge) authorize(w http.ResponseWriter, req *http.Request, rt *httpRoute) (*http.Request, bool) {
	e.mu.RLock()
	authURL, sessRevoked, svcTokens := e.authURL, e.sessRevoked, e.svcTokens
	key, hasKey := e.idKeys[rt.Org]
	eng := e.engines[rt.Org]
	e.mu.RUnlock()
	if e.cfg.Auth == nil || e.cfg.SessionKey == nil || authURL == "" || !hasKey {
		page.Write(w, http.StatusServiceUnavailable, "Sign-in unavailable", "This edge has no sign-in service configured.")
		return nil, false
	}
	host := strings.ToLower(hostOnly(req.Host))
	switch req.URL.Path {
	case callbackPath:
		if wait := e.overSignIn(req.RemoteAddr); wait > 0 {
			e.tooMany(w, req, rt, wait, reasonSignIns)
			return nil, false
		}
		e.authCallback(w, req, host)
		return nil, false
	case logoutPath:
		if c, err := req.Cookie(sessionCookie); err == nil {
			if err := e.cfg.Auth.SignOut(req.Context(), c.Value); err != nil {
				e.log.Warn("sign out", "err", err)
			}
			forgetApp(w, req, host)
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, req, authURL+"/auth/signed-out", http.StatusFound)
		return nil, false
	}

	now := time.Now()
	var ip netip.Addr
	if ap, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		ip = ap.Addr()
	}

	// A service token, if presented, is the only credential looked at: a
	// bad one is refused, never retried as a browser session.
	var svc serviceToken
	var claims api.SessionClaims
	if secret, present := takeServiceToken(req.Header); present {
		t, ok := checkServiceToken(svcTokens, secret, rt.Org, now)
		if wait := e.limits.guess(rt.Org, ip, secret, ok, now); wait > 0 {
			e.tooMany(w, req, rt, wait, reasonGuesses)
			return nil, false
		}
		if !ok {
			visitOf(req.Context()).refused(reasonToken)
			e.log.Info("service token refused", "org", rt.Org, "resource", rt.Name, "client", ip.String())
			http.Error(w, "invalid or expired service token", http.StatusUnauthorized)
			return nil, false
		}
		svc = t
	} else {
		ok := false
		if c, err := req.Cookie(sessionCookie); err == nil {
			cl, err := api.VerifySession(e.cfg.SessionKey, c.Value)
			ok = err == nil && (cl.Kind == api.SessionApp || cl.Kind == api.SessionGuest) && cl.Host == host && cl.Org == rt.Org && !sessRevoked[cl.SID] && !eng.OldPIN(rt.Name, cl.Subject)
			claims = cl
			if err == nil && cl.Host == host && cl.Org == rt.Org && e.sessionEnded(rt, cl) {
				forgetApp(w, req, host)
			}
		}
		if !ok {
			// Signing in cannot help when nobody gets in from here.
			if e.refusesEveryone(rt, policy.Request{Method: req.Method, Path: req.URL.Path, IP: ip, Time: now}, eng, w, host, visitOf(req.Context())) {
				return nil, false
			}
			if wait := e.overLimit(&rt.Route, "", ip); wait > 0 {
				e.tooMany(w, req, rt, wait, reasonLimit)
				return nil, false
			}
			if req.Method != http.MethodGet && req.Method != http.MethodHead || req.Header.Get("Upgrade") != "" {
				// A form sent after the session ended. It never reached the app.
				page.Error(w, req, http.StatusUnauthorized, "Sign-in required - 401 unauthorized",
					"You are no longer signed in, so what you sent did not reach "+host+". Open the page again to sign in.", "sign-in required")
				return nil, false
			}
			rd := "https://" + req.Host + req.URL.RequestURI()
			http.Redirect(w, req, authURL+"/auth/start?rd="+url.QueryEscape(rd), http.StatusFound)
			return nil, false
		}
	}
	principal := policy.Principal{ID: claims.User, Email: claims.Email, Name: claims.Name, Subject: claims.Subject, Groups: claims.Groups, Guest: claims.Kind == api.SessionGuest}
	who, visitor := firstNonEmpty(claims.Email, claims.Subject), "user "+claims.User
	if principal.Guest {
		who, visitor = guestLabel(claims), guestVisitor(claims)
	}
	if svc.name != "" {
		principal, who, visitor = policy.Principal{ServiceToken: svc.name}, "service token "+svc.name, "token "+svc.id
	}
	visitOf(req.Context()).who = who
	// Whoever signs in again starts with new connections to the app.
	visitOf(req.Context()).session = visitor + " " + claims.SID
	if svc.name == "" {
		visitOf(req.Context()).claims = claims
	}
	if wait := e.overLimit(&rt.Route, visitor, ip); wait > 0 {
		e.tooMany(w, req, rt, wait, reasonLimit)
		return nil, false
	}
	if eng == nil {
		visitOf(req.Context()).failed(reasonEngine)
		page.Write(w, http.StatusServiceUnavailable, "Access check failed", "Access rules for this organization could not be loaded.")
		return nil, false
	}
	dec := eng.Authorize(principal, rt.Name, policy.Request{Method: req.Method, Path: req.URL.Path, IP: ip, Time: now})
	if !dec.Allowed {
		visitOf(req.Context()).refused(dec.Refusal(rt.Name))
		e.counters.countDenied(rt.Org, rt.Name)
		e.log.Info("access denied", "org", rt.Org, "resource", rt.Name, "user", who,
			"method", req.Method, "path", req.URL.Path, "client", ip.String(), "policies", dec.Policies, "errors", dec.Errors)
		if svc.name != "" {
			http.Error(w, "this service token may not use this resource", http.StatusForbidden)
			return nil, false
		}
		why := "you do not have access to this page on " + host + "."
		if slices.Contains(dec.Policies, policy.AddressPolicyID(rt.Name)) {
			why = host + " cannot be opened from this network."
		}
		page.Write(w, http.StatusForbidden, page.NoAccess, "You are signed in as "+firstNonEmpty(claims.Email, claims.Name, claims.Subject)+", but "+why)
		return nil, false
	}

	idClaims := map[string]any{
		"iss": authURL + "/o/" + rt.Org, "aud": host, "sub": claims.User, "org": rt.Org,
		"email": claims.Email, "name": claims.Name, "groups": claims.Groups, "idp_sub": claims.Subject,
		"iat": now.Unix(), "nbf": now.Add(-5 * time.Second).Unix(), "exp": now.Add(identityLifetime).Unix(),
	}
	if principal.Guest {
		idClaims["guest"] = true
	}
	if svc.name != "" {
		e.uses.note(svc.org, svc.name, now)
		// Apps tell machines from people by the service_token claim.
		idClaims = map[string]any{
			"iss": authURL + "/o/" + rt.Org, "aud": host, "sub": svc.id, "org": rt.Org,
			"name": svc.name, "service_token": svc.name,
			"iat": now.Unix(), "nbf": now.Add(-5 * time.Second).Unix(), "exp": now.Add(identityLifetime).Unix(),
		}
	}
	tok, err := oidc.SignES256(key.key, key.kid, idClaims)
	if err != nil {
		http.Error(w, "identity token", http.StatusInternalServerError)
		return nil, false
	}
	// The app never sees the session cookie.
	removeCookie(req.Header, sessionCookie)
	return req.WithContext(context.WithValue(req.Context(), identityCtxKey{}, tok)), true
}

// guestLabel names a guest in logs.
func guestLabel(c api.SessionClaims) string {
	if api.PINResource(c.Subject) != "" {
		return api.PINVisitor
	}
	return "guest " + firstNonEmpty(c.Email, c.Subject)
}

// guestVisitor is whose requests count together. Everyone with a PIN is the
// same user, so they count by address: "".
func guestVisitor(c api.SessionClaims) string {
	if api.PINResource(c.Subject) != "" {
		return ""
	}
	return "user " + c.User
}

// refusesEveryone answers a request without a session that the rules refuse
// whoever signs in, and says whether it did.
func (e *Edge) refusesEveryone(rt *httpRoute, req policy.Request, eng *policy.Engine, w http.ResponseWriter, host string, v *visit) bool {
	why := e.whyNobody(rt, req, eng, host, v)
	if why == "" {
		return false
	}
	page.Write(w, http.StatusForbidden, page.NoAccess, why)
	return true
}

// whyNobody returns why the rules refuse a request whoever signs in, or ""
// when that depends on the user.
func (e *Edge) whyNobody(rt *httpRoute, req policy.Request, eng *policy.Engine, host string, v *visit) string {
	if eng == nil {
		return ""
	}
	refused, network := eng.RefusesEveryone(rt.Name, req)
	if !refused {
		return ""
	}
	e.counters.countDenied(rt.Org, rt.Name)
	e.log.Info("access denied before sign-in", "org", rt.Org, "resource", rt.Name, "method", req.Method, "path", req.Path, "client", req.IP.String())
	v.refused(reasonNobody)
	if network {
		v.refused(reasonAddress)
		return host + " cannot be opened from this network."
	}
	return "You do not have access to this page on " + host + "."
}

func (e *Edge) authCallback(w http.ResponseWriter, req *http.Request, host string) {
	q := req.URL.Query()
	rd := q.Get("rd")
	// Only paths on this host: no //evil.test or \\evil.test.
	if !strings.HasPrefix(rd, "/") || strings.HasPrefix(rd, "//") || strings.HasPrefix(rd, "/\\") {
		rd = "/"
	}
	ctx, cancel := context.WithTimeout(req.Context(), 15*time.Second)
	defer cancel()
	resp, err := e.cfg.Auth.Redeem(ctx, q.Get("code"), "", host)
	if err != nil {
		e.log.Warn("sign-in code rejected", "host", host, "err", err)
		page.Write(w, http.StatusUnauthorized, "Sign-in failed", "This sign-in link is invalid or has expired. Open the application again to sign in.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: resp.Token, Path: "/", MaxAge: int(time.Until(resp.ExpiresAt) / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if resp.Clean {
		forgetApp(w, req, host)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, req, rd, http.StatusFound)
}

func removeCookie(h http.Header, name string) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	var keep []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if p == "" || strings.HasPrefix(p, name+"=") {
				continue
			}
			keep = append(keep, p)
		}
	}
	h.Del("Cookie")
	if len(keep) > 0 {
		h.Set("Cookie", strings.Join(keep, "; "))
	}
}

func parseECKey(keyPEM string) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(keyPEM))
	if b == nil {
		return nil, errors.New("no PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return ek, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
