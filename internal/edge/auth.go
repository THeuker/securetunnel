package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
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

	noAccess = "No access - 403 forbidden" // the title of a refusal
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
		authPage(w, http.StatusServiceUnavailable, "Sign-in unavailable", "This edge has no sign-in service configured.")
		return nil, false
	}
	host := strings.ToLower(hostOnly(req.Host))
	switch req.URL.Path {
	case callbackPath:
		e.authCallback(w, req, host)
		return nil, false
	case logoutPath:
		if c, err := req.Cookie(sessionCookie); err == nil {
			if err := e.cfg.Auth.SignOut(req.Context(), c.Value); err != nil {
				e.log.Warn("sign out", "err", err)
			}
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
		if !ok {
			e.log.Info("service token refused", "org", rt.Org, "resource", rt.Name, "client", ip.String())
			http.Error(w, "invalid or expired service token", http.StatusUnauthorized)
			return nil, false
		}
		svc = t
	} else {
		ok := false
		if c, err := req.Cookie(sessionCookie); err == nil {
			cl, err := api.VerifySession(e.cfg.SessionKey, c.Value)
			ok = err == nil && cl.Kind == api.SessionApp && cl.Host == host && cl.Org == rt.Org && !sessRevoked[cl.SID]
			claims = cl
		}
		if !ok {
			// Signing in cannot help when nobody gets in from here.
			if e.refusesEveryone(rt, policy.Request{Method: req.Method, Path: req.URL.Path, IP: ip, Time: now}, eng, w, host) {
				return nil, false
			}
			if req.Method != http.MethodGet && req.Method != http.MethodHead || req.Header.Get("Upgrade") != "" {
				http.Error(w, "sign-in required", http.StatusUnauthorized)
				return nil, false
			}
			rd := "https://" + req.Host + req.URL.RequestURI()
			http.Redirect(w, req, authURL+"/auth/start?rd="+url.QueryEscape(rd), http.StatusFound)
			return nil, false
		}
	}
	if eng == nil {
		authPage(w, http.StatusServiceUnavailable, "Access check failed", "Access rules for this organization could not be loaded.")
		return nil, false
	}
	principal := policy.Principal{ID: claims.User, Email: claims.Email, Name: claims.Name, Subject: claims.Subject, Groups: claims.Groups}
	who := firstNonEmpty(claims.Email, claims.Subject)
	if svc.name != "" {
		principal, who = policy.Principal{ServiceToken: svc.name}, "service token "+svc.name
	}
	dec := eng.Authorize(principal, rt.Name, policy.Request{Method: req.Method, Path: req.URL.Path, IP: ip, Time: now})
	if !dec.Allowed {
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
		authPage(w, http.StatusForbidden, noAccess, "You are signed in as "+firstNonEmpty(claims.Email, claims.Name, claims.Subject)+", but "+why)
		return nil, false
	}

	idClaims := map[string]any{
		"iss": authURL + "/o/" + rt.Org, "aud": host, "sub": claims.User, "org": rt.Org,
		"email": claims.Email, "name": claims.Name, "groups": claims.Groups, "idp_sub": claims.Subject,
		"iat": now.Unix(), "nbf": now.Add(-5 * time.Second).Unix(), "exp": now.Add(identityLifetime).Unix(),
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

// refusesEveryone answers a request without a session that the rules refuse
// whoever signs in, and says whether it did.
func (e *Edge) refusesEveryone(rt *httpRoute, req policy.Request, eng *policy.Engine, w http.ResponseWriter, host string) bool {
	why := e.whyNobody(rt, req, eng, host)
	if why == "" {
		return false
	}
	authPage(w, http.StatusForbidden, noAccess, why)
	return true
}

// whyNobody returns why the rules refuse a request whoever signs in, or ""
// when that depends on the user.
func (e *Edge) whyNobody(rt *httpRoute, req policy.Request, eng *policy.Engine, host string) string {
	if eng == nil {
		return ""
	}
	refused, network := eng.RefusesEveryone(rt.Name, req)
	if !refused {
		return ""
	}
	e.counters.countDenied(rt.Org, rt.Name)
	e.log.Info("access denied before sign-in", "org", rt.Org, "resource", rt.Name, "method", req.Method, "path", req.Path, "client", req.IP.String())
	if network {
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
		authPage(w, http.StatusUnauthorized, "Sign-in failed", "This sign-in link is invalid or has expired. Open the application again to sign in.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: resp.Token, Path: "/", MaxAge: int(time.Until(resp.ExpiresAt) / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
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

func authPage(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>%s</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}h1{font-size:1.4rem}</style>
<h1>%s</h1><p>%s</p></html>`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(msg))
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
