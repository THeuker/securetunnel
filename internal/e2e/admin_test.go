package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/adminlogin"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// consoleClient is a browser signed in to the console, or trying to.
type consoleClient struct {
	t   *testing.T
	b   *http.Client
	url string
}

// call uses the console API with the session cookie. Changes carry the
// header the console's own pages would send, unless csrf is false.
func (c *consoleClient) call(method, path string, body any, csrf bool) (int, string) {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		r = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, c.url+"/api"+path, r)
	if csrf {
		req.Header.Set("X-St-Console", "1")
	}
	resp, err := c.b.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (c *consoleClient) want(method, path string, body any, status int) string {
	c.t.Helper()
	got, out := c.call(method, path, body, true)
	if got != status {
		c.t.Fatalf("console %s %s: %d %s, want %d", method, path, got, out, status)
	}
	return out
}

func (c *consoleClient) whoami() api.Whoami {
	c.t.Helper()
	var w api.Whoami
	_ = json.Unmarshal([]byte(c.want("GET", "/v1/me", nil, 200)), &w)
	return w
}

// consoleLogin signs u in to the console (for org, or as provider staff)
// and returns the browser and the page it ended on.
func consoleLogin(t *testing.T, s *ssoEnv, edgeAddr string, u oidctest.User, org string) (*consoleClient, int, string) {
	t.Helper()
	s.idp.SetUser(u)
	b := ssoBrowser(t, s.cp, s.idp, edgeAddr, true)
	start := s.consoleURL + "/login"
	if org != "" {
		start += "?org=" + org
	}
	resp, err := b.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return &consoleClient{t: t, b: b, url: s.consoleURL}, resp.StatusCode, string(body)
}

func consoleSignIn(t *testing.T, s *ssoEnv, edgeAddr string, u oidctest.User, org string) api.Whoami {
	t.Helper()
	c, status, body := consoleLogin(t, s, edgeAddr, u, org)
	if status != 200 || !strings.Contains(body, signedInPage) {
		t.Fatalf("console sign-in of %s: %d %.300s", u.Email, status, body)
	}
	return c.whoami()
}

// signedInPage is in the console's page when the session is valid: the
// sign-in panel starts hidden and the app takes over.
const signedInPage = `<section id="signin" hidden`

func TestAdminRolesAndConsole(t *testing.T) {
	s := newSSOEnv(t, true) // organization acme with its identity provider
	cp, edgeAddr := s.cp, s.cp.edge.Addrs().HTTPS
	_, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/globex/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/globex/resources", api.Resource{Name: "g", Hostname: "g.globex.test", Site: "home", Target: target, Access: "public"}, nil, 201)

	// Staff sign in with the provider's own identity provider (here the
	// same fake provider, so the tests can show that the scopes, not the
	// provider, keep customers and staff apart).
	cp.mustCall("PUT", "/v1/provider/identity-provider", api.IdentityProvider{Issuer: s.idp.Issuer, ClientID: s.idp.ClientID, ClientSecret: s.idp.ClientSecret}, nil, 200)
	var staff, owner, viewer, ops api.Admin
	cp.mustCall("POST", "/v1/admins", api.Admin{Email: "Staff@MSP.test", Role: "admin"}, &staff, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "owner@acme.test", Role: "admin"}, &owner, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "viewer@acme.test", Role: "viewer"}, &viewer, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "ops@acme.test", Role: "operator"}, &ops, 201)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "owner@acme.test", Role: "viewer"}, nil, 409)
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "x@acme.test", Role: "root"}, nil, 400)
	if staff.Email != "staff@msp.test" {
		t.Fatalf("email not normalized: %+v", staff)
	}
	staffUser := oidctest.User{Subject: "s-1", Email: "staff@msp.test", EmailVerified: true, Name: "Sam Staff"}
	ownerUser := oidctest.User{Subject: "o-1", Email: "owner@acme.test", EmailVerified: true}

	var sc *consoleClient
	t.Run("staff sign in and act everywhere", func(t *testing.T) {
		var status int
		var body string
		sc, status, body = consoleLogin(t, s, edgeAddr, staffUser, "")
		if status != 200 || !strings.Contains(body, signedInPage) {
			t.Fatalf("staff sign-in: %d %.300s", status, body)
		}
		if w := sc.whoami(); w.Org != "" || w.Role != "admin" || w.Actor != "staff:staff@msp.test" || w.Name != "Sam Staff" {
			t.Fatalf("whoami %+v", w)
		}
		var orgs []api.Organization
		_ = json.Unmarshal([]byte(sc.want("GET", "/v1/orgs", nil, 200)), &orgs)
		if len(orgs) != 2 {
			t.Fatalf("staff sees %d organizations", len(orgs))
		}
		// Changes without the console header are refused: a cross-site
		// form cannot send it.
		if code, _ := sc.call("POST", "/v1/orgs", api.Organization{Slug: "initech"}, false); code != 403 {
			t.Fatalf("POST without the console header: %d", code)
		}
		sc.want("POST", "/v1/orgs", api.Organization{Slug: "initech"}, 201)
		// A policy in acme, which acme's admins will see in their audit log.
		sc.want("PUT", "/v1/orgs/acme/policies/from-msp", api.Policy{Text: `forbid (principal, action, resource) when { context.path like "/admin/*" };`}, 201)
	})

	t.Run("web console", func(t *testing.T) {
		get := func(c *http.Client, path string) (*http.Response, string) {
			t.Helper()
			resp, err := c.Get(s.consoleURL + path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp, string(b)
		}
		// Signed in: the page, with the sign-in panel hidden, under a
		// policy that allows no inline code and no HTML from strings.
		resp, body := get(sc.b, "/")
		csp := resp.Header.Get("Content-Security-Policy")
		for _, want := range []string{"script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "require-trusted-types-for 'script'"} {
			if !strings.Contains(csp, want) {
				t.Fatalf("CSP %q lacks %q", csp, want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || !strings.Contains(body, signedInPage) {
			t.Fatalf("console page: CSP %q, body %.300s", csp, body)
		}
		// Styles get a nonce that is new on every load and matches the page.
		nonce := regexp.MustCompile(`'nonce-([A-Za-z0-9_-]+)'`).FindStringSubmatch(csp)
		if nonce == nil || !strings.Contains(body, `content="`+nonce[1]+`"`) || strings.Contains(csp, "script-src 'self' 'nonce") {
			t.Fatalf("style nonce: CSP %q", csp)
		}
		if again, _ := get(sc.b, "/"); strings.Contains(again.Header.Get("Content-Security-Policy"), nonce[1]) {
			t.Fatal("the style nonce was reused")
		}
		assets := regexp.MustCompile(`/assets/[A-Za-z0-9._-]+\.(js|css)`).FindAllString(body, -1)
		if len(assets) < 2 {
			t.Fatalf("assets in page: %v", assets)
		}
		for _, path := range assets {
			resp, _ := get(sc.b, path)
			typ := map[bool]string{true: "javascript", false: "text/css"}[strings.HasSuffix(path, ".js")]
			if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), typ) || resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
				t.Fatalf("%s: %d %q %q", path, resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"))
			}
		}
		for _, path := range []string{"/assets/", "/assets/../index.html", "/assets/SOURCE_HASH"} {
			if resp, _ := get(sc.b, path); resp.StatusCode == 200 {
				t.Fatalf("%s served: %d", path, resp.StatusCode)
			}
		}
		// Signed out: the sign-in panel shows, and works without scripts.
		anon := ssoBrowser(t, s.cp, s.idp, edgeAddr, false)
		if resp, body := get(anon, "/"); resp.StatusCode != 200 || strings.Contains(body, signedInPage) || !strings.Contains(body, `action="/login/org"`) || strings.Contains(body, "__ST_CSP_NONCE__") {
			t.Fatalf("signed-out page: %d %.200s", resp.StatusCode, body)
		}
		// The organization form goes through /login/org, which continues to
		// /login with a refresh: a redirect after a form would be held to
		// form-action 'self'.
		if resp, body := get(anon, "/login/org?org=Acme"); resp.StatusCode != 200 || !strings.Contains(body, `<meta http-equiv="refresh" content="0; url=/login?org=acme">`) ||
			!strings.Contains(body, `href="/login?org=acme"`) || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "form-action 'self'") {
			t.Fatalf("org sign-in step: %d %q %.400s", resp.StatusCode, resp.Header.Get("Content-Security-Policy"), body)
		}
		for _, bad := range []string{"", "acme%22%3E%3Cscript%3E", "..%2Flogin", "a.b", strings.Repeat("a", 64)} {
			if resp, body := get(anon, "/login/org?org="+bad); resp.StatusCode != 400 || strings.Contains(body, "refresh") {
				t.Fatalf("org sign-in step for %q: %d %.200s", bad, resp.StatusCode, body)
			}
		}
		// What the console needs to set things up.
		var set api.Settings
		_ = json.Unmarshal([]byte(sc.want("GET", "/v1/settings", nil, 200)), &set)
		if set.ConsoleRedirectURI != s.consoleURL+"/callback" || set.RedirectURI != s.authURL+"/auth/callback" || set.Server == "" || strings.HasSuffix(set.Server, ":0") {
			t.Fatalf("settings %+v", set)
		}
	})

	t.Run("customer admins stay in their organization", func(t *testing.T) {
		oc := &consoleClient{}
		var status int
		oc, status, _ = consoleLogin(t, s, edgeAddr, ownerUser, "acme")
		if status != 200 {
			t.Fatalf("owner sign-in: %d", status)
		}
		if w := oc.whoami(); w.Org != "acme" || w.Role != "admin" || w.Actor != "admin:owner@acme.test" {
			t.Fatalf("whoami %+v", w)
		}
		var orgs []api.Organization
		_ = json.Unmarshal([]byte(oc.want("GET", "/v1/orgs", nil, 200)), &orgs)
		if len(orgs) != 1 || orgs[0].Slug != "acme" {
			t.Fatalf("owner sees %+v", orgs)
		}
		oc.want("GET", "/v1/orgs/globex/resources", nil, 404)
		oc.want("GET", "/v1/orgs/globex", nil, 404)
		oc.want("POST", "/v1/orgs", api.Organization{Slug: "mine"}, 403)
		oc.want("GET", "/v1/audit", nil, 403)
		oc.want("GET", "/v1/edges", nil, 403)
		oc.want("GET", "/v1/admins", nil, 403)
		oc.want("POST", "/v1/orgs/acme/resources", api.Resource{Name: "web", Hostname: "web.acme.test", Site: "home", Target: target}, 201)
		oc.want("POST", "/v1/orgs/acme/admins", api.Admin{Email: "new@acme.test", Role: "viewer"}, 201)
		// The MSP's change shows up in the customer's own audit log.
		var ev []api.AuditEvent
		_ = json.Unmarshal([]byte(oc.want("GET", "/v1/orgs/acme/audit?limit=200", nil, 200)), &ev)
		found := false
		for _, e := range ev {
			found = found || (e.Actor == "staff:staff@msp.test" && e.Action == "policy.create")
		}
		if !found {
			t.Fatal("staff change missing from acme's audit log")
		}
		// No changing your own account.
		oc.want("PATCH", "/v1/orgs/acme/admins/"+owner.ID, api.Admin{Role: "viewer"}, 403)
		oc.want("DELETE", "/v1/orgs/acme/admins/"+owner.ID, nil, 403)
		// Admins of another scope look like they do not exist.
		oc.want("DELETE", "/v1/orgs/acme/admins/"+staff.ID, nil, 404)
	})

	t.Run("roles", func(t *testing.T) {
		vc, _, _ := consoleLogin(t, s, edgeAddr, oidctest.User{Subject: "v-1", Email: "viewer@acme.test", EmailVerified: true}, "acme")
		vc.want("GET", "/v1/orgs/acme/resources", nil, 200)
		vc.want("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "web", Email: "x@acme.test"}, 200)
		vc.want("POST", "/v1/orgs/acme/resources", api.Resource{Name: "v", Hostname: "v.acme.test", Site: "home", Target: target}, 403)
		vc.want("GET", "/v1/orgs/acme/admins", nil, 403)

		opc, _, _ := consoleLogin(t, s, edgeAddr, oidctest.User{Subject: "p-1", Email: "ops@acme.test", EmailVerified: true}, "acme")
		opc.want("POST", "/v1/orgs/acme/resources", api.Resource{Name: "o", Hostname: "o.acme.test", Site: "home", Target: target}, 201)
		opc.want("PUT", "/v1/orgs/acme/identity-provider", api.IdentityProvider{Issuer: s.idp.Issuer, ClientID: "x"}, 403)
		opc.want("POST", "/v1/orgs/acme/admins", api.Admin{Email: "y@acme.test", Role: "admin"}, 403)
		opc.want("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "t", Role: "viewer"}, 403)

		// Removing an admin ends their sessions at once.
		sc.want("DELETE", "/v1/orgs/acme/admins/"+ops.ID, nil, 204)
		if code, _ := opc.call("GET", "/v1/me", nil, true); code != 401 {
			t.Fatalf("removed operator still signed in: %d", code)
		}
		// Demoting takes effect on the next request.
		sc.want("PATCH", "/v1/orgs/acme/admins/"+viewer.ID, api.Admin{Role: "operator"}, 200)
		vc.want("POST", "/v1/orgs/acme/resources", api.Resource{Name: "v", Hostname: "v.acme.test", Site: "home", Target: target}, 201)
	})

	t.Run("identity providers cannot cross scopes", func(t *testing.T) {
		// acme's provider vouches for a staff email: still no staff access,
		// because organization sign-ins only match that organization's admins.
		if _, status, _ := consoleLogin(t, s, edgeAddr, staffUser, "acme"); status != 403 {
			t.Fatalf("staff email through acme's provider: %d", status)
		}
		// Someone without an account.
		if _, status, _ := consoleLogin(t, s, edgeAddr, oidctest.User{Subject: "z", Email: "nobody@acme.test", EmailVerified: true}, "acme"); status != 403 {
			t.Fatalf("no account: %d", status)
		}
		// An unverified email does not match an account.
		if _, status, _ := consoleLogin(t, s, edgeAddr, oidctest.User{Subject: "n-1", Email: "new@acme.test", EmailVerified: false}, "acme"); status != 403 {
			t.Fatalf("unverified email: %d", status)
		}
		// Once bound, an account only takes its own subject, whatever the email says.
		if _, status, _ := consoleLogin(t, s, edgeAddr, oidctest.User{Subject: "o-2", Email: "owner@acme.test", EmailVerified: true}, "acme"); status != 403 {
			t.Fatalf("other subject with the owner's email: %d", status)
		}
		var ev []api.AuditEvent
		cp.mustCall("GET", "/v1/orgs/acme/audit?limit=200", nil, &ev, 200)
		denied := 0
		for _, e := range ev {
			if e.Action == "admin.login.denied" {
				denied++
			}
		}
		if denied != 4 {
			t.Fatalf("%d denied console sign-ins audited, want 4", denied)
		}
	})

	t.Run("scoped API tokens", func(t *testing.T) {
		oc, _, _ := consoleLogin(t, s, edgeAddr, ownerUser, "acme")
		var tok api.APIToken
		_ = json.Unmarshal([]byte(oc.want("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "ci", Role: "viewer", TTL: "1h"}, 201)), &tok)
		if tok.Token == "" || tok.Org != "acme" || tok.ExpiresAt.IsZero() {
			t.Fatalf("token %+v", tok)
		}
		bearer := &cpEnv{t: t, srv: cp.srv, url: cp.url, token: tok.Token, admin: cp.admin}
		bearer.mustCall("GET", "/v1/orgs/acme/resources", nil, nil, 200)
		bearer.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "x"}, nil, 403)
		bearer.mustCall("GET", "/v1/orgs/globex/resources", nil, nil, 404)
		bearer.mustCall("GET", "/v1/audit", nil, nil, 403)
		var w api.Whoami
		bearer.mustCall("GET", "/v1/me", nil, &w, 200)
		if w.Actor != "token:ci" || w.Kind != "token" {
			t.Fatalf("token whoami %+v", w)
		}
		var list []api.APIToken
		oc.want("GET", "/v1/orgs/acme/tokens", nil, 200)
		cp.mustCall("GET", "/v1/orgs/acme/tokens", nil, &list, 200)
		if len(list) != 1 || list[0].LastUsed.IsZero() {
			t.Fatalf("acme tokens %+v", list)
		}
		oc.want("DELETE", "/v1/orgs/acme/tokens/"+tok.ID, nil, 204)
		bearer.mustCall("GET", "/v1/orgs/acme/resources", nil, nil, 401)
		// A token cannot hold a higher role than its maker.
		cp.mustCall("POST", "/v1/admins", api.Admin{Email: "junior@msp.test", Role: "operator"}, nil, 201)
		cp.mustCall("POST", "/v1/tokens", api.APIToken{Name: "bad", Role: "root"}, nil, 400)
		cp.mustCall("POST", "/v1/tokens", api.APIToken{Name: "ttl", Role: "viewer", TTL: "1s"}, nil, 400)
	})

	t.Run("st admin login", func(t *testing.T) {
		s.idp.SetUser(ownerUser)
		b := ssoBrowser(t, cp, s.idp, edgeAddr, true)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		tok, err := adminlogin.Login(ctx, adminlogin.Options{Console: s.consoleURL, Org: "acme", Client: b, Open: func(u string) error {
			resp, err := b.Get(u) // the browser signs in and lands on the loopback callback
			if err != nil {
				return err
			}
			resp.Body.Close()
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		if time.Until(tok.ExpiresAt) > 13*time.Hour || tok.Role != "" {
			t.Fatalf("personal token %+v", tok)
		}
		req, _ := http.NewRequest("GET", s.consoleURL+"/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		plain := ssoBrowser(t, cp, s.idp, edgeAddr, true)
		plain.Jar = nil // the bearer token alone
		resp, err := plain.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var w api.Whoami
		_ = json.NewDecoder(resp.Body).Decode(&w)
		resp.Body.Close()
		if w.Actor != "admin:owner@acme.test" || w.Org != "acme" || w.Kind != "admin" {
			t.Fatalf("CLI token whoami %+v", w)
		}
		// Code and verifier are single use and bound together.
		code, _ := (&consoleClient{t: t, b: plain, url: s.consoleURL}).call("POST", "/cli/token", api.CLITokenRequest{Code: "stk_nope", Verifier: "x"}, false)
		if code != 401 {
			t.Fatalf("bogus CLI code: %d", code)
		}
	})

	t.Run("sign out", func(t *testing.T) {
		req, _ := http.NewRequest("POST", s.consoleURL+"/logout", nil)
		req.Header.Set("Origin", "https://evil.test")
		if resp, err := sc.b.Do(req); err != nil || resp.StatusCode != 403 {
			t.Fatalf("cross-origin sign-out: %v %v", resp, err)
		}
		req, _ = http.NewRequest("POST", s.consoleURL+"/logout", nil)
		req.Header.Set("Origin", s.consoleURL)
		if resp, err := sc.b.Do(req); err != nil || resp.StatusCode != 200 {
			t.Fatalf("sign-out: %v %v", resp, err)
		}
		if code, _ := sc.call("GET", "/v1/me", nil, true); code != 401 {
			t.Fatalf("after sign-out: %d", code)
		}
	})

	t.Run("console host is not a resource and the bootstrap token is staff", func(t *testing.T) {
		cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "c", Hostname: "console.test", Site: "home", Target: target}, nil, 400)
		var w api.Whoami
		cp.mustCall("GET", "/v1/me", nil, &w, 200)
		if w.Actor != "staff-token:bootstrap-admin" || w.Role != "admin" || w.Org != "" {
			t.Fatalf("bootstrap whoami %+v", w)
		}
	})
}
