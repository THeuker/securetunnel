package e2e

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

const (
	staffMFA = "/v1/provider/identity-provider/mfa"
	acmeMFA  = "/v1/orgs/acme/identity-provider/mfa"
)

func newMFAEnv(t *testing.T) (s *ssoEnv, edgeAddr string) {
	s = newSSOEnv(t, true)
	s.cp.mustCall("PUT", "/v1/provider/identity-provider", s.provider(), nil, 200)
	for _, e := range []string{"sam@msp.test", "noor@msp.test"} {
		s.cp.mustCall("POST", "/v1/admins", api.Admin{Email: e, Role: "admin"}, nil, 201)
	}
	s.cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "ana@acme.test", Role: "admin"}, nil, 201)
	return s, s.cp.edge.Addrs().HTTPS
}

func person(subject, email string, methods ...string) oidctest.User {
	return oidctest.User{Subject: subject, Email: email, EmailVerified: true, Methods: methods}
}

func (s *ssoEnv) audited(t *testing.T, path, action, detail string) {
	t.Helper()
	var events []api.AuditEvent
	s.cp.mustCall("GET", path, nil, &events, 200)
	for _, e := range events {
		if e.Action == action && strings.Contains(e.Detail, detail) {
			return
		}
	}
	t.Errorf("no %s with %q in %s", action, detail, path)
}

func TestRequireMFAOfStaff(t *testing.T) {
	s, edge := newMFAEnv(t)
	cp := s.cp
	in := func(u oidctest.User, org string, status int, text string) *consoleClient {
		t.Helper()
		c, got, body := consoleLogin(t, s, edge, u, org)
		if got != status || !strings.Contains(body, text) {
			t.Fatalf("sign-in of %s %q: %d %.600s", u.Email, u.Methods, got, body)
		}
		return c
	}
	noor := in(person("s-2", "noor@msp.test", "pwd"), "", 200, signedInPage)
	silent := in(person("s-1", "sam@msp.test"), "", 200, signedInPage)
	ana := in(person("a-1", "ana@acme.test", "pwd"), "acme", 200, signedInPage)

	// Only someone who came in with MFA can turn it on, in the console.
	noor.want("PUT", staffMFA, api.RequireMFA{Required: true}, 409)
	silent.want("PUT", staffMFA, api.RequireMFA{Required: true}, 409)
	cp.mustCall("PUT", staffMFA, api.RequireMFA{Required: true}, nil, 409) // an API token
	ana.want("PUT", staffMFA, api.RequireMFA{Required: true}, 403)

	sam := in(person("s-1", "sam@msp.test", "fido", "mfa"), "", 200, signedInPage)
	if me := sam.whoami(); !me.MFA || strings.Join(me.Methods, " ") != "fido mfa" {
		t.Fatalf("whoami %+v", me)
	}
	var personal, automation api.APIToken
	_ = json.Unmarshal([]byte(noor.want("POST", "/v1/me/tokens", api.APIToken{Name: "laptop"}, 201)), &personal)
	cp.mustCall("POST", "/v1/tokens", api.APIToken{Name: "script", Role: "viewer"}, &automation, 201)
	with := func(token string) int {
		req, _ := http.NewRequest("GET", s.consoleURL+"/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := ssoBrowser(t, cp, s.idp, edge, true).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if a, b := with(personal.Token), with(automation.Token); a != 200 || b != 200 {
		t.Fatalf("tokens before: %d %d", a, b)
	}
	sam.want("PUT", staffMFA, api.RequireMFA{Required: true}, 200)

	// Who came in without it is out; who used it, other organizations and
	// API tokens are not.
	noor.want("GET", "/v1/me", nil, 401)
	silent.want("GET", "/v1/me", nil, 401)
	sam.want("GET", "/v1/me", nil, 200)
	ana.want("GET", "/v1/me", nil, 200)
	cp.mustCall("GET", "/v1/me", nil, nil, 200)
	if a, b := with(personal.Token), with(automation.Token); a != 401 || b != 200 {
		t.Errorf("personal token %d, want 401; API token %d, want 200", a, b)
	}

	in(person("s-2", "noor@msp.test", "pwd"), "", 403, "says you signed in without it")
	in(person("s-2", "noor@msp.test"), "", 403, "did not say whether you used it")
	s.audited(t, "/v1/audit", "admin.login.denied", "without MFA: pwd")
	s.audited(t, "/v1/audit", "admin.login.denied", "did not say")
	s.audited(t, "/v1/audit", "provider.idp.mfa", "required")
	in(person("s-2", "noor@msp.test", "pwd", "mfa"), "", 200, signedInPage)
	in(person("a-1", "ana@acme.test", "pwd"), "acme", 200, signedInPage)

	// A new client secret leaves it on. Another registration is refused.
	cp.mustCall("PUT", "/v1/provider/identity-provider", s.provider(), nil, 200)
	other := s.provider()
	other.ClientID = "another"
	cp.mustCall("PUT", "/v1/provider/identity-provider", other, nil, 409)
	var idp api.IdentityProvider
	cp.mustCall("GET", "/v1/provider/identity-provider", nil, &idp, 200)
	if !idp.RequireMFA || idp.ClientID != s.idp.ClientID {
		t.Fatalf("after a new secret: %+v", idp)
	}

	// Off again, everyone gets in. After another registration, the word of
	// the last one no longer counts.
	cp.mustCall("PUT", staffMFA, api.RequireMFA{}, nil, 200)
	in(person("s-2", "noor@msp.test", "pwd"), "", 200, signedInPage)
	cp.mustCall("PUT", "/v1/provider/identity-provider", other, nil, 200)
	if me := sam.whoami(); me.MFA {
		t.Error("MFA at another registration still counts")
	}
	sam.want("PUT", staffMFA, api.RequireMFA{Required: true}, 409)
}

func TestRequireMFAOfAnOrganization(t *testing.T) {
	s, edge := newMFAEnv(t)
	cp := s.cp
	ana, _, _ := consoleLogin(t, s, edge, person("a-1", "ana@acme.test", "pwd"), "acme")
	ana.want("PUT", acmeMFA, api.RequireMFA{Required: true}, 409)
	sam, _, _ := consoleLogin(t, s, edge, person("s-1", "sam@msp.test"), "")

	// Staff may for a customer: they are not the ones it can lock out.
	sam.want("PUT", acmeMFA, api.RequireMFA{Required: true}, 200)
	s.audited(t, "/v1/orgs/acme/audit", "idp.mfa", "required")
	ana.want("GET", "/v1/me", nil, 401)
	sam.want("GET", "/v1/me", nil, 200)
	if _, c, _ := consoleLogin(t, s, edge, person("a-1", "ana@acme.test", "pwd"), "acme"); c != 403 {
		t.Errorf("admin without MFA: %d", c)
	}
	ana, c, _ := consoleLogin(t, s, edge, person("a-1", "ana@acme.test", "pwd", "mfa"), "acme")
	if c != 200 {
		t.Fatalf("admin with MFA: %d", c)
	}
	// They can turn it off and, having used it, on.
	ana.want("PUT", acmeMFA, api.RequireMFA{}, 200)
	ana.want("PUT", acmeMFA, api.RequireMFA{Required: true}, 200)

	// It is about the console: people who open a service are not asked.
	_, target := newRecorder(t)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "mail", Hostname: "mail.acme.test", Site: "home", Target: target}, nil, 201)
	s.idp.SetUser(person("u-9", "user@acme.test", "pwd"))
	eventually(t, "a user without MFA opens a service", func() bool {
		resp, _ := fetch(t, ssoBrowser(t, cp, s.idp, edge, true), s.app("mail.acme.test")+"/")
		return resp.StatusCode == 200
	})

	// An organization on staff sign-in follows what is required there.
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "own"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/own/admins", api.Admin{Email: "olga@msp.test", Role: "admin"}, nil, 201)
	cp.mustCall("PUT", "/v1/orgs/own/staff-sign-in", map[string]bool{"enabled": true}, nil, 204)
	olga, c, _ := consoleLogin(t, s, edge, person("o-1", "olga@msp.test"), "own")
	if c != 200 {
		t.Fatalf("admin on staff sign-in: %d", c)
	}
	cp.mustCall("PUT", "/v1/orgs/own/identity-provider/mfa", api.RequireMFA{Required: true}, nil, 400)
	boss, _, _ := consoleLogin(t, s, edge, person("s-1", "sam@msp.test", "mfa"), "")
	boss.want("PUT", staffMFA, api.RequireMFA{Required: true}, 200)
	olga.want("GET", "/v1/me", nil, 401)
	if _, c, _ := consoleLogin(t, s, edge, person("o-1", "olga@msp.test"), "own"); c != 403 {
		t.Errorf("admin on staff sign-in without MFA: %d", c)
	}
	ana.want("GET", "/v1/me", nil, 200)
}
