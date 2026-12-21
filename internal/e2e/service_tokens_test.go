package e2e

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

// machineGet makes one request with the given headers and no cookies, and
// returns the status. Redirects are not followed.
func machineGet(t *testing.T, base *http.Client, u string, hdr map[string]string) int {
	t.Helper()
	c := *base
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, _ := http.NewRequest("GET", u, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func TestServiceTokensEndToEnd(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	rec, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "api", Hostname: "api.acme.test", Site: "home", Target: target, AllowServiceTokens: []string{"ci"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "www", Hostname: "www.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	for _, bad := range []api.Resource{
		{Name: "x", Hostname: "x.acme.test", Site: "home", Target: target, Access: "public", AllowServiceTokens: []string{"ci"}},
		{Name: "x", Hostname: "x.acme.test", Site: "home", Target: target, PolicyOnly: true, AllowServiceTokens: []string{"ci"}},
		{Name: "x", Hostname: "x.acme.test", Site: "home", Target: target, AllowServiceTokens: []string{"Not Valid"}},
	} {
		cp.mustCall("POST", "/v1/orgs/acme/resources", bad, nil, 400)
	}
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)

	var ci, other api.ServiceToken
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "ci", TTL: "720h"}, &ci, 201)
	if !strings.HasPrefix(ci.Token, "sts_") || ci.ExpiresAt.IsZero() || ci.Org != "acme" {
		t.Fatalf("created token: %+v", ci)
	}
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "ci"}, nil, 409)
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "Bad Name"}, nil, 400)
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "short", TTL: "1s"}, nil, 400)
	cp.mustCall("POST", "/v1/orgs/globex/service-tokens", api.ServiceToken{Name: "ci"}, &other, 201)
	var list []api.ServiceToken
	cp.mustCall("GET", "/v1/orgs/acme/service-tokens", nil, &list, 200)
	if len(list) != 1 || list[0].Token != "" || list[0].Name != "ci" || !list[0].LastUsed.IsZero() {
		t.Fatalf("listed tokens: %+v", list)
	}

	c := ssoBrowser(t, cp, s.idp, cp.edge.Addrs().HTTPS, false)
	api_, app := s.app("api.acme.test"), s.app("app.acme.test")
	withToken := map[string]string{"X-St-Service-Token": ci.Token}
	eventually(t, "service token admitted", func() bool { return machineGet(t, c, api_+"/v1/things", withToken) == 200 })

	t.Run("the app never sees the token, and learns which token it was", func(t *testing.T) {
		h := rec.header()
		if h.Get("X-St-Service-Token") != "" || h.Get("Authorization") != "" {
			t.Fatalf("token reached the app: %v", h)
		}
		claims := verifyIdentity(t, c, s.authURL, "acme", h.Get("X-St-Identity"), "api.acme.test")
		if claims["service_token"] != "ci" || claims["sub"] != ci.ID || claims["email"] != nil {
			t.Fatalf("identity for a service token: %v", claims)
		}
	})

	t.Run("a bearer token works too", func(t *testing.T) {
		if code := machineGet(t, c, api_+"/", map[string]string{"Authorization": "Bearer " + ci.Token}); code != 200 {
			t.Fatalf("bearer: %d", code)
		}
		if h := rec.header(); h.Get("Authorization") != "" {
			t.Fatal("the bearer token reached the app")
		}
		// Other bearer tokens are the app's business: no service token, so sign in.
		if code := machineGet(t, c, api_+"/", map[string]string{"Authorization": "Bearer app-own-token"}); code != 302 {
			t.Fatalf("an app's own bearer token: %d", code)
		}
	})

	t.Run("public apps never see a token either", func(t *testing.T) {
		for _, hdr := range []map[string]string{{"X-St-Service-Token": ci.Token}, {"Authorization": "Bearer " + ci.Token}} {
			if code := machineGet(t, c, s.app("www.acme.test")+"/", hdr); code != 200 {
				t.Fatalf("public app: %d", code)
			}
			if h := rec.header(); h.Get("X-St-Service-Token") != "" || h.Get("Authorization") != "" {
				t.Fatalf("token reached a public app: %v", h)
			}
		}
		// Other Authorization headers still reach public apps.
		machineGet(t, c, s.app("www.acme.test")+"/", map[string]string{"Authorization": "Bearer app-own-token"})
		if got := rec.header().Get("Authorization"); got != "Bearer app-own-token" {
			t.Fatalf("an app's own bearer token was dropped: %q", got)
		}
	})

	t.Run("bad, foreign and unlisted tokens are refused", func(t *testing.T) {
		for name, hdr := range map[string]map[string]string{
			"wrong secret":       {"X-St-Service-Token": ci.Token + "x"},
			"not a token":        {"X-St-Service-Token": "hello"},
			"another org's":      {"X-St-Service-Token": other.Token},
			"another org bearer": {"Authorization": "Bearer " + other.Token},
		} {
			if code := machineGet(t, c, api_+"/", hdr); code != 401 {
				t.Errorf("%s: %d, want 401", name, code)
			}
		}
		// Valid, but app's built-in rule is for people only.
		if code := machineGet(t, c, app+"/", withToken); code != 403 {
			t.Fatalf("unlisted resource: %d", code)
		}
	})

	t.Run("policies can admit and narrow tokens", func(t *testing.T) {
		cp.mustCall("PUT", "/v1/orgs/acme/policies/health", api.Policy{Text: `
			permit (principal == ServiceToken::"ci", action, resource == Resource::"app") when { context.path == "/health" };`}, nil, 201)
		eventually(t, "health check admitted", func() bool { return machineGet(t, c, app+"/health", withToken) == 200 })
		if code := machineGet(t, c, app+"/other", withToken); code != 403 {
			t.Fatalf("outside /health: %d", code)
		}
		var r api.PolicyTestResult
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", ServiceToken: "ci", Path: "/health"}, &r, 200)
		if !r.Allowed || len(r.Policies) != 1 || r.Policies[0] != "health" {
			t.Fatalf("dry run with a token: %+v", r)
		}
		cp.mustCall("POST", "/v1/orgs/acme/policies/test", api.PolicyTest{Resource: "app", Path: "/health"}, nil, 400)
		var e api.Error
		if code := cp.call("PUT", "/v1/orgs/acme/policies/unguarded", api.Policy{Text: `forbid (principal, action, resource) unless { principal.email like "*@acme.test" };`}, &e); code != 400 ||
			!strings.Contains(e.Error, "principal is User") {
			t.Fatalf("unguarded user attribute: %d %+v", code, e)
		}
		cp.mustCall("DELETE", "/v1/orgs/acme/policies/health", nil, nil, 204)
	})

	t.Run("edges report when a token was last used", func(t *testing.T) {
		eventually(t, "last used", func() bool {
			cp.mustCall("GET", "/v1/orgs/acme/service-tokens", nil, &list, 200)
			return !list[0].LastUsed.IsZero()
		})
	})

	t.Run("deleting a token stops it within moments", func(t *testing.T) {
		cp.mustCall("DELETE", "/v1/orgs/acme/service-tokens/ci", nil, nil, 204)
		cp.mustCall("DELETE", "/v1/orgs/acme/service-tokens/ci", nil, nil, 404)
		eventually(t, "deleted token refused", func() bool { return machineGet(t, c, api_+"/", withToken) == 401 })
		var events []api.AuditEvent
		cp.mustCall("GET", "/v1/orgs/acme/audit", nil, &events, 200)
		seen := map[string]bool{}
		for _, ev := range events {
			if ev.Target == "ci" {
				seen[ev.Action] = true
			}
		}
		if !seen["service_token.create"] || !seen["service_token.delete"] {
			t.Fatalf("audit: %+v", events)
		}
	})
}
