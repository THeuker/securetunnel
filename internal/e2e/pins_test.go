package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestPIN(t *testing.T) {
	s := newSSOEnv(t, true)
	cp, edgeAddr := s.cp, s.cp.edge.Addrs().HTTPS
	rec, target := newRecorder(t)
	const path = "/v1/orgs/acme/resources"
	res := api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, PIN: "2468-1357"}
	for name, change := range map[string]func(*api.Resource){
		"short":         func(r *api.Resource) { r.PIN = "2468135" },
		"a run":         func(r *api.Resource) { r.PIN = "1234 5678" },
		"few digits":    func(r *api.Resource) { r.PIN = "11221122" },
		"odd":           func(r *api.Resource) { r.PIN = "2468135é" },
		"blank":         func(r *api.Resource) { r.PIN = " - " },
		"no sign-in":    func(r *api.Resource) { r.Access = "public" },
		"policies only": func(r *api.Resource) { r.PolicyOnly = true },
	} {
		bad := res
		change(&bad)
		if st := cp.call("POST", path, bad, nil); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	var saved api.Resource
	cp.mustCall("POST", path, res, &saved, 201)
	if saved.PIN != "" || saved.PINID == "" {
		t.Fatalf("answer: PIN %q, ID %q", saved.PIN, saved.PINID)
	}
	cp.mustCall("POST", path, api.Resource{Name: "wiki", Hostname: "wiki.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", path, api.Resource{Name: "ssh", Type: "tcp", Hostname: "ssh.acme.test", Site: "home", Target: echoTarget(t), PIN: "13572468"}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)

	app := s.app("app.acme.test") + "/shared?x=1"
	start, enter := s.authURL+"/auth/start?rd="+url.QueryEscape(app), s.authURL+"/auth/pin?rd="+url.QueryEscape(app)
	raw := func() *http.Client { return ssoBrowser(t, cp, s.idp, edgeAddr, false) }
	try := func(c *http.Client, pin string, hdr ...string) (int, http.Header) {
		r, _ := postForm(t, c, enter, url.Values{"pin": {pin}}, hdr...)
		return r.StatusCode, r.Header
	}
	opens := func(c *http.Client, u string) bool {
		f := *c
		f.CheckRedirect = nil
		r, body := fetch(t, &f, u)
		return r.StatusCode == 200 && strings.HasSuffix(body, "/shared?x=1")
	}
	toSignIn := func(c *http.Client) bool {
		r, _ := fetch(t, c, app)
		return r.StatusCode == 302 && strings.HasPrefix(r.Header.Get("Location"), s.authURL+"/auth/start")
	}

	b := raw()
	eventually(t, "the choice", func() bool {
		r, body := fetch(t, b, start)
		return r.StatusCode == 200 && strings.Contains(body, "with=account") && strings.Contains(body, `name="pin"`) && !strings.Contains(body, `name="email"`)
	})
	if st, _ := try(b, "24681357", "Origin", "https://evil.test"); st != 400 {
		t.Errorf("a form on another site: %d", st)
	}
	if st, _ := try(b, "24681358"); st != 401 {
		t.Errorf("a wrong PIN: %d", st)
	}
	st, h := try(b, " 2468 1357 ")
	if next := strings.TrimPrefix(h.Get("Refresh"), "0; url="); st != 200 || s.authURL+next != start {
		t.Fatalf("the right PIN: %d %v", st, h)
	}
	if !opens(b, start) {
		t.Fatal("the PIN does not open the service")
	}
	var claims map[string]any
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(rec.header().Get("X-St-Identity"), ".")[1])
	_ = json.Unmarshal(payload, &claims)
	if claims["guest"] != true || claims["email"] != "" || claims["name"] != api.PINVisitor {
		t.Errorf("identity %v", claims)
	}

	// It opens nothing else, whatever a policy permits.
	cp.mustCall("PUT", "/v1/orgs/acme/policies/open", api.Policy{Text: "permit (principal, action, resource);"}, nil, 201)
	if r, _ := fetch(t, b, s.authURL+"/auth/start?rd="+url.QueryEscape(s.app("wiki.acme.test")+"/")); r.StatusCode != 302 || strings.Contains(r.Header.Get("Location"), "/.st/auth/callback") {
		t.Errorf("another service: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	cli := s.app("ssh.acme.test") + "/.st/auth/cli?" + url.Values{"port": {"50000"}, "state": {strings.Repeat("s", 20)}, "challenge": {strings.Repeat("c", 43)}}.Encode()
	c := raw()
	if r, _ := postForm(t, c, s.authURL+"/auth/pin?rd="+url.QueryEscape(cli), url.Values{"pin": {"13572468"}}); r.StatusCode != 200 {
		t.Errorf("st access: %d", r.StatusCode)
	}
	if r, _ := fetch(t, c, s.authURL+"/auth/start?rd="+url.QueryEscape(cli)); !strings.HasPrefix(r.Header.Get("Location"), "http://127.0.0.1:50000/callback?") {
		t.Errorf("st access: %d", r.StatusCode)
	}
	var users []api.User
	cp.mustCall("GET", "/v1/orgs/acme/users", nil, &users, 200)
	if len(users) != 2 || !users[0].Guest || users[0].PINFor+users[1].PINFor != "appssh" && users[0].PINFor+users[1].PINFor != "sshapp" {
		t.Errorf("users %+v", users)
	}
	eventually(t, "access log", func() bool { return len(cp.accessLog("acme", "outcome=opened&q=PIN")) > 0 })

	// Another change keeps the PIN and who is in.
	saved.RateLimit = 5000
	cp.mustCall("PUT", path+"/app", saved, &saved, 200)
	if !opens(raw2(t, s, try, "24681357"), start) || !opens(b, app) {
		t.Error("the PIN did not survive another change")
	}
	// A new one ends what the old one began, and asks for the new one.
	saved.PIN = "abcd2468"
	cp.mustCall("PUT", path+"/app", saved, &saved, 200)
	eventually(t, "to sign in again", func() bool { return toSignIn(b) })
	if r, body := fetch(t, b, start); r.StatusCode != 200 || !strings.Contains(body, `name="pin"`) {
		t.Errorf("after a new PIN: %d", r.StatusCode)
	}
	if st, _ := try(b, "24681357"); st != 401 {
		t.Errorf("the old PIN: %d", st)
	}
	if st, _ := try(b, "abcd2468"); st != 200 || !opens(b, start) {
		t.Errorf("the new PIN: %d", st)
	}
	// Policies can keep guests out, and the PIN with them.
	cp.mustCall("PUT", "/v1/orgs/acme/policies/open", api.Policy{Text: "forbid (principal is User, action, resource) when { principal.guest };"}, nil, 200)
	eventually(t, "the policy", func() bool { r, _ := fetch(t, b, app); return r.StatusCode == 403 })
	cp.mustCall("DELETE", "/v1/orgs/acme/policies/open", nil, nil, 204)
	eventually(t, "the policy to go", func() bool { return opens(b, app) })
	// And none.
	saved.PIN, saved.PINID = "", ""
	cp.mustCall("PUT", path+"/app", saved, &saved, 200)
	eventually(t, "to sign in with an account", func() bool { return toSignIn(b) })
	if st, _ := try(b, "abcd2468"); st != 403 {
		t.Errorf("a removed PIN: %d", st)
	}
	for _, ev := range cp.auditFor("/v1/orgs/acme/audit", "resource.update") {
		if strings.Contains(ev.Detail, "2468") {
			t.Errorf("the audit log has a PIN: %s", ev.Detail)
		}
	}
	cp.mustCall("GET", "/v1/orgs/acme/users", nil, &users, 200)
	if len(users) != 1 || users[0].PINFor != "ssh" {
		t.Errorf("users after removing the PIN: %+v", users)
	}
}

// raw2 is another browser that entered a PIN.
func raw2(t *testing.T, s *ssoEnv, try func(*http.Client, string, ...string) (int, http.Header), pin string) *http.Client {
	t.Helper()
	c := ssoBrowser(t, s.cp, s.idp, s.cp.edge.Addrs().HTTPS, false)
	if st, _ := try(c, pin); st != 200 {
		t.Errorf("PIN in another browser: %d", st)
	}
	return c
}

func TestPINGuessing(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	// Without an identity provider, the PIN is all there is.
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "solo"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/solo/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/solo/resources", api.Resource{Name: "app", Hostname: "app.solo.test", Site: "home", Target: "127.0.0.1:1", PIN: "24681357"}, nil, 201)
	b, q := ssoBrowser(t, cp, s.idp, cp.edge.Addrs().HTTPS, false), "?rd="+url.QueryEscape(s.app("app.solo.test")+"/")
	eventually(t, "only the PIN", func() bool {
		r, body := fetch(t, b, s.authURL+"/auth/start"+q)
		return r.StatusCode == 200 && strings.Contains(body, `name="pin"`) && !strings.Contains(body, "with=account")
	})
	for i := range 21 {
		pin, want := "99887766", 401
		if i == 20 {
			pin, want = "24681357", 429
		}
		if r, _ := postForm(t, b, s.authURL+"/auth/pin"+q, url.Values{"pin": {pin}}); r.StatusCode != want {
			t.Fatalf("try %d: %d, want %d", i+1, r.StatusCode, want)
		}
	}
}
