package e2e

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/notify"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

func withMail(mail *fakeSMTP) func(*controlplane.Config) {
	return func(c *controlplane.Config) {
		host, port, _ := net.SplitHostPort(mail.addr)
		p, _ := strconv.Atoi(port)
		c.SMTP = &notify.SMTP{Host: host, Port: p, From: "SecureTunnel <login@msp.test>", TLS: "none"}
	}
}

var codePattern = regexp.MustCompile(`\d{4} \d{4}`)

func postForm(t *testing.T, c *http.Client, u string, v url.Values, hdr ...string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", u, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestGuestsNeedMail(t *testing.T) {
	s := newSSOEnv(t, true)
	var e api.Error
	s.cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: "a:80", AllowGuests: []string{"ada@supplier.test"}}, &e, 400)
	if !strings.Contains(e.Error, "smtp") {
		t.Errorf("%q", e.Error)
	}
}

func TestGuests(t *testing.T) {
	mail := newFakeSMTP(t)
	s := newSSOEnvWith(t, true, freePort(t), withMail(mail))
	cp, edgeAddr := s.cp, s.cp.edge.Addrs().HTTPS
	rec, target := newRecorder(t)
	res := api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, AllowGuests: []string{" Ada@Supplier.test", "@partner.test"}}
	for _, bad := range []api.Resource{
		{AllowGuests: []string{"not an address"}},
		{AllowGuests: []string{"a@b.test\r\nBcc: x@y.test"}},
		{AllowGuests: []string{"ada@supplier.test"}, Access: "public"},
		{AllowGuests: []string{"ada@supplier.test"}, PolicyOnly: true},
	} {
		bad.Name, bad.Hostname, bad.Site, bad.Target = "bad", "bad.acme.test", "home", target
		cp.mustCall("POST", "/v1/orgs/acme/resources", bad, nil, 400)
	}
	var saved api.Resource
	cp.mustCall("POST", "/v1/orgs/acme/resources", res, &saved, 201)
	if strings.Join(saved.AllowGuests, " ") != "ada@supplier.test partner.test" {
		t.Fatalf("guests %q", saved.AllowGuests)
	}
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "wiki", Hostname: "wiki.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "ssh", Type: "tcp", Hostname: "ssh.acme.test", Site: "home", Target: echoTarget(t), AllowGuests: []string{"ada@supplier.test"}}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)

	app := s.app("app.acme.test") + "/shared?x=1"
	start := s.authURL + "/auth/start?rd=" + url.QueryEscape(app)
	send, check := s.authURL+"/auth/email?rd="+url.QueryEscape(app), s.authURL+"/auth/email/code"
	raw := func() *http.Client { return ssoBrowser(t, cp, s.idp, edgeAddr, false) }
	ask := func(c *http.Client, email string) (int, string) {
		r, body := postForm(t, c, send, url.Values{"email": {email}})
		return r.StatusCode, body
	}
	try := func(c *http.Client, code string) (int, http.Header) {
		r, _ := postForm(t, c, check, url.Values{"code": {code}})
		return r.StatusCode, r.Header
	}
	code := func(n int) string {
		t.Helper()
		eventually(t, "the email", func() bool { return len(mail.messages()) >= n })
		return codePattern.FindString(mail.messages()[n-1])
	}
	issuer, _ := url.Parse(s.idp.Issuer)
	toProvider := func(c *http.Client, u string) bool {
		r, _ := fetch(t, c, u)
		loc, _ := url.Parse(r.Header.Get("Location"))
		return r.StatusCode == 302 && loc.Host == issuer.Host
	}

	b := raw()
	eventually(t, "the choice", func() bool {
		r, body := fetch(t, b, start)
		return r.StatusCode == 200 && strings.Contains(body, "with=account") && strings.Contains(body, `name="email"`) &&
			strings.Contains(r.Header.Get("Content-Security-Policy"), "form-action 'self'; frame-ancestors 'none'")
	})
	if !toProvider(b, start+"&with=account") {
		t.Error("signing in with an account does not go to the identity provider")
	}
	if r, _ := postForm(t, b, send, url.Values{"email": {"ada@supplier.test"}}, "Origin", "https://evil.test"); r.StatusCode != 400 {
		t.Errorf("a form on another site: %d", r.StatusCode)
	}

	// Nobody can tell from the answer who is on the list.
	_, listed := ask(b, "ada@supplier.test")
	_, stranger := ask(raw(), "eve@supplier.test")
	if strings.ReplaceAll(listed, "ada@", "eve@") != stranger {
		t.Errorf("different answers:\n%s\n%s", listed, stranger)
	}
	c1 := code(1)
	if m := mail.messages()[0]; !strings.Contains(m, "To: ada@supplier.test") || !strings.Contains(m, "app.acme.test") {
		t.Errorf("email: %s", m)
	}
	if st, _ := try(raw(), c1); st != 401 {
		t.Errorf("a code in another browser: %d", st)
	}
	wrong := "0000 0000"
	if c1 == wrong {
		wrong = "1111 1111"
	}
	if st, _ := try(b, wrong); st != 401 {
		t.Errorf("a wrong code: %d", st)
	}
	st, h := try(b, c1)
	if next := strings.TrimPrefix(h.Get("Refresh"), "0; url="); st != 200 || s.authURL+next != start {
		t.Fatalf("the right code: %d %v", st, h)
	}
	if st, _ := try(b, c1); st != 401 {
		t.Errorf("a code used twice: %d", st)
	}
	follow := *b
	follow.CheckRedirect = nil
	if r, body := fetch(t, &follow, start); r.StatusCode != 200 || !strings.HasSuffix(body, "/shared?x=1") {
		t.Fatalf("the service: %d %s", r.StatusCode, body)
	}
	var claims map[string]any
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(rec.header().Get("X-St-Identity"), ".")[1])
	_ = json.Unmarshal(payload, &claims)
	if claims["email"] != "ada@supplier.test" || claims["guest"] != true {
		t.Errorf("identity %v", claims)
	}

	// Being a guest here is nothing elsewhere, whatever a policy permits.
	cp.mustCall("PUT", "/v1/orgs/acme/policies/open", api.Policy{Text: "permit (principal, action, resource);"}, nil, 201)
	if !toProvider(b, s.authURL+"/auth/start?rd="+url.QueryEscape(s.app("wiki.acme.test")+"/")) {
		t.Error("a guest is let into another service")
	}
	// st access works for guests too.
	cli := s.app("ssh.acme.test") + "/.st/auth/cli?" + url.Values{"port": {"50000"}, "state": {strings.Repeat("s", 20)}, "challenge": {strings.Repeat("c", 43)}}.Encode()
	if r, body := fetch(t, b, s.authURL+"/auth/start?rd="+url.QueryEscape(cli)); !strings.HasPrefix(r.Header.Get("Location"), "http://127.0.0.1:50000/callback?") {
		t.Errorf("st access: %d %s", r.StatusCode, body)
	}
	// Off the list is out, at once.
	res.AllowGuests = []string{"partner.test"}
	cp.mustCall("PUT", "/v1/orgs/acme/resources/app", res, nil, 200)
	eventually(t, "taken off the list", func() bool { r, _ := fetch(t, b, app); return r.StatusCode == 403 })
	var users []api.User
	cp.mustCall("GET", "/v1/orgs/acme/users", nil, &users, 200)
	if len(users) != 1 || !users[0].Guest || users[0].Email != "ada@supplier.test" {
		t.Errorf("users %+v", users)
	}
	eventually(t, "access log", func() bool {
		return len(cp.accessLog("acme", "outcome=opened&q=guest")) > 0 && len(cp.accessLog("acme", "outcome=refused&q=guest")) > 0
	})

	// A few tries, and then not even the right code.
	b2 := raw()
	if st, _ := ask(b2, "bo@partner.test"); st != 200 {
		t.Fatalf("a domain on the list: %d", st)
	}
	c2 := code(2)
	if c2 == wrong {
		wrong = "2222 2222"
	}
	for range 5 {
		try(b2, wrong)
	}
	if st, _ := try(b2, c2); st != 401 {
		t.Errorf("the right code after five wrong ones: %d", st)
	}
	// Ten codes an hour, for those on the list and others alike.
	for _, who := range []string{"cy@partner.test", "eve@evil.test"} {
		got := 0
		for range 12 {
			if st, _ := ask(raw(), who); st == 200 {
				got++
			} else if st != 429 {
				t.Fatalf("%s: %d", who, st)
			}
		}
		if got != 10 {
			t.Errorf("%s got %d codes, want 10", who, got)
		}
	}
	eventually(t, "ten emails", func() bool { return len(mail.messages()) == 12 })

	// Nobody becomes a guest through the identity provider.
	s.idp.SetUser(oidctest.User{Subject: "guest:bo@partner.test", Email: "bo@partner.test", EmailVerified: true})
	if r, _ := fetch(t, ssoBrowser(t, cp, s.idp, edgeAddr, true), start+"&with=account"); r.StatusCode != 401 {
		t.Errorf("a reserved subject: %d", r.StatusCode)
	}
}
