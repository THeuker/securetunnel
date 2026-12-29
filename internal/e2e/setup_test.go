package e2e

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// newEmptyEnv is a fresh instance: a console and an identity provider that
// nobody connected yet.
func newEmptyEnv(t *testing.T, port int, configure func(*controlplane.Config)) *ssoEnv {
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	cp := newCPFull(t, true, &ssoOpts{edgePort: port, idpClient: idp.Server.Client(), console: true}, configure)
	s := &ssoEnv{cp: cp, idp: idp, port: port,
		authURL: fmt.Sprintf("https://auth.test:%d", port), consoleURL: fmt.Sprintf("https://console.test:%d", port)}
	idp.RequireRedirect(s.authURL+"/auth/callback", s.consoleURL+"/callback")
	return s
}

func (s *ssoEnv) edgeAddr() string { return s.cp.edge.Addrs().HTTPS }

func (s *ssoEnv) provider() api.IdentityProvider {
	return api.IdentityProvider{Issuer: s.idp.Issuer, ClientID: s.idp.ClientID, ClientSecret: s.idp.ClientSecret}
}

// setupBrowser is a browser on the setup pages.
type setupBrowser struct {
	t *testing.T
	s *ssoEnv
	b *http.Client
}

func newSetupBrowser(t *testing.T, s *ssoEnv) *setupBrowser {
	return &setupBrowser{t: t, s: s, b: ssoBrowser(t, s.cp, s.idp, s.edgeAddr(), true)}
}

func (b *setupBrowser) call(method, path string, body any, hdr map[string]string) (int, string) {
	b.t.Helper()
	var r io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		r = strings.NewReader(string(j))
	}
	req, _ := http.NewRequest(method, b.s.consoleURL+path, r)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := b.b.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Request.URL.RequestURI() + "\n" + string(out)
}

var consoleHdr = map[string]string{"X-St-Console": "1"}

func (b *setupBrowser) want(method, path string, body any, status int) string {
	b.t.Helper()
	got, out := b.call(method, path, body, consoleHdr)
	if got != status {
		b.t.Fatalf("setup %s %s: %d %.300s, want %d", method, path, got, out, status)
	}
	return out
}

func (b *setupBrowser) state() (st api.SetupState) {
	b.t.Helper()
	_, body, _ := strings.Cut(b.want("GET", "/setup/api/state", nil, 200), "\n")
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		b.t.Fatal(err)
	}
	return st
}

// open follows a new setup link, as the page does.
func (b *setupBrowser) open() string {
	b.t.Helper()
	link, err := b.s.cp.srv.SetupLink(context.Background())
	if err != nil {
		b.t.Fatal(err)
	}
	page, tok, ok := strings.Cut(link, "#")
	if !ok || page != b.s.consoleURL+"/setup" {
		b.t.Fatalf("setup link %q", link)
	}
	b.want("POST", "/setup/api/session", map[string]string{"token": tok}, 204)
	return tok
}

func (b *setupBrowser) login(u oidctest.User) string {
	b.t.Helper()
	b.s.idp.SetUser(u)
	return b.want("GET", "/setup/login", nil, 200)
}

func TestBrowserSetup(t *testing.T) {
	for _, typ := range []string{api.AccountSolo, api.AccountCompany, api.AccountMSP} {
		t.Run(typ, func(t *testing.T) { testBrowserSetup(t, typ) })
	}
}

func testBrowserSetup(t *testing.T, typ string) {
	var dir string
	s := newEmptyEnv(t, freePort(t), func(c *controlplane.Config) { dir = c.DataDir })
	cp := s.cp
	b := newSetupBrowser(t, s)
	eventually(t, "console on the edge", func() bool { c, _ := b.call("GET", "/", nil, nil); return c == 200 })
	if _, out := b.call("GET", "/", nil, nil); !strings.HasPrefix(out, "/setup\n") {
		t.Fatalf("an empty instance opens %.80s", out)
	}

	// Without the link there is nothing to see or do.
	if st := b.state(); !st.Needed || st.Session || st.IdentityProvider != nil || len(st.RedirectURIs) != 0 || st.DefaultDomain != "" {
		t.Fatalf("state without a session %+v", st)
	}
	inst := api.Instance{Type: typ, Name: "My MSP", Org: "mymsp"}
	b.want("PUT", "/setup/api/instance", inst, 401)
	b.want("PUT", "/setup/api/identity-provider", s.provider(), 401)
	if out := b.want("GET", "/setup/login", nil, 200); !strings.HasPrefix(out, "/setup?problem=session") {
		t.Fatalf("login without a session: %.80s", out)
	}
	b.want("POST", "/setup/api/session", map[string]string{"token": "setup_wrong"}, 403)
	b.want("POST", "/setup/api/session", map[string]string{"token": ""}, 403)

	// A new link replaces the old one, and each works once.
	old, _ := cp.srv.SetupLink(context.Background())
	_, oldTok, _ := strings.Cut(old, "#")
	tok := b.open()
	b.want("POST", "/setup/api/session", map[string]string{"token": oldTok}, 403)
	other := newSetupBrowser(t, s)
	other.want("POST", "/setup/api/session", map[string]string{"token": tok}, 403)
	if other.state().Session {
		t.Fatal("another browser shares the setup session")
	}
	if !b.state().Session {
		t.Fatal("a failed attempt ended the setup session")
	}

	// Other sites cannot make changes.
	if c, _ := b.call("PUT", "/setup/api/instance", inst, nil); c != 403 {
		t.Fatalf("change without the console header: %d", c)
	}
	if c, _ := b.call("PUT", "/setup/api/instance", inst, map[string]string{"X-St-Console": "1", "Origin": "https://evil.test"}); c != 403 {
		t.Fatalf("change from another origin: %d", c)
	}

	// Signing in comes after the questions.
	if out := b.want("GET", "/setup/login", nil, 200); !strings.HasPrefix(out, "/setup\n") {
		t.Fatalf("early login: %.80s", out)
	}
	for _, bad := range []api.Instance{{Type: "other", Org: "mymsp"}, {Type: typ, Org: "Not Valid"}, {Type: typ, Org: ""}, {Type: typ, Org: "console"}, {Type: typ, Org: "auth"}} {
		b.want("PUT", "/setup/api/instance", bad, 400)
	}
	b.want("PUT", "/setup/api/instance", inst, 200)
	b.want("PUT", "/setup/api/identity-provider", api.IdentityProvider{Issuer: "https://127.0.0.1:1", ClientID: "x"}, 400)
	b.want("PUT", "/setup/api/identity-provider", s.provider(), 204)
	st := b.state()
	if st.Instance != inst || st.IdentityProvider == nil || st.IdentityProvider.ClientSecret != "" || len(st.RedirectURIs) != 2 || st.Recover {
		t.Fatalf("state %+v", st)
	}
	// Nothing is final before someone signed in.
	cp.mustCall("GET", "/v1/orgs", nil, nil, 200)
	if !b.state().Needed {
		t.Fatal("set up without an admin")
	}

	owner := oidctest.User{Subject: "own-1", Email: "Owner@MSP.test", EmailVerified: true, Name: "Olga"}
	if out := b.login(owner); !strings.Contains(out, signedInPage) || strings.HasPrefix(out, "/setup") {
		t.Fatalf("after setup: %.200s", out)
	}
	c := &consoleClient{t: t, b: b.b, url: s.consoleURL}
	if w := c.whoami(); w.Org != "" || w.Role != "admin" || w.Email != "owner@msp.test" || !w.Tour {
		t.Fatalf("whoami %+v", w)
	}
	var settings api.Settings
	_ = json.Unmarshal([]byte(c.want("GET", "/v1/settings", nil, 200)), &settings)
	if settings.Instance != inst {
		t.Fatalf("instance %+v", settings.Instance)
	}
	var orgs []api.Organization
	_ = json.Unmarshal([]byte(c.want("GET", "/v1/orgs", nil, 200)), &orgs)
	if len(orgs) != 1 || orgs[0].Slug != "mymsp" || orgs[0].Name != "My MSP" || !orgs[0].StaffSignIn {
		t.Fatalf("organizations %+v", orgs)
	}

	// The bootstrap token is gone, and so is the way in.
	if got := cp.call("GET", "/v1/orgs", nil, nil); got != 401 {
		t.Fatalf("bootstrap token after setup: %d", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "admin-token")); !os.IsNotExist(err) {
		t.Fatalf("bootstrap token file: %v", err)
	}
	if st := b.state(); st.Needed || st.Session {
		t.Fatalf("state after setup %+v", st)
	}
	b.want("PUT", "/setup/api/identity-provider", s.provider(), 401)
	if cp.srv.SetupNeeded(context.Background()) {
		t.Fatal("setup still needed")
	}
	if _, out := other.call("GET", "/", nil, nil); !strings.HasPrefix(out, "/\n") {
		t.Fatalf("signed out after setup: %.80s", out)
	}

	c.want("POST", "/v1/me/tour", nil, 204)
	if c.whoami().Tour {
		t.Fatal("the tour comes back")
	}
	c.want("PATCH", "/v1/instance", map[string]any{"type": "company"}, 200)
	c.want("PATCH", "/v1/instance", map[string]any{"type": "root"}, 400)
	c.want("POST", "/v1/orgs", api.Organization{Slug: "edge"}, 201) // edge_address is localhost here
	c.want("POST", "/v1/orgs", api.Organization{Slug: "auth"}, 400)

	t.Run("a link repairs staff sign-in", func(t *testing.T) {
		r := newSetupBrowser(t, s)
		r.open()
		if st := r.state(); st.Needed || !st.Session || !st.Recover {
			t.Fatalf("state %+v", st)
		}
		r.want("PUT", "/setup/api/instance", inst, 409)
		r.want("PUT", "/setup/api/identity-provider", s.provider(), 204)
		// A new application at the provider gives a new subject.
		if out := r.login(oidctest.User{Subject: "own-2", Email: "owner@msp.test", EmailVerified: true}); !strings.Contains(out, signedInPage) {
			t.Fatalf("recovery: %.200s", out)
		}
		rc := &consoleClient{t: t, b: r.b, url: s.consoleURL}
		var admins []api.Admin
		_ = json.Unmarshal([]byte(rc.want("GET", "/v1/admins", nil, 200)), &admins)
		if len(admins) != 1 || admins[0].Role != "admin" {
			t.Fatalf("admins %+v", admins)
		}
		audit := rc.want("GET", "/v1/audit", nil, 200)
		for _, a := range []string{"setup.link", "setup.finish", "setup.recover"} {
			if !strings.Contains(audit, a) {
				t.Errorf("%s is not in the audit log", a)
			}
		}

		// A link also gets in when MFA is required and the provider does
		// not report it.
		olga := oidctest.User{Subject: "own-2", Email: "owner@msp.test", EmailVerified: true, Methods: []string{"mfa"}}
		mc, _, _ := consoleLogin(t, s, s.edgeAddr(), olga, "")
		mc.want("PUT", staffMFA, api.RequireMFA{Required: true}, 200)
		olga.Methods = nil
		if _, code, _ := consoleLogin(t, s, s.edgeAddr(), olga, ""); code != 403 {
			t.Fatalf("sign-in without MFA: %d", code)
		}
		r = newSetupBrowser(t, s)
		r.open()
		r.want("PUT", "/setup/api/identity-provider", s.provider(), 204)
		if out := r.login(olga); !strings.Contains(out, signedInPage) {
			t.Fatalf("recovery without MFA: %.200s", out)
		}
		rc = &consoleClient{t: t, b: r.b, url: s.consoleURL}
		if got := rc.want("GET", "/v1/provider/identity-provider", nil, 200); !strings.Contains(got, `"require_mfa":true`) {
			t.Fatalf("the link turned it off: %s", got)
		}
		// Another registration there starts without it.
		other := s.provider()
		other.ClientID = "another"
		r = newSetupBrowser(t, s)
		r.open()
		r.want("PUT", "/setup/api/identity-provider", other, 204)
		if got := rc.want("GET", "/v1/provider/identity-provider", nil, 200); strings.Contains(got, "require_mfa") {
			t.Fatalf("still required with another registration: %s", got)
		}
		r.want("PUT", "/setup/api/identity-provider", s.provider(), 204)
	})
}

// The provider's own organization signs in with staff sign-in; another one
// does not get it, and only the provider can hand it out.
func TestStaffSignInForOwnOrganization(t *testing.T) {
	s := newEmptyEnv(t, freePort(t), nil)
	cp := s.cp
	_, target := newRecorder(t)
	cp.mustCall("PUT", "/v1/provider/identity-provider", s.provider(), nil, 200)
	for _, o := range []string{"own", "customer"} {
		cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: o}, nil, 201)
		cp.mustCall("POST", "/v1/orgs/"+o+"/sites", api.Site{Name: "home"}, nil, 201)
		cp.mustCall("POST", "/v1/orgs/"+o+"/resources", api.Resource{Name: "app", Hostname: "app." + o + ".test", Site: "home", Target: target}, nil, 201)
		cp.enrollConnector(o, "home", "c1", cp.edge)
	}
	cp.mustCall("PUT", "/v1/orgs/own/staff-sign-in", map[string]bool{"enabled": true}, nil, 204)
	var tok api.APIToken
	cp.mustCall("POST", "/v1/orgs/customer/tokens", api.APIToken{Name: "t", Role: "admin"}, &tok, 201)
	cust := cp.as(tok.Token)
	cust.mustCall("PUT", "/v1/orgs/customer/staff-sign-in", map[string]bool{"enabled": true}, nil, 403)
	cust.mustCall("PATCH", "/v1/instance", map[string]string{"type": "solo"}, nil, 403)
	cust.mustCall("GET", "/v1/checklist", nil, nil, 403)

	var p api.IdentityProvider
	cp.mustCall("GET", "/v1/orgs/own/identity-provider", nil, &p, 200)
	if !p.Staff || p.ClientSecret != "" {
		t.Fatalf("identity provider of own %+v", p)
	}
	cp.mustCall("GET", "/v1/orgs/customer/identity-provider", nil, nil, 404)

	b := ssoBrowser(t, cp, s.idp, s.edgeAddr(), true)
	eventually(t, "own app after staff sign-in", func() bool { r, _ := fetch(t, b, s.app("app.own.test")+"/"); return r.StatusCode == 200 })
	if r, _ := fetch(t, b, s.app("app.customer.test")+"/"); r.StatusCode == 200 {
		t.Fatal("the customer's app opened with staff sign-in")
	}
	var c api.Checklist
	cp.mustCall("GET", "/v1/checklist", nil, &c, 200)
	if !c.App || !c.User || !c.Customer || c.Notifications || c.Staff || c.Dismissed {
		t.Fatalf("checklist %+v", c)
	}
	eventually(t, "network on the checklist", func() bool { cp.checkAlerts(); cp.mustCall("GET", "/v1/checklist", nil, &c, 200); return c.Network })
	cp.mustCall("PATCH", "/v1/instance", map[string]bool{"checklist": false}, nil, 200)
	cp.mustCall("GET", "/v1/checklist", nil, &c, 200)
	if !c.Dismissed {
		t.Fatal("the checklist was not dismissed")
	}

	// An identity provider of its own takes over.
	cp.mustCall("PUT", "/v1/orgs/own/identity-provider", s.provider(), nil, 200)
	p = api.IdentityProvider{}
	cp.mustCall("GET", "/v1/orgs/own/identity-provider", nil, &p, 200)
	if p.Staff {
		t.Fatal("still the staff provider")
	}
}

// "st admin" sets up an instance as before, and the browser stays out of it.
func TestTerminalSetup(t *testing.T) {
	s := newEmptyEnv(t, freePort(t), nil)
	cp, ctx := s.cp, context.Background()
	b := newSetupBrowser(t, s)
	eventually(t, "console on the edge", func() bool { c, _ := b.call("GET", "/", nil, nil); return c == 200 })
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	// Its admins may sign in already, so the sign-in page is back.
	if _, out := b.call("GET", "/", nil, nil); !strings.HasPrefix(out, "/\n") {
		t.Fatalf("instance with an organization opens %.80s", out)
	}
	if !cp.srv.SetupNeeded(ctx) {
		t.Fatal("setup is not offered before staff can sign in")
	}
	cp.mustCall("PUT", "/v1/provider/identity-provider", s.provider(), nil, 200)
	cp.mustCall("POST", "/v1/admins", api.Admin{Email: "sam@msp.test", Role: "admin"}, nil, 201)
	if cp.srv.SetupNeeded(ctx) || b.state().Needed {
		t.Fatal("setup still offered")
	}
	w := consoleSignIn(t, s, s.edgeAddr(), oidctest.User{Subject: "s-1", Email: "sam@msp.test", EmailVerified: true}, "")
	if w.Role != "admin" {
		t.Fatalf("whoami %+v", w)
	}
	cp.mustCall("GET", "/v1/orgs", nil, nil, 200) // the token keeps working
}

// An organization's admin cannot make the control plane reach into the
// provider's network by naming an identity provider there.
func TestPrivateIdentityProviderRefused(t *testing.T) {
	s := newEmptyEnv(t, freePort(t), func(c *controlplane.Config) { c.AllowPrivateIdentityProviders = false })
	s.cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	var e api.Error
	s.cp.mustCall("PUT", "/v1/orgs/acme/identity-provider", s.provider(), &e, 400)
	if !strings.Contains(e.Error, "allow_private_identity_providers") || strings.Contains(e.Error, "127.0.0.1") {
		t.Fatalf("refusal: %q", e.Error)
	}
	// The provider's own may be private.
	s.cp.mustCall("PUT", "/v1/provider/identity-provider", s.provider(), nil, 200)
}

// A server that ran v0.1.5 keeps working after the upgrade, without setup:
// the database goes back to schema version 10 between two runs.
func TestUpgradeFromV015(t *testing.T) {
	dir, port, listen := t.TempDir(), freePort(t), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	conf := func(c *controlplane.Config) { c.DataDir, c.Listen = dir, listen }
	s := newEmptyEnv(t, port, conf)
	cp := s.cp
	_, target := newRecorder(t)
	cp.mustCall("PUT", "/v1/provider/identity-provider", s.provider(), nil, 200)
	cp.mustCall("POST", "/v1/admins", api.Admin{Email: "sam@msp.test", Role: "admin"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("PUT", "/v1/orgs/acme/identity-provider", s.provider(), nil, 200)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	_, stopConn := cp.enrollConnector("acme", "home", "c1", cp.edge)
	sam := oidctest.User{Subject: "s-1", Email: "sam@msp.test", EmailVerified: true}
	session, status, _ := consoleLogin(t, s, s.edgeAddr(), sam, "")
	if status != 200 {
		t.Fatalf("staff sign-in: %d", status)
	}
	stopConn()
	cp.stop()

	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, "securetunnel.db")))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"ALTER TABLE identity_providers DROP COLUMN require_mfa",
		"ALTER TABLE provider_identity_provider DROP COLUMN require_mfa",
		"ALTER TABLE admin_sessions DROP COLUMN amr",
		"ALTER TABLE admin_sessions DROP COLUMN mfa",
		"ALTER TABLE edges DROP COLUMN address",
		"ALTER TABLE edges DROP COLUMN no_certs",
		"ALTER TABLE enrollment_tokens DROP COLUMN address",
		"ALTER TABLE connectors DROP COLUMN edge_tunnels",
		"ALTER TABLE users DROP COLUMN signed_out_at",
		"ALTER TABLE login_states DROP COLUMN again_at",
		"ALTER TABLE console_logins DROP COLUMN again_at",
		"ALTER TABLE sessions DROP COLUMN clean",
		"ALTER TABLE domains DROP COLUMN lapsed_at",
		"ALTER TABLE resources DROP COLUMN share_connections",
		"ALTER TABLE resources DROP COLUMN label",
		"DROP TABLE pin_tries",
		"ALTER TABLE resources DROP COLUMN pin_id",
		"ALTER TABLE resources DROP COLUMN pin_hash",
		"DROP INDEX resources_udp_port",
		"ALTER TABLE resources DROP COLUMN udp_port",
		"DROP TABLE guest_codes",
		"ALTER TABLE resources DROP COLUMN allow_guests",
		"ALTER TABLE resources DROP COLUMN rate_limit",
		"DROP TABLE access_log",
		"ALTER TABLE organizations DROP COLUMN staff_sign_in",
		"ALTER TABLE admins DROP COLUMN tour_seen",
		"ALTER TABLE console_logins DROP COLUMN setup",
		"DELETE FROM meta WHERE key IN ('setup_done', 'instance', 'checklist_dismissed', 'setup_token', 'setup_session')",
		"PRAGMA user_version = 10",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	db.Close()

	up := &ssoEnv{idp: s.idp, port: port, authURL: s.authURL, consoleURL: s.consoleURL}
	up.cp = newCPFull(t, true, &ssoOpts{edgePort: port, idpClient: s.idp.Server.Client(), console: true}, conf)
	if up.cp.srv.SetupNeeded(context.Background()) {
		t.Fatal("setup is asked of a server in use")
	}
	eventually(t, "a console session from before the upgrade", func() bool { c, _ := session.call("GET", "/v1/me", nil, true); return c == 200 })
	if w := session.whoami(); w.Role != "admin" || w.Tour {
		t.Fatalf("whoami %+v", w)
	}
	if w := consoleSignIn(t, up, up.edgeAddr(), sam, ""); w.Role != "admin" {
		t.Fatalf("whoami %+v", w)
	}
	var settings api.Settings
	up.cp.mustCall("GET", "/v1/settings", nil, &settings, 200)
	if settings.Instance.Type != api.AccountMSP {
		t.Fatalf("instance %+v", settings.Instance)
	}
	var c api.Checklist
	up.cp.mustCall("GET", "/v1/checklist", nil, &c, 200)
	if !c.Dismissed {
		t.Fatal("the checklist shows on a server in use")
	}
	up.cp.restartConnector("acme", "home", "c1", up.cp.edge)
	b := ssoBrowser(t, up.cp, up.idp, up.edgeAddr(), true)
	eventually(t, "the app after sign-in", func() bool { r, _ := fetch(t, b, up.app("app.acme.test")+"/"); return r.StatusCode == 200 })
}
