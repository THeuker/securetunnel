package e2e

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/store"
)

// resetNow does what "st server" does once a reset is requested: stop, reset
// and start again.
func (s *ssoEnv) resetNow(t *testing.T, cfg controlplane.Config, configure func(*controlplane.Config)) {
	s.cp.srv.Retire(context.Background())
	s.cp.stop()
	if err := controlplane.Reset(cfg, "", nil, testLogger(t)); err != nil {
		t.Error(err)
		return
	}
	s.cp = newCPFull(t, true, &ssoOpts{edgePort: s.port, idpClient: s.idp.Server.Client(), console: true}, configure)
}

func TestReset(t *testing.T) {
	var cfg controlplane.Config
	configure := func(c *controlplane.Config) {
		if cfg.DataDir != "" {
			c.DataDir = cfg.DataDir
		}
		cfg = *c
	}
	s := newEmptyEnv(t, freePort(t), configure)
	b := newSetupBrowser(t, s)
	eventually(t, "console on the edge", func() bool { c, _ := b.call("GET", "/", nil, nil); return c == 200 })
	setUp := func(b *setupBrowser) *consoleClient {
		b.want("PUT", "/setup/api/instance", api.Instance{Type: "msp", Name: "My MSP", Org: "mymsp"}, 200)
		b.want("PUT", "/setup/api/identity-provider", s.provider(), 204)
		if out := b.login(oidctest.User{Subject: "own-1", Email: "owner@msp.test", EmailVerified: true}); !strings.Contains(out, signedInPage) {
			t.Fatalf("after setup: %.200s", out)
		}
		return &consoleClient{t: t, b: b.b, url: s.consoleURL}
	}
	b.open()
	c := setUp(b)
	c.want("POST", "/v1/orgs/mymsp/sites", api.Site{Name: "office"}, 201)
	c.want("POST", "/v1/orgs/mymsp/resources", api.Resource{Name: "wiki", Hostname: "wiki.mymsp.test", Site: "office", Target: "127.0.0.1:1"}, 201)
	enroll := func() (string, api.EnrollmentToken) {
		var tok api.EnrollmentToken
		_ = json.Unmarshal([]byte(c.want("POST", "/v1/orgs/mymsp/sites/office/enrollment-tokens", api.CreateEnrollmentToken{Name: "box"}, 201)), &tok)
		return s.cp.url, tok
	}
	ctx, dir := context.Background(), t.TempDir()
	server, tok := enroll()
	if done, err := agent.EnsureEnrolled(ctx, dir, pki.KindConnector, server, tok.Token, tok.CAPin); err != nil || !done {
		t.Fatalf("enroll: %v %v", done, err)
	}
	if err := os.WriteFile(filepath.Join(dir, agent.ConnectorCache), []byte(`{"version":999}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Only a staff admin in person can, and only for this server.
	var at api.APIToken
	_ = json.Unmarshal([]byte(c.want("POST", "/v1/tokens", api.APIToken{Name: "script", Role: "admin"}, 201)), &at)
	s.cp.token = at.Token
	s.cp.mustCall("POST", "/v1/reset", api.ResetRequest{Confirm: "console.test"}, nil, 403)
	c.want("POST", "/v1/orgs/mymsp/admins", api.Admin{Email: "ana@mymsp.test", Role: "admin"}, 201)
	c.want("POST", "/v1/admins", api.Admin{Email: "noor@msp.test", Role: "operator"}, 201)
	noor, _, _ := consoleLogin(t, s, s.edgeAddr(), oidctest.User{Subject: "n-1", Email: "noor@msp.test", EmailVerified: true}, "")
	noor.want("POST", "/v1/reset", api.ResetRequest{Confirm: "console.test"}, 403)
	c.want("POST", "/v1/reset", api.ResetRequest{Confirm: "console.other.test"}, 400)
	if got, _ := c.call("POST", "/v1/reset", api.ResetRequest{Confirm: "console.test"}, false); got != 403 {
		t.Fatalf("reset without the console header: %d", got)
	}
	if controlplane.ResetRequested(cfg.DataDir) {
		t.Fatal("a refused reset is waiting")
	}

	var res api.ResetResult
	_ = json.Unmarshal([]byte(c.want("POST", "/v1/reset", api.ResetRequest{Confirm: "console.test", KeepCopy: true}, 202)), &res)
	c.want("POST", "/v1/reset", api.ResetRequest{Confirm: "console.test"}, 409)
	copyPath := filepath.Join(cfg.DataDir, res.Copy)
	oldPin := s.cp.srv.CAPin()

	// Edges elsewhere are told that nothing is published anymore.
	s.cp.srv.Retire(ctx)
	if ec, err := s.cp.srv.EdgeConfig(ctx); err != nil || len(ec.Routes) != 0 {
		t.Fatalf("edge config of a retired server: %d routes, %v", len(ec.Routes), err)
	}
	s.resetNow(t, cfg, configure)

	// As on a first start, with only the new link to get in.
	if s.cp.srv.CAPin() == oldPin {
		t.Fatal("the CA survived")
	}
	jar := b.b.Jar
	b = newSetupBrowser(t, s)
	b.b.Jar = jar // the same person's browser
	eventually(t, "console after the reset", func() bool { c, _ := b.call("GET", "/", nil, nil); return c == 200 })
	if st := b.state(); !st.Needed || st.Session {
		t.Fatalf("state after a reset %+v", st)
	}
	c.b = b.b
	c.want("GET", "/v1/me", nil, 401)
	var orgs []api.Organization
	s.cp.mustCall("GET", "/v1/orgs", nil, &orgs, 200) // with the new bootstrap token
	var audit []api.AuditEvent
	s.cp.mustCall("GET", "/v1/audit", nil, &audit, 200)
	if len(orgs) != 0 || len(audit) != 1 || audit[0].Action != "server.reset" {
		t.Fatalf("after a reset: orgs %+v audit %+v", orgs, audit)
	}
	page, link, _ := strings.Cut(res.SetupURL, "#")
	if page != s.consoleURL+"/setup" {
		t.Fatalf("setup link %q", res.SetupURL)
	}
	b.want("POST", "/setup/api/session", map[string]string{"token": link}, 204)
	if st := b.state(); st.Instance.Org != "" || st.IdentityProvider != nil || st.Recover {
		t.Fatalf("setup remembers %+v", st)
	}
	c = setUp(b)

	// The connector's own command, made anew, works on the same state.
	c.want("POST", "/v1/orgs/mymsp/sites", api.Site{Name: "office"}, 201)
	server, tok = enroll()
	if _, err := agent.EnsureEnrolled(ctx, dir, pki.KindConnector, server, "wrong", tok.CAPin); err == nil || !agent.Enrolled(dir) {
		t.Fatalf("a failed enrollment: %v, still enrolled %v", err, agent.Enrolled(dir))
	}
	if done, err := agent.EnsureEnrolled(ctx, dir, pki.KindConnector, server, tok.Token, tok.CAPin); err != nil || !done {
		t.Fatalf("enroll after the reset: %v %v", done, err)
	}
	if _, err := os.Stat(filepath.Join(dir, agent.ConnectorCache)); !os.IsNotExist(err) {
		t.Fatalf("the old server's config is still cached: %v", err)
	}
	s.cp.runConnector(dir, s.cp.edge)
	eventually(t, "connector online", func() bool { return len(s.cp.edge.Connectors("mymsp", "office")) > 0 })

	// The copy holds what was there, and a reset without one deletes it.
	old, err := store.Open(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	had, err := old.ListOrgs(ctx)
	old.Close()
	if err != nil || len(had) != 1 || had[0].Slug != "mymsp" {
		t.Fatalf("the copy holds %+v, %v", had, err)
	}
	time.Sleep(10 * time.Millisecond)
	c.want("POST", "/v1/reset", api.ResetRequest{Confirm: "console.test"}, 202)
	s.resetNow(t, cfg, configure)
	left, _ := filepath.Glob(filepath.Join(cfg.DataDir, "*before*"))
	if len(left) != 0 {
		t.Fatalf("copies left: %v", left)
	}
}
