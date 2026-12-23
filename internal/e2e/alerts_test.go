package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/connector"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/notify"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// hookRecorder is a webhook receiver that keeps what it was sent, by path.
type hookRecorder struct {
	srv *httptest.Server
	mu  sync.Mutex
	got map[string][]hookCall
}

type hookCall struct {
	header http.Header
	body   []byte
}

func newHookRecorder(t *testing.T) *hookRecorder {
	h := &hookRecorder{got: map[string][]hookCall{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		if r.URL.Path == "/fail" {
			http.Error(w, "nope", http.StatusInternalServerError)
			return
		}
		b, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.got[r.URL.Path] = append(h.got[r.URL.Path], hookCall{r.Header.Clone(), b})
		h.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hookRecorder) calls(path string) []hookCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]hookCall(nil), h.got[path]...)
}

// events reads the generic webhook calls to path: event and alert kind.
func (h *hookRecorder) events(path string) []string {
	var out []string
	for _, c := range h.calls(path) {
		var m struct {
			Event string     `json:"event"`
			Alert *api.Alert `json:"alert"`
		}
		_ = json.Unmarshal(c.body, &m)
		e := m.Event
		if m.Alert != nil {
			e += " " + m.Alert.Kind + " " + m.Alert.Label
		}
		out = append(out, e)
	}
	return out
}

// fakeSMTP accepts mail without TLS and keeps each message.
type fakeSMTP struct {
	addr string
	mu   sync.Mutex
	msgs []string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSMTP{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(s string) { io.WriteString(c, s+"\r\n") }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 fake")
		case strings.HasPrefix(cmd, "DATA"):
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.msgs = append(f.msgs, b.String())
			f.mu.Unlock()
			say("250 queued")
		case strings.HasPrefix(cmd, "QUIT"):
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (f *fakeSMTP) messages() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.msgs...)
}

const offlineAfter = 1500 * time.Millisecond

func newAlertCP(t *testing.T, mail *fakeSMTP) *cpEnv {
	return newCPFull(t, true, nil, func(c *controlplane.Config) {
		c.Alerts = controlplane.AlertConfig{OfflineAfter: offlineAfter, CheckInterval: time.Hour, SecretWarningDays: 30}
		c.MaxPollWait = 200 * time.Millisecond
		c.MetricsListen = "127.0.0.1:0"
		c.ConsoleURL = "https://console.test:1"
		if mail != nil {
			host, port, _ := net.SplitHostPort(mail.addr)
			p, _ := strconv.Atoi(port)
			c.SMTP = &notify.SMTP{Host: host, Port: p, From: "SecureTunnel <alerts@msp.test>", TLS: "none"}
		}
	})
}

func (c *cpEnv) checkAlerts() {
	c.t.Helper()
	if err := c.srv.AlertsCheck(context.Background()); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cpEnv) openAlerts(path string) []api.Alert {
	c.t.Helper()
	var all, open []api.Alert
	c.mustCall("GET", path, nil, &all, 200)
	for _, a := range all {
		if a.ResolvedAt == nil {
			open = append(open, a)
		}
	}
	return open
}

func TestAlertsAndNotifications(t *testing.T) {
	mail := newFakeSMTP(t)
	cp := newAlertCP(t, mail)
	hooks := newHookRecorder(t)
	_, target := origin(t)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme", Name: "Acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)

	// Provider channels: every organization's alerts.
	var generic, slack, teams, email api.Channel
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "psa", Type: "webhook", Target: hooks.srv.URL + "/generic"}, &generic, 201)
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "slack", Type: "slack", Target: hooks.srv.URL + "/slack"}, &slack, 201)
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "teams", Type: "teams", Target: hooks.srv.URL + "/teams",
		Kinds: []string{api.AlertConnectorOffline}}, &teams, 201)
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "noc", Type: "email", Target: "noc@msp.test, Oncall <oncall@msp.test>"}, &email, 201)
	if len(generic.Secret) != 64 || slack.Secret != "" || generic.Hint != strings.TrimPrefix(hooks.srv.URL, "http://") || generic.Target != "" {
		t.Fatalf("created %+v / %+v", generic, slack)
	}
	if email.Hint != "noc@msp.test, oncall@msp.test" {
		t.Fatalf("email hint %q", email.Hint)
	}
	var listed []api.Channel
	cp.mustCall("GET", "/v1/channels", nil, &listed, 200)
	for _, c := range listed {
		if c.Secret != "" || c.Target != "" {
			t.Fatalf("a read gives away %+v", c)
		}
	}
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "psa", Type: "webhook", Target: hooks.srv.URL + "/x"}, nil, 409)
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "bad", Type: "pager", Target: hooks.srv.URL}, nil, 400)
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "bad", Type: "email", Target: "not an address"}, nil, 400)
	cp.mustCall("POST", "/v1/channels", api.Channel{Name: "bad", Type: "webhook", Target: hooks.srv.URL, Kinds: []string{"nope"}}, nil, 400)

	t.Run("a test notification is signed", func(t *testing.T) {
		var res api.ChannelTest
		cp.mustCall("POST", "/v1/channels/"+generic.ID+"/test", nil, &res, 200)
		if !res.OK {
			t.Fatalf("test: %+v", res)
		}
		c := hooks.calls("/generic")
		if len(c) != 1 || !strings.Contains(string(c[0].body), `"event":"alert.test"`) {
			t.Fatalf("test calls %+v", c)
		}
		ts, _ := strconv.ParseInt(c[0].header.Get("X-St-Timestamp"), 10, 64)
		if c[0].header.Get("X-St-Signature") != notify.Sign(generic.Secret, ts, c[0].body) {
			t.Fatal("signature does not verify")
		}
		cp.mustCall("POST", "/v1/channels/"+email.ID+"/test", nil, &res, 200)
		if m := mail.messages(); !res.OK || len(m) != 1 || !strings.Contains(m[0], "Subject: [SecureTunnel] Test notification") || !strings.Contains(m[0], "To: noc@msp.test, oncall@msp.test") {
			t.Fatalf("test email %+v %q", res, m)
		}
	})

	t.Run("a failing channel shows its error", func(t *testing.T) {
		var bad api.Channel
		cp.mustCall("POST", "/v1/channels", api.Channel{Name: "broken", Type: "slack", Target: hooks.srv.URL + "/fail", Kinds: []string{api.AlertSecretExpiring}}, &bad, 201)
		var res api.ChannelTest
		cp.mustCall("POST", "/v1/channels/"+bad.ID+"/test", nil, &res, 200)
		if res.OK || !strings.Contains(res.Error, "500") {
			t.Fatalf("test of a failing channel: %+v", res)
		}
		var list []api.Channel
		cp.mustCall("GET", "/v1/channels", nil, &list, 200)
		for _, c := range list {
			if c.ID == bad.ID && (c.LastError == "" || c.LastErrorAt == nil) {
				t.Fatalf("no error recorded: %+v", c)
			}
		}
		var redir api.Channel
		cp.mustCall("POST", "/v1/channels", api.Channel{Name: "redirect", Type: "slack", Target: hooks.srv.URL + "/redirect", Kinds: []string{api.AlertSecretExpiring}}, &redir, 201)
		cp.mustCall("POST", "/v1/channels/"+redir.ID+"/test", nil, &res, 200)
		if res.OK || !strings.Contains(res.Error, "redirects are not followed") {
			t.Fatalf("redirect: %+v", res)
		}
	})

	// A connector that runs, then stops.
	_, stop := cp.enrollConnector("acme", "home", "c1", cp.edge)
	eventually(t, "c1 reports its tunnel", func() bool {
		var cs []api.Connector
		cp.mustCall("GET", "/v1/orgs/acme/sites/home/connectors", nil, &cs, 200)
		return len(cs) == 1 && cs[0].Tunnels != nil && *cs[0].Tunnels > 0
	})
	time.Sleep(offlineAfter)
	cp.checkAlerts()
	if a := cp.openAlerts("/v1/alerts"); len(a) != 0 {
		t.Fatalf("alerts for a healthy connector: %+v", a)
	}

	stop()
	time.Sleep(offlineAfter + 500*time.Millisecond)
	cp.checkAlerts()
	cp.checkAlerts() // a second run must not open or send it again
	open := cp.openAlerts("/v1/alerts")
	if len(open) != 1 || open[0].Kind != api.AlertConnectorOffline || open[0].Label != "acme / home / c1" || open[0].Org != "acme" ||
		open[0].Link != "/orgs/acme/sites" || !strings.HasPrefix(open[0].Detail, "No contact since") {
		t.Fatalf("open alerts %+v", open)
	}
	if a := cp.openAlerts("/v1/orgs/acme/alerts"); len(a) != 1 {
		t.Fatalf("acme sees %+v", a)
	}
	if a := cp.openAlerts("/v1/orgs/globex/alerts"); len(a) != 0 {
		t.Fatalf("globex sees acme's alerts: %+v", a)
	}
	var orgs []api.Organization
	cp.mustCall("GET", "/v1/orgs", nil, &orgs, 200)
	if orgs[0].Slug != "acme" || orgs[0].OpenAlerts != 1 || orgs[1].OpenAlerts != 0 {
		t.Fatalf("orgs %+v", orgs)
	}
	eventually(t, "notifications sent", func() bool {
		return len(hooks.events("/generic")) == 2 && len(hooks.calls("/slack")) == 1 && len(hooks.calls("/teams")) == 1 && len(mail.messages()) == 2
	})
	if ev := hooks.events("/generic"); ev[1] != "alert.opened connector.offline acme / home / c1" {
		t.Fatalf("generic events %q", ev)
	}
	var body struct {
		Alert struct {
			URL string `json:"url"`
		} `json:"alert"`
	}
	_ = json.Unmarshal(hooks.calls("/generic")[1].body, &body)
	if body.Alert.URL != "https://console.test:1/#/orgs/acme/sites" {
		t.Fatalf("link %q", body.Alert.URL)
	}
	if s := string(hooks.calls("/slack")[0].body); !strings.Contains(s, `*Connector offline*\nacme / home / c1`) || !strings.Contains(s, "|Open in the console>") {
		t.Fatalf("slack %s", s)
	}
	if s := string(hooks.calls("/teams")[0].body); !strings.Contains(s, `"contentType":"application/vnd.microsoft.card.adaptive"`) || !strings.Contains(s, `"Action.OpenUrl"`) {
		t.Fatalf("teams %s", s)
	}
	if m := mail.messages()[1]; !strings.Contains(m, "Subject: [SecureTunnel] Connector offline: acme / home / c1") {
		t.Fatalf("email %q", m)
	}

	// Back online: resolved, once.
	_, stop2 := cp.restartConnector("acme", "home", "c1", cp.edge)
	defer stop2()
	eventually(t, "c1 back", func() bool { return len(cp.edge.Connectors("acme", "home")) > 0 })
	time.Sleep(300 * time.Millisecond) // its next poll
	cp.checkAlerts()
	cp.checkAlerts()
	if a := cp.openAlerts("/v1/alerts"); len(a) != 0 {
		t.Fatalf("still open: %+v", a)
	}
	eventually(t, "resolved sent", func() bool { return len(hooks.events("/generic")) == 3 })
	time.Sleep(200 * time.Millisecond)
	if ev := hooks.events("/generic"); len(ev) != 3 || ev[2] != "alert.resolved connector.offline acme / home / c1" {
		t.Fatalf("generic events %q", ev)
	}
	// The Teams channel only wants offline alerts: it got the opening and
	// the resolution.
	eventually(t, "teams resolved", func() bool { return len(hooks.calls("/teams")) == 2 })
	if !strings.Contains(string(hooks.calls("/teams")[1].body), "Resolved: Connector offline") {
		t.Fatalf("teams resolved %s", hooks.calls("/teams")[1].body)
	}

	t.Run("a connector without a tunnel", func(t *testing.T) {
		tok := cp.connectorToken("acme", "home", "c2")
		dir := t.TempDir()
		if _, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, dir); err != nil {
			t.Fatal(err)
		}
		// It reaches the control plane, but its edge address goes nowhere.
		conn, err := connector.New(connector.Config{StateDir: dir, Edge: "127.0.0.1:1", EdgeQUIC: "127.0.0.1:1", ServerName: "localhost",
			QUICTimeout: 200 * time.Millisecond, Connections: 1}, testLogger(t))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _ = conn.Run(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		eventually(t, "c2 reports no tunnel", func() bool {
			var cs []api.Connector
			cp.mustCall("GET", "/v1/orgs/acme/sites/home/connectors", nil, &cs, 200)
			for _, c := range cs {
				if c.Name == "c2" && c.Tunnels != nil {
					return *c.Tunnels == 0
				}
			}
			return false
		})
		time.Sleep(offlineAfter)
		cp.checkAlerts()
		open := cp.openAlerts("/v1/orgs/acme/alerts")
		if len(open) != 1 || open[0].Kind != api.AlertConnectorNoTunnel || open[0].Label != "acme / home / c2" {
			t.Fatalf("open %+v", open)
		}
		// Revoking it resolves it.
		cp.mustCall("DELETE", "/v1/orgs/acme/sites/home/connectors/c2", nil, nil, 204)
		cp.checkAlerts()
		if a := cp.openAlerts("/v1/orgs/acme/alerts"); len(a) != 0 {
			t.Fatalf("open after revocation %+v", a)
		}
	})

	t.Run("metrics", func(t *testing.T) {
		resp, err := http.Get("http://" + cp.srv.MetricsAddr() + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		m := string(b)
		for _, want := range []string{
			`st_organizations 2`,
			`st_connectors{org="acme",site="home",state="online"} 1`,
			`st_connectors{org="acme",site="home",state="offline"} 0`,
			`st_edges{state="online"} 1`,
			`st_alerts_open{kind="connector.offline"} 0`,
			`st_certificate_expiry_seconds{kind="connector",org="acme",site="home",name="c1"}`,
			"# TYPE st_connectors gauge",
		} {
			if !strings.Contains(m, want) {
				t.Errorf("metrics lack %q:\n%s", want, m)
			}
		}
	})
}

// Organization admins set up their own channels, but cannot point them at
// the MSP's network.
func TestOrganizationChannels(t *testing.T) {
	cp := newAlertCP(t, nil)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
	var tok api.APIToken
	cp.mustCall("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "ci", Role: "admin"}, &tok, 201)
	own := cp.as(tok.Token)

	for _, bad := range []string{
		"http://hooks.example.com/x", // not https
		"https://127.0.0.1/x",
		"https://10.1.2.3/x",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/x",
		"https://[fd00::1]/x",
		"https://localhost/x",
		"https://user:pw@hooks.example.com/x",
	} {
		var e api.Error
		if got := own.call("POST", "/v1/orgs/acme/channels", api.Channel{Name: "x", Type: "webhook", Target: bad}, &e); got != 400 {
			t.Errorf("%s: %d", bad, got)
		}
	}
	var e api.Error
	if got := own.call("POST", "/v1/orgs/acme/channels", api.Channel{Name: "mail", Type: "email", Target: "a@acme.test"}, &e); got != 400 || !strings.Contains(e.Error, "not set up") {
		t.Fatalf("email without smtp: %d %q", got, e.Error)
	}
	var ch api.Channel
	own.mustCall("POST", "/v1/orgs/acme/channels", api.Channel{Name: "teams", Type: "teams", Target: "https://example.invalid/workflows/x"}, &ch, 201)
	if ch.Org != "acme" || ch.Hint != "example.invalid" {
		t.Fatalf("created %+v", ch)
	}
	// Provider routes and other organizations stay closed.
	own.mustCall("GET", "/v1/channels", nil, nil, 403)
	own.mustCall("GET", "/v1/alerts", nil, nil, 403)
	own.mustCall("GET", "/v1/orgs/globex/channels", nil, nil, 404)
	own.mustCall("DELETE", "/v1/channels/"+ch.ID, nil, nil, 403)
	cp.mustCall("DELETE", "/v1/channels/"+ch.ID, nil, nil, 404) // not a provider channel
	var list []api.Channel
	cp.mustCall("GET", "/v1/channels", nil, &list, 200)
	if len(list) != 0 {
		t.Fatalf("provider channels %+v", list)
	}
	cp.mustCall("POST", "/v1/orgs/acme/tokens", api.APIToken{Name: "view", Role: "viewer"}, &tok, 201)
	viewer := cp.as(tok.Token)
	viewer.mustCall("GET", "/v1/orgs/acme/channels", nil, nil, 200)
	viewer.mustCall("POST", "/v1/orgs/acme/channels/"+ch.ID+"/test", nil, nil, 403)
	own.mustCall("DELETE", "/v1/orgs/acme/channels/"+ch.ID, nil, nil, 204)
	if ev := cp.auditFor("/v1/orgs/acme/audit", "channel.create"); len(ev) != 1 || ev[0].Detail != "teams example.invalid" {
		t.Fatalf("audit %+v", ev)
	}
}

func TestSecretExpiryAlerts(t *testing.T) {
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	cp := newCPFull(t, false, &ssoOpts{edgePort: freePort(t), idpClient: idp.Server.Client(), console: true}, func(c *controlplane.Config) {
		c.Alerts = controlplane.AlertConfig{CheckInterval: time.Hour}
	})
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	put := func(path, expires string, want int) {
		t.Helper()
		cp.mustCall("PUT", path, api.IdentityProvider{Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret, SecretExpires: expires}, nil, want)
	}
	put("/v1/orgs/acme/identity-provider", "next year", 400)
	soon := time.Now().AddDate(0, 0, 10).Format(time.DateOnly)
	past := time.Now().AddDate(0, 0, -2).Format(time.DateOnly)
	later := time.Now().AddDate(0, 0, 90).Format(time.DateOnly)

	put("/v1/orgs/acme/identity-provider", soon, 200)
	put("/v1/provider/identity-provider", later, 200)
	var got api.IdentityProvider
	cp.mustCall("GET", "/v1/orgs/acme/identity-provider", nil, &got, 200)
	if got.SecretExpires != soon {
		t.Fatalf("read back %+v", got)
	}
	cp.checkAlerts()
	open := cp.openAlerts("/v1/alerts")
	if len(open) != 1 || open[0].Kind != api.AlertSecretExpiring || open[0].Label != "Sign-in for acme" || open[0].Link != "/orgs/acme/sign-in" ||
		!strings.Contains(open[0].Detail, "expires on "+soon) {
		t.Fatalf("open %+v", open)
	}
	put("/v1/orgs/acme/identity-provider", past, 200)
	put("/v1/provider/identity-provider", soon, 200)
	cp.checkAlerts()
	open = cp.openAlerts("/v1/alerts")
	if len(open) != 2 {
		t.Fatalf("open %+v", open)
	}
	for _, a := range open {
		switch a.Label {
		case "Sign-in for acme":
			if !strings.Contains(a.Detail, "expired on "+past) {
				t.Fatalf("expired %+v", a)
			}
		case "Staff sign-in":
			if a.Org != "" || a.Link != "/provider/sign-in" {
				t.Fatalf("staff %+v", a)
			}
		default:
			t.Fatalf("unexpected %+v", a)
		}
	}
	// Organization admins see only their own.
	if a := cp.openAlerts("/v1/orgs/acme/alerts"); len(a) != 1 {
		t.Fatalf("acme sees %+v", a)
	}
	// A new secret, with a later date, resolves it; no date, too.
	put("/v1/orgs/acme/identity-provider", later, 200)
	put("/v1/provider/identity-provider", "", 200)
	cp.checkAlerts()
	if a := cp.openAlerts("/v1/alerts"); len(a) != 0 {
		t.Fatalf("open after renewal %+v", a)
	}
}

func TestBuiltinEdgeAlert(t *testing.T) {
	cp := newCPFull(t, false, nil, func(c *controlplane.Config) { c.Alerts = controlplane.AlertConfig{CheckInterval: time.Hour} })
	var mu sync.Mutex
	var failing error
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cp.srv.WatchEdgeConfig(ctx, func(api.EdgeConfig) error { return nil }, func(context.Context) error {
			mu.Lock()
			defer mu.Unlock()
			return failing
		})
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	eventually(t, "built-in edge listed", func() bool {
		var es []api.Edge
		cp.mustCall("GET", "/v1/edges", nil, &es, 200)
		return len(es) == 1 && es[0].Builtin
	})
	mu.Lock()
	failing = io.ErrUnexpectedEOF
	mu.Unlock()
	cp.checkAlerts()
	cp.checkAlerts()
	if a := cp.openAlerts("/v1/alerts"); len(a) != 0 {
		t.Fatalf("open after two failed checks: %+v", a)
	}
	cp.checkAlerts()
	open := cp.openAlerts("/v1/alerts")
	if len(open) != 1 || open[0].Kind != api.AlertEdgeOffline || open[0].Label != "Built-in edge" || open[0].Org != "" || !strings.Contains(open[0].Detail, "unexpected EOF") {
		t.Fatalf("open %+v", open)
	}
	mu.Lock()
	failing = nil
	mu.Unlock()
	cp.checkAlerts()
	if a := cp.openAlerts("/v1/alerts"); len(a) != 0 {
		t.Fatalf("open after recovery %+v", a)
	}
}
