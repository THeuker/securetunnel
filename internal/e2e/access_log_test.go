package e2e

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

func (c *cpEnv) accessLog(org, query string) []api.AccessEvent {
	c.t.Helper()
	var out []api.AccessEvent
	c.mustCall("GET", "/v1/orgs/"+org+"/access-log?"+query, nil, &out, 200)
	return out
}

func TestAccessLog(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	_, target := newRecorder(t)
	device := tlsServer(t, nil) // echoes upgrades
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := l.Addr().String()
	l.Close()
	port := freePort(t)
	for _, r := range []api.Resource{
		{Name: "app", Hostname: "app.acme.test", Target: target},
		{Name: "gone", Hostname: "gone.acme.test", Target: gone},
		{Name: "device", Hostname: "device.acme.test", Target: device, Scheme: "https", InsecureSkipVerify: true, Access: "public"},
		{Name: "listed", Hostname: "listed.acme.test", Target: target, AllowIPs: []string{"192.0.2.0/24"}},
		{Name: "raw", Type: "tcp", Access: "public", ListenPort: port, Target: echoTarget(t)},
	} {
		r.Site = "home"
		cp.mustCall("POST", "/v1/orgs/acme/resources", r, nil, 201)
	}
	cp.mustCall("PUT", "/v1/orgs/acme/policies/no-admin", api.Policy{Text: `forbid (principal, action, resource == Resource::"app") when { context.path like "/admin*" };`}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	s.idp.SetUser(oidctest.User{Subject: "u-1", Email: "alice@acme.test", EmailVerified: true})
	b := ssoBrowser(t, cp, s.idp, cp.edge.Addrs().HTTPS, true)
	eventually(t, "signed in", func() bool { r, _ := fetch(t, b, s.app("app.acme.test")+"/?token=secret"); return r.StatusCode == 200 })
	for i := range 5 {
		fetch(t, b, fmt.Sprintf("%s/img/%d", s.app("app.acme.test"), i))
	}
	if r, _ := fetch(t, b, s.app("app.acme.test")+"/admin"); r.StatusCode != 403 {
		t.Fatalf("policy: %d", r.StatusCode)
	}
	if r, _ := fetch(t, b, s.app("gone.acme.test")+"/x"); r.StatusCode != 502 {
		t.Fatalf("gone: %d", r.StatusCode)
	}
	if r, _ := fetch(t, b, s.app("listed.acme.test")+"/"); r.StatusCode != 403 {
		t.Fatalf("listed: %d", r.StatusCode)
	}
	// An open WebSocket shows at once, not when it ends.
	req, _ := http.NewRequest("GET", s.app("device.acme.test")+"/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	ws, err := b.Do(req)
	if err != nil || ws.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", ws, err)
	}
	defer ws.Body.Close()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var all []api.AccessEvent
	find := func(resource, outcome string) (n int, first api.AccessEvent) {
		for _, e := range all {
			if e.Resource == resource && e.Outcome == outcome {
				n += e.Count
				first = e
			}
		}
		return n, first
	}
	eventually(t, "everything in the log", func() bool {
		all = cp.accessLog("acme", "limit=1000")
		a, _ := find("app", "opened")
		r, _ := find("raw", "opened")
		w, _ := find("device", "opened")
		return a == 6 && r == 1 && w == 1
	})
	for _, want := range []struct{ resource, outcome, who, reason string }{
		{"app", "opened", "alice@acme.test", ""},
		{"app", "refused", "alice@acme.test", "Refused by policy no-admin"},
		{"gone", "failed", "alice@acme.test", "The connector cannot reach it: "},
		{"listed", "refused", "", "This address is not allowed"},
		{"device", "opened", "", ""},
		{"raw", "opened", "", ""},
	} {
		n, e := find(want.resource, want.outcome)
		if n == 0 || e.Who != want.who || !strings.HasPrefix(e.Reason, want.reason) || (want.reason == "") != (e.Reason == "") || e.Client != "127.0.0.1" {
			t.Errorf("%s %s: %d %+v", want.resource, want.outcome, n, e)
		}
	}
	for _, e := range all {
		if strings.Contains(fmt.Sprint(e), "secret") {
			t.Errorf("a query in the log: %+v", e)
		}
	}
	if got := cp.accessLog("acme", "resource=gone"); len(got) == 0 || got[0].Resource != "gone" {
		t.Errorf("by resource: %+v", got)
	}
	if got := cp.accessLog("acme", "q=100%25"); len(got) != 0 {
		t.Errorf("a %% matches everything: %+v", got)
	}
	// Another organization sees nothing of it.
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
	if got := cp.accessLog("globex", ""); len(got) != 0 {
		t.Errorf("globex sees %+v", got)
	}
}
