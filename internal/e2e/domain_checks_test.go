package e2e

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/controlplane"
)

// Every start checks who owns the verified domains. Services under one
// whose TXT record is gone stop, and return with the record.
func TestDomainsCheckedAtStart(t *testing.T) {
	dir, listen := t.TempDir(), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	dns := &fakeDNS{txt: map[string][]string{}, ips: map[string]string{"localhost": "127.0.0.1"}}
	open := func(more ...func(*controlplane.Config)) *cpEnv {
		return newCPFull(t, true, nil, func(c *controlplane.Config) {
			c.DataDir, c.Listen, c.Resolver = dir, listen, dns
			for _, f := range more {
				f(c)
			}
		})
	}
	cp := open()
	_, target := newRecorder(t)
	domains := map[string]api.Domain{}
	for _, org := range []string{"acme", "globex"} {
		cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: org}, nil, 201)
		cp.mustCall("POST", "/v1/orgs/"+org+"/sites", api.Site{Name: "home"}, nil, 201)
	}
	for _, name := range []string{"gone.example", "kept.example", "sub.gone.example"} {
		var d api.Domain
		cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: name}, &d, 201)
		dns.set(d.TXTName, d.TXTValue)
		cp.mustCall("POST", "/v1/orgs/acme/domains/"+name+"/verify", nil, nil, 200)
		domains[name] = d
	}
	hosts := []string{"app.acme.test", "a.gone.example", "a.kept.example", "a.sub.gone.example"}
	for i, h := range hosts {
		cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: fmt.Sprintf("r%d", i), Hostname: h, Site: "home", Target: target, Access: "public"}, nil, 201)
	}
	_, stopConn := cp.enrollConnector("acme", "home", "c1", cp.edge)
	restart := func(more ...func(*controlplane.Config)) {
		t.Helper()
		stopConn()
		cp.stop()
		cp = open(more...)
		_, stopConn = cp.restartConnector("acme", "home", "c1", cp.edge)
	}
	works := func(host string) bool {
		code, _ := status(cp.browser(cp.edge), "https://"+host+"/")
		return code == 200
	}
	// want waits until exactly these hosts work.
	want := func(what string, on ...string) {
		t.Helper()
		var got []string
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			got = nil
			for _, h := range hosts {
				if works(h) {
					got = append(got, h)
				}
			}
			if slices.Equal(got, on) {
				return
			}
		}
		t.Fatalf("%s: %v work, want %v", what, got, on)
	}
	verified := func(name string) api.Domain {
		var list []api.Domain
		cp.mustCall("GET", "/v1/orgs/acme/domains", nil, &list, 200)
		return list[slices.IndexFunc(list, func(d api.Domain) bool { return d.Name == name })]
	}
	want("at first", hosts...)

	// DNS is down: nothing changes, however often it is asked.
	gone := domains["gone.example"]
	for _, d := range domains {
		dns.set(d.TXTName, "broken")
	}
	restart()
	time.Sleep(time.Second)
	want("without DNS", hosts...)

	// DNS returns, and one record is gone: found without another start.
	for _, d := range domains {
		dns.set(d.TXTName, d.TXTValue)
	}
	dns.set(gone.TXTName, "v=spf1 -all")
	off := []string{"app.acme.test", "a.kept.example", "a.sub.gone.example"}
	want("one record gone", off...)
	if d := verified("gone.example"); d.Verified || d.LapsedAt.IsZero() {
		t.Errorf("gone: %+v", d)
	}
	if d := verified("kept.example"); !d.Verified || !d.LapsedAt.IsZero() {
		t.Errorf("kept: %+v", d)
	}
	cp.checkAlerts()
	alerts := func() (open []api.Alert) {
		var all []api.Alert
		cp.mustCall("GET", "/v1/orgs/acme/alerts", nil, &all, 200)
		for _, a := range all {
			if a.Kind == api.AlertDomainLapsed && a.ResolvedAt == nil {
				open = append(open, a)
			}
		}
		return open
	}
	if a := alerts(); len(a) != 1 || a[0].Label != "gone.example" || a[0].Link != "/orgs/acme/domains" {
		t.Errorf("alerts %+v", a)
	}
	// Removing the domain must not turn its service on again, and nobody can
	// publish under it.
	cp.mustCall("DELETE", "/v1/orgs/acme/domains/gone.example", nil, nil, 409)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "new", Hostname: "new.gone.example", Site: "home", Target: target, Access: "public"}, nil, 403)

	// Still off after another start.
	restart()
	want("the next start", off...)

	// Someone presses Check now, or the page does it.
	cp.mustCall("POST", "/v1/orgs/acme/domains/gone.example/verify", nil, nil, 422)
	dns.set(gone.TXTName, gone.TXTValue)
	cp.mustCall("POST", "/v1/orgs/acme/domains/gone.example/verify", nil, nil, 200)
	want("verified again", hosts...)
	cp.checkAlerts()
	if a := alerts(); len(a) != 0 {
		t.Errorf("still open: %+v", a)
	}

	// Without anyone there, it returns by itself.
	dns.set(gone.TXTName)
	restart()
	want("an empty answer", off...)
	dns.set(gone.TXTName, gone.TXTValue)
	want("by itself", hosts...)

	// With the check on hostnames turned off, domains do not matter.
	dns.set(gone.TXTName)
	restart()
	want("gone once more", off...)
	restart(func(c *controlplane.Config) { c.AllowUnverifiedHostnames = true })
	want("unverified hostnames allowed", hosts...)

	// A lapsed domain is free for whoever proves it now.
	restart()
	want("checked again", off...)
	var theirs api.Domain
	cp.mustCall("POST", "/v1/orgs/globex/domains", api.Domain{Name: "a.gone.example"}, &theirs, 201)
	dns.set(theirs.TXTName, theirs.TXTValue)
	cp.mustCall("POST", "/v1/orgs/globex/domains/a.gone.example/verify", nil, nil, 200)
	dns.set(gone.TXTName, gone.TXTValue)
	cp.mustCall("POST", "/v1/orgs/acme/domains/gone.example/verify", nil, nil, 409)
	want("another organization has it", off...)
}
