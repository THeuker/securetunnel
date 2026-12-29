package e2e

import (
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestDomainVerification(t *testing.T) {
	cp := newCP(t, true)
	_, target := newRecorder(t)
	for _, org := range []string{"acme", "globex"} {
		cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: org}, nil, 201)
		cp.mustCall("POST", "/v1/orgs/"+org+"/sites", api.Site{Name: "home"}, nil, 201)
	}
	res := func(org, name, host string, want int) {
		t.Helper()
		cp.mustCall("POST", "/v1/orgs/"+org+"/resources", api.Resource{Name: name, Hostname: host, Site: "home", Target: target, Access: "public"}, nil, want)
	}

	// Names under <org>.<default_domain> need no verification; another
	// organization's are off limits.
	res("acme", "a1", "app.acme.test", 201)
	res("acme", "a2", "deep.app.ACME.test", 201)
	res("acme", "a3", "app.globex.test", 403)
	res("acme", "a4", "acme.example.com", 403)

	t.Run("verify with a TXT record", func(t *testing.T) {
		var d api.Domain
		cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "Acme.Example.com."}, &d, 201)
		if d.Name != "acme.example.com" || d.Verified || d.TXTName != "_securetunnel-challenge.acme.example.com" || len(d.TXTValue) < 40 {
			t.Fatalf("added %+v", d)
		}
		cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "acme.example.com"}, nil, 409)
		cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "com"}, nil, 400)
		cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "x.acme.test"}, nil, 400)

		// Not there yet, then the wrong value, then the right one.
		cp.mustCall("POST", "/v1/orgs/acme/domains/acme.example.com/verify", nil, nil, 422)
		cp.dns.set(d.TXTName, "securetunnel-domain-verification=wrong")
		cp.mustCall("POST", "/v1/orgs/acme/domains/acme.example.com/verify", nil, nil, 422)
		res("acme", "a4", "acme.example.com", 403) // still unverified
		cp.dns.set(d.TXTName, "v=spf1 -all", d.TXTValue)
		cp.mustCall("POST", "/v1/orgs/acme/domains/acme.example.com/verify", nil, &d, 200)
		if !d.Verified || d.VerifiedAt.IsZero() {
			t.Fatalf("verified %+v", d)
		}
		res("acme", "a4", "acme.example.com", 201)
		res("acme", "a5", "portal.acme.example.com", 201)
		res("acme", "a6", "evilacme.example.com", 403) // a suffix, not a subdomain
	})

	t.Run("where it leads", func(t *testing.T) {
		look := func(name string) (out api.DomainDNS) {
			t.Helper()
			cp.mustCall("GET", "/v1/orgs/acme/domains/"+name+"/dns", nil, &out, 200)
			return out
		}
		states := func(d api.DomainDNS) string {
			s := d.Wildcard.State
			for _, h := range d.Hosts {
				s += " " + h.Resource + ":" + h.State
			}
			return s
		}
		d := look("acme.example.com")
		if !d.Proven || len(d.Edge) != 1 || d.Edge[0] != "127.0.0.1" || d.Wildcard.Hostname != "*.acme.example.com" || states(d) != "missing a4:missing a5:missing" {
			t.Errorf("nothing in DNS: %+v", d)
		}
		cp.dns.point("portal.acme.example.com", "127.0.0.1")
		if d = look("acme.example.com"); states(d) != "missing a4:missing a5:ok" || !d.Hosts[1].Certificate {
			t.Errorf("one name: %+v", d)
		}
		cp.dns.point("*.acme.example.com", "203.0.113.9")
		if d = look("acme.example.com"); states(d) != "elsewhere a4:missing a5:ok" || len(d.Wildcard.Found) != 1 || d.Wildcard.Found[0] != "203.0.113.9" {
			t.Errorf("elsewhere: %+v", d)
		}
		cp.dns.point("*.acme.example.com", "127.0.0.1")
		if d = look("acme.example.com"); states(d) != "ok a4:missing a5:ok" { // a wildcard leaves out the domain itself
			t.Errorf("wildcard: %+v", d)
		}
		cp.dns.point("localhost", "broken")
		if d = look("acme.example.com"); states(d) != "unknown a4:unknown a5:unknown" {
			t.Errorf("edge not found: %+v", d)
		}
		cp.dns.point("localhost", "127.0.0.1")

		var fresh api.Domain
		cp.mustCall("POST", "/v1/orgs/acme/domains", api.Domain{Name: "fresh.example.org"}, &fresh, 201)
		if look(fresh.Name).Proven {
			t.Error("proven without a record")
		}
		cp.dns.set(fresh.TXTName, fresh.TXTValue)
		if !look(fresh.Name).Proven {
			t.Error("the record is not seen")
		}
		cp.mustCall("DELETE", "/v1/orgs/acme/domains/"+fresh.Name, nil, nil, 204)
		cp.mustCall("GET", "/v1/orgs/globex/domains/acme.example.com/dns", nil, nil, 404)
	})

	t.Run("no overlapping domains across organizations", func(t *testing.T) {
		for _, name := range []string{"acme.example.com", "app.acme.example.com", "example.com"} {
			var d api.Domain
			cp.mustCall("POST", "/v1/orgs/globex/domains", api.Domain{Name: name}, &d, 201)
			cp.dns.set(d.TXTName, d.TXTValue) // globex really controls the records
			cp.mustCall("POST", "/v1/orgs/globex/domains/"+name+"/verify", nil, nil, 409)
		}
		res("globex", "g1", "portal.acme.example.com", 403)
		// An unrelated domain is fine.
		var d api.Domain
		cp.mustCall("POST", "/v1/orgs/globex/domains", api.Domain{Name: "globex.example.net"}, &d, 201)
		cp.dns.set(d.TXTName, d.TXTValue)
		cp.mustCall("POST", "/v1/orgs/globex/domains/globex.example.net/verify", nil, nil, 200)
		res("globex", "g1", "www.globex.example.net", 201)
	})

	t.Run("a domain in use cannot be deleted", func(t *testing.T) {
		cp.mustCall("DELETE", "/v1/orgs/acme/domains/acme.example.com", nil, nil, 409)
		cp.mustCall("DELETE", "/v1/orgs/acme/resources/a4", nil, nil, 204)
		cp.mustCall("DELETE", "/v1/orgs/acme/resources/a5", nil, nil, 204)
		cp.mustCall("DELETE", "/v1/orgs/acme/domains/acme.example.com", nil, nil, 204)
		cp.mustCall("DELETE", "/v1/orgs/acme/domains/acme.example.com", nil, nil, 404)
		// Freed: now another organization can verify it.
		cp.mustCall("POST", "/v1/orgs/globex/domains/example.com/verify", nil, nil, 200)
	})

	t.Run("listed with records and audited", func(t *testing.T) {
		var list []api.Domain
		cp.mustCall("GET", "/v1/orgs/globex/domains", nil, &list, 200)
		if len(list) != 4 || list[0].TXTValue == "" {
			t.Fatalf("globex domains %+v", list)
		}
		var ev []api.AuditEvent
		cp.mustCall("GET", "/v1/orgs/globex/audit?limit=100", nil, &ev, 200)
		seen := map[string]bool{}
		for _, e := range ev {
			seen[e.Action] = true
		}
		for _, a := range []string{"domain.add", "domain.verify", "domain.verify.conflict"} {
			if !seen[a] {
				t.Errorf("audit misses %s", a)
			}
		}
	})
}
