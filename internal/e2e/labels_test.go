package e2e

import (
	"net/url"
	"strings"
	"testing"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestResourceLabels(t *testing.T) {
	cp := newCP(t, true)
	_, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	const path = "/v1/orgs/acme/resources"
	res := api.Resource{Name: "wiki", Label: " Company Wiki – 1é ", Hostname: "wiki.acme.test", Site: "home", Target: target, Access: "public"}
	for _, bad := range []string{strings.Repeat("é", 101), "two\nlines", "bell\a", "turned \u202e around"} {
		r := res
		r.Label = bad
		cp.mustCall("POST", path, r, nil, 400)
	}
	var got api.Resource
	cp.mustCall("POST", path, res, &got, 201)
	if got.Name != "wiki" || got.Label != "Company Wiki – 1é" {
		t.Fatalf("created %q %q", got.Name, got.Label)
	}
	got.Label = "Handbook"
	cp.mustCall("PUT", path+"/wiki", got, &got, 200)
	var list []api.Resource
	cp.mustCall("GET", path, nil, &list, 200)
	if len(list) != 1 || list[0].Label != "Handbook" || list[0].Name != "wiki" {
		t.Fatalf("list %+v", list)
	}
	if ev := cp.auditFor("/v1/orgs/acme/audit", "resource.update"); len(ev) != 1 || ev[0].Target != "wiki" || ev[0].Detail != "label Company Wiki – 1é -> Handbook" {
		t.Errorf("audit %+v", ev)
	}
	// Edges have no use for it.
	cfg, err := cp.srv.EdgeConfig(t.Context())
	if err != nil || len(cfg.Routes) != 1 || cfg.Routes[0].Label != "" {
		t.Errorf("edge config %+v %v", cfg.Routes, err)
	}

	// The access log finds a service by its label.
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	b := cp.browser(cp.edge)
	eventually(t, "a visit", func() bool { _, _ = status(b, "https://wiki.acme.test/"); return len(cp.accessLog("acme", "")) > 0 })
	if n := len(cp.accessLog("acme", "q="+url.QueryEscape("handb"))); n == 0 {
		t.Error("the label does not find the visit")
	}
	if n := len(cp.accessLog("acme", "q=handbooks")); n != 0 {
		t.Errorf("another text finds %d visits", n)
	}

	// Sorted by what people see: Handbook, then nas.
	cp.mustCall("POST", path, api.Resource{Name: "nas", Hostname: "nas.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	cp.mustCall("GET", path, nil, &list, 200)
	if len(list) != 2 || list[0].Name != "wiki" {
		t.Errorf("order %+v", list)
	}

	// The name as the label is no label.
	got.Label = "wiki"
	var after api.Resource
	cp.mustCall("PUT", path+"/wiki", got, &after, 200)
	if after.Name != "wiki" || after.Label != "" {
		t.Errorf("after %q %q", after.Name, after.Label)
	}
}
