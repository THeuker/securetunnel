package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestAccessLog(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for _, slug := range []string{"acme", "globex"} {
		if _, err := s.CreateOrg(ctx, slug, slug); err != nil {
			t.Fatal(err)
		}
	}
	orgs, _ := s.ListOrgs(ctx)
	acme, globex := orgs[0], orgs[1]
	noon := time.Now().Add(-time.Hour).Truncate(time.Minute)
	ev := func(org, who string, at time.Time, status int) api.AccessEvent {
		return api.AccessEvent{Org: org, Resource: "app", Who: who, Outcome: api.AccessOpened, Status: status, Time: at, Until: at, Count: 1, Path: "/"}
	}
	list := func(o api.Organization) []api.AccessEvent {
		t.Helper()
		l, err := s.ListAccess(ctx, o, AccessFilter{Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// Reports of the same minute add up, also from two edges.
	if err := s.AddAccess(ctx, []api.AccessEvent{ev("acme", "a", noon, 200), ev("gone", "a", noon, 200)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAccess(ctx, []api.AccessEvent{ev("acme", "a", noon.Add(20*time.Second), 304), ev("acme", "a", noon.Add(30*time.Second), 500), ev("acme", "a", noon.Add(time.Minute), 200)}); err != nil {
		t.Fatal(err)
	}
	l := list(acme)
	if len(l) != 3 || l[2].Count != 2 || !l[2].Until.Equal(noon.Add(20*time.Second)) {
		t.Fatalf("%+v", l)
	}
	// Old ones go, and the oldest of an organization with too many.
	many := []api.AccessEvent{ev("acme", "old", time.Now().AddDate(0, 0, -31), 200)}
	for i := range 20 {
		many = append(many, ev("acme", fmt.Sprint("u", i), noon, 200))
	}
	if err := s.AddAccess(ctx, append(many, ev("globex", "g", noon, 200))); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeAccess(ctx, time.Now().AddDate(0, 0, -30), 0); err != nil {
		t.Fatal(err)
	}
	if l := list(acme); len(l) != 23 {
		t.Errorf("%d left after 30 days, want 23", len(l))
	}
	if err := s.PurgeAccess(ctx, time.Now().AddDate(0, 0, -30), 5); err != nil {
		t.Fatal(err)
	}
	if l := list(acme); len(l) != 5 || l[0].Who != "u19" {
		t.Errorf("%d left of 5: %+v", len(l), l)
	}
	if l := list(globex); len(l) != 1 {
		t.Errorf("globex has %d", len(l))
	}
}
