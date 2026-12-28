package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

func TestPINs(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	must("INSERT INTO organizations (id, slug, name, created_at) VALUES ('o', 'acme', '', 1)")
	must("INSERT INTO sites (id, org_id, name, created_at) VALUES ('s', 'o', 'home', 1)")
	org, site := api.Organization{ID: "o", Slug: "acme"}, api.Site{ID: "s", Name: "home"}
	r, err := s.CreateResource(ctx, org, site, api.Resource{Name: "a", Type: "http", Hostname: "a.test", Target: "t:1", Access: "sso", PIN: "24681357", PINID: "mine"})
	if err != nil || r.PIN != "" || r.PINID == "" || r.PINID == "mine" {
		t.Fatalf("%+v %v", r, err)
	}
	var hash string
	if err := s.db.QueryRow("SELECT pin_hash FROM resources").Scan(&hash); err != nil || len(hash) < 80 {
		t.Fatalf("hash %q %v", hash, err)
	}
	try := func(pin, client string, want error) {
		t.Helper()
		if err := s.TryPIN(ctx, r, pin, client); !errors.Is(err, want) {
			t.Errorf("%s from %s: %v, want %v", pin, client, err, want)
		}
	}
	tries := func(n int, client string, at time.Time) {
		for range n {
			must("INSERT INTO pin_tries (resource_id, client, created_at) VALUES (?, ?, ?)", r.ID, client, at.Unix())
		}
	}
	try("24681357", "c1", nil)
	try("24681358", "c1", ErrWrongPIN)
	tries(PINTriesPerClient-2, "c1", time.Now())
	try("24681357", "c1", nil) // a right one does not count
	try("24681358", "c1", ErrWrongPIN)
	try("24681357", "c1", ErrTooManyPINs)
	try("24681357", "c2", nil)
	for i := range PINTriesPerResource {
		tries(1, fmt.Sprint("x", i), time.Now())
	}
	try("24681357", "c2", ErrTooManyPINs)
	must("UPDATE pin_tries SET created_at = ?", time.Now().Add(-61*time.Minute).Unix())
	try("24681357", "c1", nil)

	// Keep, replace, remove.
	up := func(pin, id string) api.Resource {
		t.Helper()
		in := r
		in.PIN, in.PINID = pin, id
		out, err := s.UpdateResource(ctx, org, site, in)
		if err != nil || out.PIN != "" {
			t.Fatalf("%+v %v", out, err)
		}
		return out
	}
	if kept := up("", r.PINID); kept.PINID != r.PINID {
		t.Error("the PIN did not stay")
	}
	try("24681357", "c1", nil)
	old := r
	if r = up("abcd2468", r.PINID); r.PINID == old.PINID {
		t.Error("a new PIN has the old ID")
	}
	try("abcd2468", "c1", nil)
	try("24681357", "c1", ErrWrongPIN)
	if err := s.TryPIN(ctx, old, "abcd2468", "c1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("checked for the old ID: %v", err)
	}
	r = up("", "")
	try("abcd2468", "c1", ErrNotFound)
	if err := s.db.QueryRow("SELECT pin_hash FROM resources").Scan(&hash); err != nil || hash != "" || r.PINID != "" {
		t.Errorf("after removing it: %q %q", hash, r.PINID)
	}
}
