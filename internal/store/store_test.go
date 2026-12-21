package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// A database created by schema v1 (the first control plane release) must
// migrate, and its HTTP resources must stay public rather than suddenly
// require a sign-in nobody has set up.
func TestMigrateFromV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		schemaV1,
		"INSERT INTO meta (key, value) VALUES ('config_version', '7')",
		"PRAGMA user_version = 1",
		"INSERT INTO organizations VALUES ('org_1', 'acme', 'Acme', 1)",
		"INSERT INTO sites VALUES ('site_1', 'org_1', 'home', 1)",
		`INSERT INTO resources (id, org_id, site_id, name, type, hostname, target, created_at)
		 VALUES ('res_1', 'org_1', 'site_1', 'app', 'http', 'app.acme.test', '10.0.0.5:80', 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res, err := s.ResourceByHostname(ctx, "app.acme.test")
	if err != nil {
		t.Fatal(err)
	}
	if res.Access != "public" || res.Org != "acme" {
		t.Fatalf("migrated resource %+v", res)
	}
	if v, _ := s.ConfigVersion(ctx); v != 7 {
		t.Fatalf("config version %d", v)
	}
	var uv int
	_ = s.db.QueryRow("PRAGMA user_version").Scan(&uv)
	if uv != len(migrations) {
		t.Fatalf("user_version %d", uv)
	}
	// Opening again is a no-op.
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}
