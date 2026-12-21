package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupWhileOpen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "securetunnel.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetMeta(ctx, "ca_key", "secret"); err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "backup.db")
	v, err := Backup(ctx, path, out)
	if err != nil {
		t.Fatal(err)
	}
	if v != len(migrations) {
		t.Fatalf("backup schema version %d, want %d", v, len(migrations))
	}
	// The server keeps writing; the copy is what it was.
	if err := s.SetMeta(ctx, "ca_key", "changed"); err != nil {
		t.Fatal(err)
	}
	b, err := Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got, err := b.GetMeta(ctx, "ca_key"); err != nil || got != "secret" {
		t.Fatalf("restored ca_key %q %v", got, err)
	}

	if _, err := Backup(ctx, path, out); err == nil {
		t.Fatal("an existing file was overwritten")
	}
	if _, err := Backup(ctx, filepath.Join(dir, "missing.db"), filepath.Join(dir, "x.db")); err == nil {
		t.Fatal("no error for a missing database")
	}
	if _, err := os.Stat(filepath.Join(dir, "x.db")); !os.IsNotExist(err) {
		t.Fatal("a failed backup left a file behind")
	}

	// Restore the backup over the live database, after stopping the server.
	s.Close()
	aside, err := Restore(ctx, out, path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, _ := r.GetMeta(ctx, "ca_key"); got != "secret" {
		t.Fatalf("after restore ca_key %q", got)
	}
	old, err := Open(aside)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if got, _ := old.GetMeta(ctx, "ca_key"); got != "changed" {
		t.Fatalf("set-aside database has ca_key %q", got)
	}
	junk := filepath.Join(dir, "junk.db")
	_ = os.WriteFile(junk, []byte("not a database"), 0o600)
	if _, err := Restore(ctx, junk, path); err == nil {
		t.Fatal("restored a file that is not a database")
	}
}
