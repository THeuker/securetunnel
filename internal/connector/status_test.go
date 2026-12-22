package connector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	dir := t.TempDir()
	write := func(st Status) {
		b, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(dir, StatusFile), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := Health(dir); err == nil || !strings.Contains(err.Error(), "not started") {
		t.Fatalf("no status: %v", err)
	}
	write(Status{Tunnels: 2, Updated: time.Now()})
	if err := Health(dir); err != nil {
		t.Fatalf("connected: %v", err)
	}
	write(Status{Tunnels: 0, Updated: time.Now()})
	if err := Health(dir); err == nil || !strings.Contains(err.Error(), "no tunnel") {
		t.Fatalf("no tunnels: %v", err)
	}
	// A connector that stopped noting its status (hung) is not believed.
	write(Status{Tunnels: 2, Updated: time.Now().Add(-statusStale - time.Second)})
	if err := Health(dir); err == nil || !strings.Contains(err.Error(), "ago") {
		t.Fatalf("stale: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, StatusFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Health(dir); err == nil {
		t.Fatal("broken status file passed")
	}
}
