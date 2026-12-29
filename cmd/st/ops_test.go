package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/connector"
)

// "st health" with no URL checks what runs from the state directory.
func TestHealthPicksTheRole(t *testing.T) {
	state := func(kind string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"kind":"`+kind+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	conn := state("connector")
	if err := runHealth([]string{"-dir", conn}); err == nil || !strings.Contains(err.Error(), "not started") {
		t.Fatalf("connector without status: %v", err)
	}
	b, _ := json.Marshal(connector.Status{Tunnels: 1, Updated: time.Now()})
	if err := os.WriteFile(filepath.Join(conn, connector.StatusFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runHealth([]string{"-dir", conn}); err != nil {
		t.Fatalf("connected connector: %v", err)
	}

	if err := runHealth([]string{"-dir", state("edge")}); err == nil || !strings.Contains(err.Error(), "not started") {
		t.Fatalf("edge: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) }))
	defer srv.Close()
	if err := runHealth([]string{srv.URL}); err != nil {
		t.Fatalf("URL: %v", err)
	}
	if err := runHealth([]string{"-dir", conn, "extra"}); err == nil {
		t.Fatal("extra argument accepted")
	}
}
