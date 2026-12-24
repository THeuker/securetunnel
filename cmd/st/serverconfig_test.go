package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The log tells how to get a setup link, never the link.
func TestSetupHint(t *testing.T) {
	h := setupHint("/etc/securetunnel/server.yaml")
	if !strings.Contains(h, "docker compose exec securetunnel st server setup-link -config /etc/securetunnel/server.yaml\n") || strings.Contains(h, "/setup#") {
		t.Fatal(h)
	}
}

func TestServerFromDomain(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "server.yaml")
	if _, err := loadServer(missing); err == nil {
		t.Fatal("no file and no domain accepted")
	}
	t.Setenv("ST_DOMAIN", "ST.Example.com.")
	f, err := loadServer(missing)
	if err != nil {
		t.Fatal(err)
	}
	if f.ConsoleURL != "https://console.st.example.com" || f.AuthURL != "https://auth.st.example.com" ||
		f.EdgeAddress != "edge.st.example.com:443" || f.DefaultDomain != "st.example.com" ||
		!slices.Contains(f.Hostnames, "api.st.example.com") {
		t.Fatalf("config %+v", f.Config)
	}
	if f.Edge.Hostname != "edge.st.example.com" || f.Edge.Listen.HTTPS != ":443" || f.Edge.Listen.HTTP != ":80" || f.Edge.TLS.Mode != "acme" || f.Edge.TLS.ACME.Storage == "" {
		t.Fatalf("edge %+v", f.Edge)
	}

	// A file added later for one setting keeps the same data and addresses.
	added := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(added, []byte("session_lifetime: 8h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if g, err := loadServer(added); err != nil || g.DataDir != f.DataDir || g.ConsoleURL != f.ConsoleURL || g.Edge.TLS.ACME.Storage != f.Edge.TLS.ACME.Storage {
		t.Fatalf("with a file for one setting: %+v %v", g.Config, err)
	}

	// What the file says wins.
	file := filepath.Join(t.TempDir(), "server.yaml")
	yaml := "data_dir: /srv/st\ndomain: other.example.com\nconsole_url: https://admin.example.com\nedge:\n  hostname: e1.example.com\n  listen: { https: ':8443' }\n"
	if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err = loadServer(file)
	if err != nil {
		t.Fatal(err)
	}
	if f.ConsoleURL != "https://admin.example.com" || f.AuthURL != "https://auth.other.example.com" || f.Edge.Hostname != "e1.example.com" ||
		f.Edge.Listen.HTTPS != ":8443" || f.Edge.Listen.HTTP != "" || f.Edge.TLS.ACME.Storage != filepath.Join("/srv/st", "certs") {
		t.Fatalf("config %+v edge %+v", f.Config, f.Edge)
	}

	t.Setenv("ST_DOMAIN", "localhost")
	if _, err := loadServer(missing); err == nil {
		t.Fatal("a name without a dot accepted")
	}

	// A file without a domain is read exactly as before.
	t.Setenv("ST_DOMAIN", "")
	if err := os.WriteFile(file, []byte("edge_address: e:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err = loadServer(file); err != nil || f.Edge != nil || f.ConsoleURL != "" {
		t.Fatalf("plain file: %+v %v", f, err)
	}
}
