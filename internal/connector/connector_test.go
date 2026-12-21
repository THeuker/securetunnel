package connector

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadConfigDefaultsAndDurations(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte(`edge: edge.example.com:443
cert_file: c.crt
key_file: c.key
quic_timeout: 750ms
allow: ["127.0.0.1:3000"]
`), 0o644)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerName != "edge.example.com" || c.Transport != "auto" || c.Connections != 2 || c.QUICTimeout != 750*time.Millisecond {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoadConfigRejectsUnknownField(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("edge: e:443\nallowed: [x]\n"), 0o644)
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("expected error for unknown field")
	}
}
