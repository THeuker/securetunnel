package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestSignedAllowlist(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	s, err := SignAllowlist(priv, Allowlist{Version: 3, Org: "acme", Site: "home", Targets: []string{"10.0.0.5:80"}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Verify(pub)
	if err != nil || a.Version != 3 || a.Targets[0] != "10.0.0.5:80" {
		t.Fatalf("verify: %+v %v", a, err)
	}
	if _, err := s.Verify(otherPub); err == nil {
		t.Fatal("verified with the wrong key")
	}
	// Widen the list without re-signing.
	b, _ := base64.StdEncoding.DecodeString(s.Payload)
	tampered := strings.Replace(string(b), "10.0.0.5:80", "10.0.0.5:22", 1)
	s.Payload = base64.StdEncoding.EncodeToString([]byte(tampered))
	if _, err := s.Verify(pub); err == nil {
		t.Fatal("tampered allowlist verified")
	}
}
