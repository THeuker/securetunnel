package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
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

func TestSessionToken(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c := SessionClaims{SID: "s1", Kind: SessionApp, Org: "acme", Host: "app.test", User: "u", Expires: time.Now().Add(time.Hour).Unix()}
	tok := SignSession(priv, c)
	got, err := VerifySession(pub, tok)
	if err != nil || got.SID != "s1" || got.Host != "app.test" {
		t.Fatalf("%+v %v", got, err)
	}
	// Swap the host without re-signing.
	parts := strings.Split(tok, ".")
	c.Host = "other.test"
	b, _ := json.Marshal(c)
	if _, err := VerifySession(pub, parts[0]+"."+base64.RawURLEncoding.EncodeToString(b)+"."+parts[2]); err == nil {
		t.Fatal("tampered session accepted")
	}
	c.Expires = time.Now().Add(-time.Second).Unix()
	if _, err := VerifySession(pub, SignSession(priv, c)); err == nil {
		t.Fatal("expired session accepted")
	}
	// A signed allowlist cannot pass as a session and back.
	al, _ := SignAllowlist(priv, Allowlist{Version: 1})
	if _, err := VerifySession(pub, "st1."+strings.TrimRight(strings.ReplaceAll(strings.ReplaceAll(al.Payload, "+", "-"), "/", "_"), "=")+"."+strings.TrimRight(strings.ReplaceAll(strings.ReplaceAll(al.Signature, "+", "-"), "/", "_"), "=")); err == nil {
		t.Fatal("allowlist signature accepted as a session")
	}
}

func TestResourceAllows(t *testing.T) {
	open := Resource{}
	if !open.Allows("", nil) {
		t.Fatal("empty rules should allow any signed-in user")
	}
	r := Resource{AllowEmails: []string{"bob@x.test"}, AllowDomains: []string{"acme.test"}, AllowGroups: []string{"ops"}}
	for _, c := range []struct {
		email  string
		groups []string
		want   bool
	}{
		{"bob@x.test", nil, true},
		{"BOB@X.TEST", nil, true},
		{"eve@x.test", nil, false},
		{"alice@acme.test", nil, true},
		{"alice@evilacme.test", nil, false},
		{"alice@acme.test.evil", nil, false},
		{"", []string{"ops"}, true},
		{"", []string{"staff"}, false},
		{"", nil, false},
	} {
		if got := r.Allows(c.email, c.groups); got != c.want {
			t.Errorf("Allows(%q, %v) = %v", c.email, c.groups, got)
		}
	}
}
