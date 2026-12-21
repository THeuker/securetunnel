package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

func provider(t *testing.T) (*oidctest.IdP, *oidc.Provider) {
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	p, err := oidc.Discover(context.Background(), idp.Server.Client(), oidc.Config{
		Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	return idp, p
}

func TestVerifyIDToken(t *testing.T) {
	idp, p := provider(t)
	now := time.Now().Unix()
	base := func() map[string]any {
		return map[string]any{"iss": idp.Issuer, "aud": idp.ClientID, "sub": "u1", "iat": now, "exp": now + 60,
			"nonce": "n1", "email": "Bob@Example.test", "groups": []string{"a", "b"}}
	}
	c, err := p.VerifyIDToken(context.Background(), idp.Sign(base()), "n1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "u1" || c.Email != "bob@example.test" || len(c.Groups) != 2 {
		t.Fatalf("claims %+v", c)
	}

	cases := map[string]func(m map[string]any){
		"wrong issuer":   func(m map[string]any) { m["iss"] = "https://evil.test" },
		"wrong audience": func(m map[string]any) { m["aud"] = "other" },
		"multi aud no azp": func(m map[string]any) {
			m["aud"] = []string{idp.ClientID, "other"}
		},
		"expired":       func(m map[string]any) { m["exp"] = now - 600 },
		"future iat":    func(m map[string]any) { m["iat"] = now + 3600 },
		"wrong nonce":   func(m map[string]any) { m["nonce"] = "n2" },
		"no subject":    func(m map[string]any) { delete(m, "sub") },
		"missing exp":   func(m map[string]any) { delete(m, "exp") },
		"missing nonce": func(m map[string]any) { delete(m, "nonce") },
	}
	for name, mutate := range cases {
		m := base()
		mutate(m)
		if _, err := p.VerifyIDToken(context.Background(), idp.Sign(m), "n1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Unverified email is dropped, not trusted.
	m := base()
	m["email_verified"] = false
	if c, err := p.VerifyIDToken(context.Background(), idp.Sign(m), "n1"); err != nil || c.Email != "" {
		t.Fatalf("unverified email: %+v %v", c, err)
	}

	// Tampered payload.
	tok := idp.Sign(base())
	parts := strings.Split(tok, ".")
	evil := base()
	evil["sub"] = "admin"
	pb, _ := json.Marshal(evil)
	parts[1] = base64.RawURLEncoding.EncodeToString(pb)
	if _, err := p.VerifyIDToken(context.Background(), strings.Join(parts, "."), "n1"); err == nil {
		t.Fatal("tampered token accepted")
	}

	// alg none.
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	if _, err := p.VerifyIDToken(context.Background(), h+"."+parts[1]+".", "n1"); err == nil {
		t.Fatal("alg none accepted")
	}

	// Signed by a key the provider does not publish.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged, _ := oidc.SignES256(k, "k1", base())
	if _, err := p.VerifyIDToken(context.Background(), forged, "n1"); err == nil {
		t.Fatal("token signed with another key accepted")
	}
}

func TestES256RoundTrip(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tok, err := oidc.SignES256(k, "kid-1", map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	h, _, in, sig, err := oidc.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := oidc.ECPublicJWK(&k.PublicKey, "kid-1").PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if h.Kid != "kid-1" || oidc.VerifySignature(h.Alg, pub, in, sig) != nil {
		t.Fatal("ES256 round trip failed")
	}
	// An ES256 token must not verify as RS256 or EdDSA with the same key.
	if oidc.VerifySignature("RS256", pub, in, sig) == nil || oidc.VerifySignature("HS256", pub, in, sig) == nil {
		t.Fatal("algorithm confusion")
	}
}
