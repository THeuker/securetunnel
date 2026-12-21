// Package oidc is a small OpenID Connect relying party (authorization code
// flow with PKCE) and the JWT code SecureTunnel needs: verifying ID tokens
// from identity providers and signing identity tokens for apps. It uses only
// the standard library and accepts RS256, ES256 and EdDSA; never "none".
package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

var b64 = base64.RawURLEncoding

// Header is a JWS header.
type Header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ,omitempty"`
}

// SignES256 signs claims as a compact JWT with an ECDSA P-256 key.
func SignES256(key *ecdsa.PrivateKey, kid string, claims any) (string, error) {
	h, _ := json.Marshal(Header{Alg: "ES256", Kid: kid, Typ: "JWT"})
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig), nil
}

// Parse splits a compact JWS without verifying it.
func Parse(token string) (h Header, payload []byte, signingInput string, sig []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return h, nil, "", nil, errors.New("jwt: not a compact JWS")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return h, nil, "", nil, fmt.Errorf("jwt header: %w", err)
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return h, nil, "", nil, fmt.Errorf("jwt header: %w", err)
	}
	if payload, err = b64.DecodeString(parts[1]); err != nil {
		return h, nil, "", nil, fmt.Errorf("jwt payload: %w", err)
	}
	if sig, err = b64.DecodeString(parts[2]); err != nil {
		return h, nil, "", nil, fmt.Errorf("jwt signature: %w", err)
	}
	return h, payload, parts[0] + "." + parts[1], sig, nil
}

// VerifySignature checks sig over input with key for alg. The algorithm must
// match the key type, so an RSA key cannot be used as an HMAC secret or the
// like.
func VerifySignature(alg string, key crypto.PublicKey, input string, sig []byte) error {
	switch alg {
	case "RS256":
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt: RS256 needs an RSA key")
		}
		if k.N.BitLen() < 2048 {
			return errors.New("jwt: RSA key shorter than 2048 bits")
		}
		sum := sha256.Sum256([]byte(input))
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig)
	case "ES256":
		k, ok := key.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P256() {
			return errors.New("jwt: ES256 needs a P-256 key")
		}
		if len(sig) != 64 {
			return errors.New("jwt: bad ES256 signature length")
		}
		sum := sha256.Sum256([]byte(input))
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(k, sum[:], r, s) {
			return errors.New("jwt: bad signature")
		}
		return nil
	case "EdDSA":
		k, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("jwt: EdDSA needs an Ed25519 key")
		}
		if !ed25519.Verify(k, []byte(input), sig) {
			return errors.New("jwt: bad signature")
		}
		return nil
	}
	return fmt.Errorf("jwt: algorithm %q not accepted", alg)
}

// JWK is one JSON Web Key (public parts only).
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// PublicKey decodes the key.
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		ei := new(big.Int).SetBytes(e)
		if !ei.IsInt64() || ei.Int64() < 3 || ei.Int64() > 1<<31 {
			return nil, errors.New("jwk: bad RSA exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(ei.Int64())}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("jwk: curve %q not supported", k.Crv)
		}
		x, err := b64.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		if len(x) != 32 || len(y) != 32 {
			return nil, errors.New("jwk: bad P-256 coordinates")
		}
		// Parse through the uncompressed point encoding, which checks the
		// point is on the curve.
		pt := append([]byte{4}, append(x, y...)...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt)
		if err != nil {
			return nil, fmt.Errorf("jwk: %w", err)
		}
		return pub, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("jwk: curve %q not supported", k.Crv)
		}
		x, err := b64.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("jwk: bad Ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("jwk: key type %q not supported", k.Kty)
}

// ECPublicJWK renders a P-256 public key as a JWK for ES256.
func ECPublicJWK(pub *ecdsa.PublicKey, kid string) JWK {
	b, _ := pub.Bytes() // 0x04 || X || Y
	return JWK{Kty: "EC", Kid: kid, Use: "sig", Alg: "ES256", Crv: "P-256",
		X: b64.EncodeToString(b[1:33]), Y: b64.EncodeToString(b[33:65])}
}
