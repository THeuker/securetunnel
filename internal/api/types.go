// Package api holds the JSON types exchanged between the control plane, edges
// and connectors. Admin API request and response bodies live here too, so the
// CLI and tests share one definition.
package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// --- Admin API ---

type Organization struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type Site struct {
	ID        string    `json:"id"`
	Org       string    `json:"org"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type Connector struct {
	ID           string     `json:"id"`
	Org          string     `json:"org"`
	Site         string     `json:"site"`
	Name         string     `json:"name"`
	Status       string     `json:"status"` // active, revoked
	CertNotAfter time.Time  `json:"cert_not_after,omitzero"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

type Edge struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// Resource is a published service: an HTTP hostname or a TCP port on the
// edges, forwarded to a target reachable from a site's connectors.
type Resource struct {
	ID                 string    `json:"id,omitempty"`
	Org                string    `json:"org,omitempty"`
	Name               string    `json:"name"`
	Type               string    `json:"type"` // http, tcp
	Hostname           string    `json:"hostname,omitempty"`
	ListenPort         int       `json:"listen_port,omitempty"`
	Site               string    `json:"site"`
	Target             string    `json:"target"`
	Scheme             string    `json:"scheme,omitempty"` // http, https
	ServerName         string    `json:"server_name,omitempty"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify,omitempty"`
	CreatedAt          time.Time `json:"created_at,omitzero"`
}

// EnrollmentToken is returned once, when created; only its hash is stored.
type EnrollmentToken struct {
	Token     string    `json:"token"`
	Kind      string    `json:"kind"` // connector, edge
	Org       string    `json:"org,omitempty"`
	Site      string    `json:"site,omitempty"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expires_at"`
	// CAPin is the SHA-256 of the control plane's CA certificate. The
	// enrolling agent checks the control plane against it on first contact.
	CAPin string `json:"ca_sha256"`
}

type CreateEnrollmentToken struct {
	Name string `json:"name"`
}

type AuditEvent struct {
	ID     int64     `json:"id"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Org    string    `json:"org,omitempty"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail,omitempty"`
}

type Error struct {
	Error string `json:"error"`
}

// --- Machine API ---

// EnrollRequest trades a one-time token and a certificate request for a
// client certificate.
type EnrollRequest struct {
	Token string `json:"token"`
	CSR   string `json:"csr"` // PEM
}

type EnrollResponse struct {
	Certificate string    `json:"certificate"` // PEM
	NotAfter    time.Time `json:"not_after"`
	CA          string    `json:"ca"`          // PEM, verifies the edge and control plane
	SigningKey  string    `json:"signing_key"` // base64 Ed25519 public key for signed configs
	Kind        string    `json:"kind"`
	Org         string    `json:"org,omitempty"`
	Site        string    `json:"site,omitempty"`
	Name        string    `json:"name"`
	// EdgeAddress is the host:port connectors dial.
	EdgeAddress string `json:"edge_address,omitempty"`
}

// RenewRequest is sent over mutual TLS with the current certificate.
type RenewRequest struct {
	CSR string `json:"csr"`
}

type RenewResponse struct {
	Certificate string    `json:"certificate"`
	NotAfter    time.Time `json:"not_after"`
}

// EdgeConfig is the full config snapshot an edge serves from.
type EdgeConfig struct {
	Version int64      `json:"version"`
	Routes  []Resource `json:"routes"`
	// RevokedSerials are hex serials of unexpired client certificates whose
	// connector or edge was revoked. Edges refuse and drop their tunnels.
	RevokedSerials []string `json:"revoked_serials"`
}

// Allowlist is what a connector may dial. It is signed by the control plane
// so neither an edge nor the network can widen it.
type Allowlist struct {
	Version  int64     `json:"version"`
	Org      string    `json:"org"`
	Site     string    `json:"site"`
	Targets  []string  `json:"targets"`
	IssuedAt time.Time `json:"issued_at"`
}

// SignedAllowlist carries the exact signed bytes and the signature.
type SignedAllowlist struct {
	Payload   string `json:"payload"`   // base64 of the Allowlist JSON
	Signature string `json:"signature"` // base64 Ed25519 signature over the decoded payload
}

// SignAllowlist signs a.
func SignAllowlist(key ed25519.PrivateKey, a Allowlist) (SignedAllowlist, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return SignedAllowlist{}, err
	}
	return SignedAllowlist{
		Payload:   base64.StdEncoding.EncodeToString(b),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, b)),
	}, nil
}

// Verify checks the signature and returns the allowlist.
func (s SignedAllowlist) Verify(pub ed25519.PublicKey) (Allowlist, error) {
	b, err := base64.StdEncoding.DecodeString(s.Payload)
	if err != nil {
		return Allowlist{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return Allowlist{}, err
	}
	if !ed25519.Verify(pub, b, sig) {
		return Allowlist{}, errors.New("allowlist signature is invalid")
	}
	var a Allowlist
	if err := json.Unmarshal(b, &a); err != nil {
		return Allowlist{}, err
	}
	return a, nil
}
