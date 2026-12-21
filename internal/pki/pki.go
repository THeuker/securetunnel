// Package pki is a small development certificate authority. It issues client
// certificates that identify connectors and server certificates for edges that
// do not use ACME. In the MVP the control plane takes over this role, with
// short-lived certificates and automatic renewal.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Identity kinds, the host part of the URI SAN in a client certificate:
// securetunnel://connector/<org>/<site>/<name> or securetunnel://edge/<name>.
const (
	KindConnector = "connector"
	KindEdge      = "edge"
)

// DefaultOrg is the organization used by static (PoC-style) configs.
const DefaultOrg = "default"

// Identity is who a client certificate belongs to.
type Identity struct {
	Kind string
	Org  string // connectors only
	Site string // connectors only
	Name string
}

// URI renders the identity as the URI SAN placed in its certificate.
func (id Identity) URI() *url.URL {
	if id.Kind == KindEdge {
		return &url.URL{Scheme: "securetunnel", Host: KindEdge, Path: "/" + id.Name}
	}
	return &url.URL{Scheme: "securetunnel", Host: KindConnector, Path: "/" + id.Org + "/" + id.Site + "/" + id.Name}
}

func (id Identity) String() string {
	if id.Kind == KindEdge {
		return "edge/" + id.Name
	}
	return id.Org + "/" + id.Site + "/" + id.Name
}

func (id Identity) validate() error {
	switch id.Kind {
	case KindEdge:
		if !ValidName(id.Name) {
			return fmt.Errorf("edge name %q must match %s", id.Name, namePattern)
		}
	case KindConnector:
		if !ValidName(id.Org) || !ValidName(id.Site) || !ValidName(id.Name) {
			return fmt.Errorf("org, site and name must match %s", namePattern)
		}
	default:
		return fmt.Errorf("unknown identity kind %q", id.Kind)
	}
	return nil
}

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidName reports whether s is a valid site or connector name.
func ValidName(s string) bool { return namePattern.MatchString(s) }

// CA is a certificate authority held in memory.
type CA struct {
	Cert    *x509.Certificate
	Key     crypto.Signer
	CertPEM []byte
}

// NewCA creates a self-signed ECDSA P-256 CA valid for ten years.
func NewCA(commonName string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"SecureTunnel"}},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, CertPEM: pemBlock("CERTIFICATE", der)}, nil
}

// LoadCA reads a CA certificate and key from PEM files.
func LoadCA(certFile, keyFile string) (*CA, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	return ParseCA(certPEM, keyPEM)
}

// ParseCA decodes a CA certificate and PKCS#8 key from PEM.
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, errors.New("CA: no PEM certificate")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("CA: no PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("CA key is not a signing key")
	}
	return &CA{Cert: cert, Key: signer, CertPEM: certPEM}, nil
}

// KeyPEM returns the CA key in PKCS#8 PEM form.
func (ca *CA) KeyPEM() ([]byte, error) { return encodeKey(ca.Key) }

// IssueConnector generates a key and issues a connector client certificate.
// Used by the development CLI; enrolled connectors use SignClient instead.
func (ca *CA) IssueConnector(org, site, name string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cert, err := ca.SignClient(&key.PublicKey, Identity{Kind: KindConnector, Org: org, Site: site, Name: name}, validity)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = encodeKey(key)
	if err != nil {
		return nil, nil, err
	}
	return cert.PEM, keyPEM, nil
}

// Issued is a certificate signed by the CA.
type Issued struct {
	PEM      []byte
	Serial   string // hex
	NotAfter time.Time
}

// SignClient issues a client certificate for pub naming id.
func (ca *CA) SignClient(pub crypto.PublicKey, id Identity, validity time.Duration) (Issued, error) {
	if err := id.validate(); err != nil {
		return Issued{}, err
	}
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: id.String(), Organization: []string{"SecureTunnel " + id.Kind}},
		URIs:        []*url.URL{id.URI()},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return ca.sign(pub, tmpl, validity)
}

// ParseCSR decodes a PEM certificate request and checks its signature.
func ParseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode(csrPEM)
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("no PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("certificate request signature: %w", err)
	}
	return csr, nil
}

// NewKeyAndCSR generates a P-256 key and a certificate request for it.
func NewKeyAndCSR() (keyPEM, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = encodeKey(key)
	if err != nil {
		return nil, nil, err
	}
	return keyPEM, pemBlock("CERTIFICATE REQUEST", der), nil
}

// IssueServer issues a server certificate for the given DNS names and IPs.
func (ca *CA) IssueServer(hosts []string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	if len(hosts) == 0 {
		return nil, nil, errors.New("at least one host is required")
	}
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: hosts[0]},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	return ca.issue(tmpl, validity)
}

func (ca *CA) issue(tmpl *x509.Certificate, validity time.Duration) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cert, err := ca.sign(&key.PublicKey, tmpl, validity)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, nil, err
	}
	return cert.PEM, keyPEM, nil
}

func (ca *CA) sign(pub crypto.PublicKey, tmpl *x509.Certificate, validity time.Duration) (Issued, error) {
	tmpl.SerialNumber = serial()
	tmpl.NotBefore = time.Now().Add(-5 * time.Minute)
	tmpl.NotAfter = time.Now().Add(validity)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return Issued{}, err
	}
	return Issued{PEM: pemBlock("CERTIFICATE", der), Serial: tmpl.SerialNumber.Text(16), NotAfter: tmpl.NotAfter}, nil
}

// SerialHex renders a certificate serial the way Issued.Serial does.
func SerialHex(cert *x509.Certificate) string { return cert.SerialNumber.Text(16) }

// ParseIdentity extracts the identity from a verified client certificate.
func ParseIdentity(cert *x509.Certificate) (Identity, error) {
	for _, u := range cert.URIs {
		if u.Scheme != "securetunnel" {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
		var id Identity
		switch {
		case u.Host == KindConnector && len(parts) == 3:
			id = Identity{Kind: KindConnector, Org: parts[0], Site: parts[1], Name: parts[2]}
		case u.Host == KindEdge && len(parts) == 1:
			id = Identity{Kind: KindEdge, Name: parts[0]}
		default:
			continue
		}
		if id.validate() == nil {
			return id, nil
		}
	}
	return Identity{}, errors.New("certificate carries no SecureTunnel identity")
}

// WritePair writes <base>.crt and <base>.key into dir; the key is only
// readable by its owner.
func WritePair(dir, base string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, base+".crt"), certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, base+".key"), keyPEM, 0o600)
}

func encodeKey(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pemBlock("PRIVATE KEY", der), nil
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}
