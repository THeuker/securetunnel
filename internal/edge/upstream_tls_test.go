package edge

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/pki"
)

// With an address and a public hostname, a certificate for either will do,
// and nothing else.
func TestVerifyAny(t *testing.T) {
	ca, err := pki.NewCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.CertPEM)
	names := []string{"192.0.2.10", "app.test"}
	for host, want := range map[string]bool{"192.0.2.10": true, "app.test": true, "other.test": false, "192.0.2.11": false} {
		crt, key, err := ca.IssueServer([]string{host}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(crt, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		err = verifyAny(cs, names, roots)
		if (err == nil) != want {
			t.Errorf("%s: %v", host, err)
		}
		var ce *tls.CertificateVerificationError
		if err != nil && !errors.As(err, &ce) {
			t.Errorf("%s: %T", host, err)
		}
		if verifyAny(cs, names, x509.NewCertPool()) == nil {
			t.Errorf("%s: accepted from an unknown CA", host)
		}
	}
}
