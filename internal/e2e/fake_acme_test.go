package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeACME is a certificate authority that speaks as much of RFC 8555 as an
// edge needs: http-01 only, and it takes every signature for good. It asks
// one address, whatever the name.
type fakeACME struct {
	t    *testing.T
	srv  *httptest.Server
	key  *ecdsa.PrivateKey
	cert *x509.Certificate

	mu     sync.Mutex
	target string
	orders []*acmeOrder
	counts map[string]int
	valid  int
}

type acmeOrder struct {
	host, status string
	chain        []byte
}

func newFakeACME(t *testing.T) *fakeACME {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake ACME"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	a := &fakeACME{t: t, key: key, cert: cert, counts: map[string]int{}}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeACME) directory() string { return a.srv.URL + "/dir" }

func (a *fakeACME) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.srv.Certificate())
	return p
}

func (a *fakeACME) ask(addr string) { a.mu.Lock(); a.target = addr; a.mu.Unlock() }

func (a *fakeACME) issued(host string) int { a.mu.Lock(); defer a.mu.Unlock(); return a.counts[host] }

func (a *fakeACME) answered() int { a.mu.Lock(); defer a.mu.Unlock(); return a.valid }

func (a *fakeACME) total() (n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.counts {
		n += c
	}
	return n
}

func (a *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	w.Header().Set("Replay-Nonce", base64.RawURLEncoding.EncodeToString(nonce))
	u := a.srv.URL
	send := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	var jws struct{ Payload string }
	if r.Method == http.MethodPost {
		_ = json.NewDecoder(r.Body).Decode(&jws)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	kind, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	a.mu.Lock()
	defer a.mu.Unlock()
	var o *acmeOrder
	var n int
	if _, err := fmt.Sscanf(id, "%d", &n); err == nil && n < len(a.orders) {
		o = a.orders[n]
	}
	order := func() map[string]any {
		out := map[string]any{"status": o.status, "expires": time.Now().Add(time.Hour).Format(time.RFC3339),
			"identifiers":    []any{map[string]string{"type": "dns", "value": o.host}},
			"authorizations": []string{fmt.Sprintf("%s/authz/%d", u, n)}, "finalize": fmt.Sprintf("%s/finalize/%d", u, n)}
		if o.status == "valid" {
			out["certificate"] = fmt.Sprintf("%s/cert/%d", u, n)
		}
		return out
	}
	challenge := func() map[string]any {
		st := "pending"
		if o.status != "pending" {
			st = "valid"
		}
		return map[string]any{"type": "http-01", "url": fmt.Sprintf("%s/chall/%d", u, n), "token": fmt.Sprintf("token-%d", n), "status": st}
	}
	switch kind {
	case "dir":
		send(200, map[string]any{"newNonce": u + "/nonce", "newAccount": u + "/account", "newOrder": u + "/order", "revokeCert": u + "/revoke", "keyChange": u + "/key"})
	case "nonce":
		w.WriteHeader(200)
	case "account":
		w.Header().Set("Location", u+"/acct/1")
		send(201, map[string]any{"status": "valid"})
	case "acct":
		send(200, map[string]any{"status": "valid"})
	case "order":
		if o == nil {
			var in struct{ Identifiers []struct{ Value string } }
			_ = json.Unmarshal(payload, &in)
			n = len(a.orders)
			o = &acmeOrder{host: in.Identifiers[0].Value, status: "pending"}
			a.orders = append(a.orders, o)
			w.Header().Set("Location", fmt.Sprintf("%s/order/%d", u, n))
			send(201, order())
			return
		}
		send(200, order())
	case "authz":
		st := "pending"
		if o.status != "pending" {
			st = "valid"
		}
		send(200, map[string]any{"status": st, "identifier": map[string]string{"type": "dns", "value": o.host}, "challenges": []any{challenge()}})
	case "chall":
		req, _ := http.NewRequest("GET", "http://"+a.target+"/.well-known/acme-challenge/"+fmt.Sprintf("token-%d", n), nil)
		req.Host = o.host
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 && strings.HasPrefix(string(b), fmt.Sprintf("token-%d.", n)) {
				o.status = "ready"
				a.valid++
			}
		}
		send(200, challenge())
	case "finalize":
		var in struct{ CSR string }
		_ = json.Unmarshal(payload, &in)
		der, _ := base64.RawURLEncoding.DecodeString(in.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			send(400, map[string]any{"type": "urn:ietf:params:acme:error:badCSR"})
			return
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(n) + 100), DNSNames: []string{o.host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 90), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		leaf, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, csr.PublicKey, a.key)
		if err != nil {
			a.t.Error(err)
			return
		}
		for _, d := range [][]byte{leaf, a.cert.Raw} {
			o.chain = append(o.chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
		}
		o.status = "valid"
		a.counts[o.host]++
		w.Header().Set("Location", fmt.Sprintf("%s/order/%d", u, n))
		send(200, order())
	case "cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(o.chain)
	default:
		w.WriteHeader(404)
	}
}
