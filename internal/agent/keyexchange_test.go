package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
)

// Enrolling and everything after it use a post-quantum key exchange, and
// refuse a control plane that cannot.
func TestKeyExchange(t *testing.T) {
	ca, err := pki.NewCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	crt, key, err := ca.IssueServer([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(append(crt, ca.CertPEM...), key)
	if err != nil {
		t.Fatal(err)
	}
	var used atomic.Uint32
	var requests atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		used.Store(uint32(r.TLS.CurveID))
		requests.Add(1)
		if r.URL.Path != "/v1/enroll" {
			io.WriteString(w, `{"version":1}`)
			return
		}
		var in api.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		csr, err := pki.ParseCSR([]byte(in.CSR))
		if err != nil {
			t.Error(err)
			return
		}
		is, err := ca.SignClient(csr.PublicKey, pki.Identity{Kind: pki.KindConnector, Org: "acme", Site: "hq", Name: "c1"}, time.Hour)
		if err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(api.EnrollResponse{Kind: "connector", Org: "acme", Site: "hq", Name: "c1", CA: string(ca.CertPEM), Certificate: string(is.PEM),
			SigningKey: base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))})
	})
	serve := func(curves ...tls.CurveID) string {
		s := httptest.NewUnstartedServer(h)
		s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, CurvePreferences: curves}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL
	}
	pin, dir := CAPin(ca.Cert.Raw), t.TempDir()
	good, classical := serve(), serve(tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)

	if _, err := Enroll(t.Context(), good, "token", pin, dir); err != nil {
		t.Fatal(err)
	}
	if id := tls.CurveID(used.Load()); id != tls.SecP384r1MLKEM1024 {
		t.Errorf("enrolled over %s", id)
	}
	a, err := Load(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	poll := func() error {
		used.Store(0)
		_, _, err := a.Poll(t.Context(), "/cfg", 0, time.Second)
		return err
	}
	if err := poll(); err != nil {
		t.Fatal(err)
	}
	if id := tls.CurveID(used.Load()); id != tls.SecP384r1MLKEM1024 {
		t.Errorf("polled over %s", id)
	}

	before := requests.Load()
	if _, err := Enroll(context.Background(), classical, "token", pin, t.TempDir()); err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Errorf("enrolling with a classical server: %v", err)
	}
	a.state.Server = classical
	if err := poll(); err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Errorf("polling a classical server: %v", err)
	}
	if n := requests.Load(); n != before {
		t.Errorf("a classical server got %d requests", n-before)
	}
}
