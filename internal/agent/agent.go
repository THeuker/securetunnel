// Package agent is the control plane client shared by edges and connectors:
// enrollment with a one-time token, certificate renewal, and long-polling
// config. Everything it learns is kept in a state directory, so an agent
// keeps working from its last config while the control plane is down.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/tunnel"
	"github.com/THeuker/securetunnel/internal/version"
)

// File names in the state directory.
const (
	stateFile = "state.json"
	caFile    = "ca.pem"
	certFile  = "cert.pem"
	keyFile   = "key.pem"
)

// Where connectors and edges cache their config, in the state directory.
const (
	ConnectorCache = "allowlist.json"
	EdgeCache      = "edge-config.json"
)

// State is what enrollment established.
type State struct {
	Server      string `json:"server"` // control plane base URL
	Kind        string `json:"kind"`
	Org         string `json:"org,omitempty"`
	Site        string `json:"site,omitempty"`
	Name        string `json:"name"`
	EdgeAddress string `json:"edge_address,omitempty"`
	SigningKey  string `json:"signing_key"`
}

// Agent holds an enrolled identity.
type Agent struct {
	dir     string
	log     *slog.Logger
	state   State
	caPool  *x509.CertPool
	caCerts []*x509.Certificate
	signKey ed25519.PublicKey
	cert    atomic.Pointer[tls.Certificate]
	client  *http.Client

	mu     sync.Mutex
	report map[string]configReport // by watched path
	extra  func() url.Values       // more to report
	news   chan struct{}           // there is something to report
}

// Report has each poll also tell the control plane what f returns: a
// connector's tunnels, or the certificates an edge misses.
func (a *Agent) Report(f func() url.Values) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.extra = f
}

// Changed says that Report has something new. It goes out within seconds
// instead of with the next poll.
func (a *Agent) Changed() {
	select {
	case a.news <- struct{}{}:
	default:
	}
}

func (a *Agent) path(name string) string { return filepath.Join(a.dir, name) }

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

// reportPause keeps a connector whose tunnel comes and goes from polling
// all the time.
const reportPause = 2 * time.Second

// pollOrNews is Poll, cut short when there is something to report.
func (a *Agent) pollOrNews(ctx context.Context, path string, after int64) (b []byte, changed bool, err error) {
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var cut atomic.Bool
	go func() {
		select {
		case <-pctx.Done():
			return
		case <-time.After(reportPause):
		}
		select {
		case <-pctx.Done():
		case <-a.news:
			cut.Store(true)
			cancel()
		}
	}()
	b, changed, err = a.Poll(pctx, path, after, 50*time.Second)
	if err != nil && cut.Load() && ctx.Err() == nil {
		return nil, false, nil
	}
	return b, changed, err
}

// configReport is what Watch tells the control plane on each poll: the
// config version it applied, and why it rejected a newer one.
type configReport struct {
	applied int64
	err     string
}

// CAPin is the pin printed with enrollment tokens: hex SHA-256 of the CA
// certificate's DER bytes.
func CAPin(caCertDER []byte) string {
	h := sha256.Sum256(caCertDER)
	return hex.EncodeToString(h[:])
}

// Enroll trades a one-time token for a certificate and writes the state
// directory. caPin authenticates the control plane on first contact: its
// certificate chain must lead to the CA with that SHA-256.
func Enroll(ctx context.Context, server, token, caPin, dir string) (State, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return State{}, fmt.Errorf("server %q: want an https:// URL", server)
	}
	caPin = strings.ToLower(strings.TrimSpace(caPin))
	if len(caPin) != 64 {
		return State{}, errors.New("ca pin must be the 64-hex-digit SHA-256 printed with the token")
	}
	keyPEM, csrPEM, err := pki.NewKeyAndCSR()
	if err != nil {
		return State{}, err
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: tunnel.KeyExchange(),
			// The control plane's CA is not trusted yet; the pin decides.
			InsecureSkipVerify:    true,
			VerifyPeerCertificate: pinVerifier(caPin, u.Hostname()),
		}},
	}
	body, _ := json.Marshal(api.EnrollRequest{Token: strings.TrimSpace(token), CSR: string(csrPEM)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(server, "/")+"/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return State{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	var resp api.EnrollResponse
	if err := do(client, req, &resp); err != nil {
		return State{}, fmt.Errorf("enroll: %w", err)
	}
	// The CA we were given must be the one we pinned.
	cb := pemCert([]byte(resp.CA))
	if cb == nil || CAPin(cb.Raw) != caPin {
		return State{}, errors.New("enroll: control plane returned a CA that does not match the pin")
	}
	st := State{
		Server: strings.TrimRight(server, "/"), Kind: resp.Kind, Org: resp.Org, Site: resp.Site, Name: resp.Name,
		EdgeAddress: resp.EdgeAddress, SigningKey: resp.SigningKey,
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return State{}, err
	}
	// Nothing of an earlier enrollment may stay: its cached configs carry
	// another server's versions, which can be higher than this one's.
	for _, f := range []string{stateFile, ConnectorCache, EdgeCache} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return State{}, err
		}
	}
	sb, _ := json.MarshalIndent(st, "", "  ")
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{caFile, []byte(resp.CA), 0o644},
		{keyFile, keyPEM, 0o600},
		{certFile, []byte(resp.Certificate), 0o644},
		{stateFile, sb, 0o644},
	} {
		if err := writeAtomic(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return State{}, err
		}
	}
	return st, nil
}

// PinnedTLSConfig trusts a server whose chain includes the CA with the
// given pin, for admin clients that have no CA file.
func PinnedTLSConfig(pin, host string) *tls.Config {
	return &tls.Config{
		MinVersion:            tls.VersionTLS12,
		InsecureSkipVerify:    true, // replaced by the pin check below
		VerifyPeerCertificate: pinVerifier(strings.ToLower(strings.TrimSpace(pin)), host),
	}
}

// pinVerifier accepts the server only if its chain includes the pinned CA
// and the leaf verifies against it for host. The control plane sends its CA
// with its leaf for this reason.
func pinVerifier(pin, host string) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		certs := make([]*x509.Certificate, 0, len(raw))
		for _, r := range raw {
			c, err := x509.ParseCertificate(r)
			if err != nil {
				return err
			}
			certs = append(certs, c)
		}
		if len(certs) == 0 {
			return errors.New("no server certificate")
		}
		for _, c := range certs {
			if CAPin(c.Raw) != pin {
				continue
			}
			roots := x509.NewCertPool()
			roots.AddCert(c)
			_, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: host})
			return err
		}
		return errors.New("control plane certificate chain does not contain the pinned CA")
	}
}

func pemCert(b []byte) *x509.Certificate {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil
			}
			return c
		}
	}
}

// Enrolled reports whether dir holds an enrolled identity. Enroll writes
// the state file last, so it is there only once enrolling finished.
func Enrolled(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, stateFile))
	return err == nil
}

// Kind is the kind of identity enrolled in dir, or "" if none.
func Kind(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return ""
	}
	var st State
	if json.Unmarshal(b, &st) != nil {
		return ""
	}
	return st.Kind
}

// enrolledWith says whether the identity in dir is from the control plane
// with this CA pin.
func enrolledWith(dir, caPin string) bool {
	b, err := os.ReadFile(filepath.Join(dir, caFile))
	if err != nil {
		return false
	}
	c := pemCert(b)
	return c != nil && strings.EqualFold(CAPin(c.Raw), strings.TrimSpace(caPin))
}

// unusable says why the control plane no longer takes the identity in dir, or
// "" if it does or cannot be asked: then the agent goes on with what it has.
func unusable(ctx context.Context, dir string) string {
	a, err := Load(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		return ""
	}
	defer a.client.CloseIdleConnections()
	if time.Now().After(a.NotAfter()) {
		return "the certificate of this " + a.state.Kind + " has expired"
	}
	path := ConnectorPath
	if a.state.Kind == pki.KindEdge {
		path = EdgePath
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, _, err := a.Poll(ctx, path, -1, 0); Removed(err) {
		return "this " + a.state.Kind + " was removed in the console"
	}
	return ""
}

// ConnectorPath is where connectors get their allowlist.
const ConnectorPath = "/v1/connector/allowlist"

// EdgePath is where edges get their config.
const EdgePath = "/v1/edge/config"

// EnsureEnrolled lets an agent enroll on its first start, so one command,
// or one container, both enrolls and runs it. If dir holds no identity yet
// it trades token for one of kind there and reports true. If it does, the
// token is spent and not needed: it returns false and leaves dir alone.
//
// It does enroll again if the identity is of no use anymore: it is from
// another control plane than caPin's, was removed in the console, or has
// expired. That is what a new token with an old volume means.
func EnsureEnrolled(ctx context.Context, dir, kind, server, token, caPin string) (bool, error) {
	if Enrolled(dir) {
		if k := Kind(dir); k != kind {
			return false, fmt.Errorf("%s holds a %s identity, not a %s", dir, k, kind)
		}
		if token == "" || server == "" || caPin == "" {
			return false, nil
		}
		// Otherwise the token is from another control plane, or from the
		// same one after a reset, which knows nothing of the old identity.
		if enrolledWith(dir, caPin) {
			why := unusable(ctx, dir)
			if why == "" {
				return false, nil
			}
			if st, err := Enroll(ctx, server, token, caPin, dir); err != nil {
				return false, fmt.Errorf("%s: add it again there and start it with the new token (the one it has does not work: %w)", why, err)
			} else if st.Kind != kind {
				return false, fmt.Errorf("the token was for a %s, not a %s; %s holds a %s identity now", st.Kind, kind, dir, st.Kind)
			}
			return true, nil
		}
	}
	if token == "" {
		return false, fmt.Errorf("%s holds no enrolled %s: give an enrollment token (ST_ENROLL_TOKEN) with the server (ST_SERVER) and CA pin (ST_CA_SHA256), or run st %s enroll", dir, kind, kind)
	}
	if server == "" || caPin == "" {
		return false, errors.New("enrolling needs the server (-server, ST_SERVER) and CA pin (-ca-sha256, ST_CA_SHA256) with the token")
	}
	st, err := Enroll(ctx, server, token, caPin, dir)
	if err != nil {
		return false, err
	}
	if st.Kind != kind {
		return false, fmt.Errorf("the token was for a %s, not a %s; %s holds a %s identity now", st.Kind, kind, dir, st.Kind)
	}
	return true, nil
}

// Load opens an enrolled state directory.
func Load(dir string, log *slog.Logger) (*Agent, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, fmt.Errorf("not enrolled (%w); run the enroll command first", err)
	}
	a := &Agent{dir: dir, log: log, news: make(chan struct{}, 1)}
	if err := json.Unmarshal(b, &a.state); err != nil {
		return nil, fmt.Errorf("%s: %w", stateFile, err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, caFile))
	if err != nil {
		return nil, err
	}
	a.caPool = x509.NewCertPool()
	for rest := caPEM; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			a.caCerts = append(a.caCerts, c)
			a.caPool.AddCert(c)
		}
	}
	if len(a.caCerts) == 0 {
		return nil, fmt.Errorf("%s: no certificates", caFile)
	}
	k, err := base64.StdEncoding.DecodeString(a.state.SigningKey)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, errors.New("state: bad signing key")
	}
	a.signKey = k
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, certFile), filepath.Join(dir, keyFile))
	if err != nil {
		return nil, err
	}
	a.cert.Store(&cert)
	a.client = &http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:           tls.VersionTLS13,
				CurvePreferences:     tunnel.KeyExchange(),
				RootCAs:              a.caPool,
				GetClientCertificate: a.GetClientCertificate,
			},
			IdleConnTimeout: 90 * time.Second,
		},
	}
	return a, nil
}

func (a *Agent) State() State                  { return a.state }
func (a *Agent) CAPool() *x509.CertPool        { return a.caPool }
func (a *Agent) SigningKey() ed25519.PublicKey { return a.signKey }
func (a *Agent) Certificate() *tls.Certificate { return a.cert.Load() }

// CAPoolCerts are the control plane CA certificates, to add to another pool.
func (a *Agent) CAPoolCerts() []*x509.Certificate { return a.caCerts }

func (a *Agent) Dir() string { return a.dir }
func (a *Agent) Identity() pki.Identity {
	return pki.Identity{Kind: a.state.Kind, Org: a.state.Org, Site: a.state.Site, Name: a.state.Name}
}

// GetClientCertificate serves the current certificate, so renewals take
// effect on the next handshake.
func (a *Agent) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return a.cert.Load(), nil
}

// NotAfter is when the current certificate expires.
func (a *Agent) NotAfter() time.Time { return a.cert.Load().Leaf.NotAfter }

// RunRenewal renews the certificate at two thirds of its lifetime until ctx
// ends. Failures are retried every minute until the certificate expires;
// a revoked agent keeps failing and drops off when it does.
func (a *Agent) RunRenewal(ctx context.Context) {
	for {
		leaf := a.cert.Load().Leaf
		life := leaf.NotAfter.Sub(leaf.NotBefore)
		wait := time.Until(leaf.NotBefore.Add(life * 2 / 3))
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(wait, 0)):
		}
		for ctx.Err() == nil {
			err := a.Renew(ctx)
			if err == nil {
				a.log.Info("renewed certificate", "not_after", a.NotAfter().Format(time.RFC3339))
				break
			}
			a.log.Warn("certificate renewal failed", "err", err, "expires", leaf.NotAfter.Format(time.RFC3339))
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}
}

// Renew replaces the certificate and key now.
func (a *Agent) Renew(ctx context.Context) error {
	keyPEM, csrPEM, err := pki.NewKeyAndCSR()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(api.RenewRequest{CSR: string(csrPEM)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.state.Server+"/v1/renew", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	var resp api.RenewResponse
	if err := do(a.client, req, &resp); err != nil {
		return err
	}
	cert, err := tls.X509KeyPair([]byte(resp.Certificate), keyPEM)
	if err != nil {
		return err
	}
	// Key first: a crash between the writes leaves a key that matches no
	// certificate, which Load reports, rather than a silent mismatch.
	if err := writeAtomic(filepath.Join(a.dir, keyFile), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(a.dir, certFile), []byte(resp.Certificate), 0o644); err != nil {
		return err
	}
	a.cert.Store(&cert)
	// Drop pooled connections so the next request presents the new
	// certificate.
	a.client.CloseIdleConnections()
	return nil
}

// Poll long-polls path for a version newer than after. It returns false when
// nothing changed within the wait.
func (a *Agent) Poll(ctx context.Context, path string, after int64, wait time.Duration) ([]byte, bool, error) {
	q := url.Values{"after": {strconv.FormatInt(after, 10)}, "wait": {strconv.Itoa(int(wait / time.Second))}, "version": {version.Get()}}
	a.mu.Lock()
	rep, ok := a.report[path]
	extra := a.extra
	a.mu.Unlock()
	if ok {
		q.Set("applied", strconv.FormatInt(rep.applied, 10))
		if rep.err != "" {
			q.Set("error", rep.err)
		}
		if extra != nil {
			maps.Copy(q, extra())
		}
	}
	u := a.state.Server + path + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, false, err
	}
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, false, nil
	case http.StatusOK:
		return b, true, nil
	}
	return nil, false, apiError(resp.StatusCode, b)
}

// Watch keeps a config up to date: it applies the cached copy first, then
// long-polls path and applies each new version. apply returns the version
// it accepted; a rejected payload is neither cached nor retried until the
// version moves.
func (a *Agent) Watch(ctx context.Context, path, cacheName string, apply func([]byte) (int64, error)) {
	after := int64(-1)
	setReport := func(applied int64, err error) {
		r := configReport{applied: applied}
		if err != nil {
			r.err = err.Error()
			if len(r.err) > 500 {
				r.err = r.err[:500]
			}
		}
		a.mu.Lock()
		if a.report == nil {
			a.report = map[string]configReport{}
		}
		a.report[path] = r
		a.mu.Unlock()
	}
	setReport(-1, nil)
	cache := filepath.Join(a.dir, cacheName)
	if b, err := os.ReadFile(cache); err == nil {
		if v, err := apply(b); err == nil {
			after = v
			setReport(v, nil)
			a.log.Info("applied cached config", "path", path, "version", v)
		} else {
			a.log.Warn("cached config rejected", "path", path, "err", err)
		}
	}
	applied := after
	backoff := time.Second
	for ctx.Err() == nil {
		b, changed, err := a.pollOrNews(ctx, path, after)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			d := backoff/2 + rand.N(backoff/2+1)
			if Removed(err) {
				a.log.Error("this "+a.state.Kind+" was removed or revoked in the console; add it again there and start it with the new token", "name", a.state.Name, "err", err, "retry_in", d.Round(time.Millisecond))
			} else {
				a.log.Warn("control plane poll failed; keeping last config", "path", path, "err", err, "retry_in", d.Round(time.Millisecond))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		if !changed {
			continue
		}
		v, err := apply(b)
		if err != nil {
			a.log.Error("config from control plane rejected", "path", path, "err", err)
			setReport(applied, err)
			// Wait for the next change rather than spinning on this one.
			var probe struct {
				Version int64 `json:"version"`
			}
			if json.Unmarshal(b, &probe) == nil && probe.Version > after {
				after = probe.Version
			}
			continue
		}
		after, applied = v, v
		setReport(v, nil)
		if err := writeAtomic(cache, b, 0o600); err != nil {
			a.log.Warn("cache config", "err", err)
		}
	}
}

// --- helpers ---

func do(c *http.Client, req *http.Request, out any) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return apiError(resp.StatusCode, b)
	}
	return json.Unmarshal(b, out)
}

// refusal is an error answer from the control plane.
type refusal struct {
	status int
	msg    string
}

func (r *refusal) Error() string { return fmt.Sprintf("control plane: %d %s", r.status, r.msg) }

// Removed reports whether err means that the control plane no longer knows
// this edge or connector, or has revoked it.
func Removed(err error) bool {
	var r *refusal
	return errors.As(err, &r) && r.status == http.StatusForbidden
}

func apiError(status int, body []byte) error {
	var e api.Error
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return &refusal{status, e.Error}
	}
	return &refusal{status, http.StatusText(status)}
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	// Windows honors only the read-only bit, so a failure is not fatal.
	_ = tmp.Chmod(mode)
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
