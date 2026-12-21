// Package access is the client side of TCP resources behind sign-in: "st
// access login" gets a session token for one resource hostname through the
// browser, and "st access tcp" opens TCP streams to it through an edge's
// HTTPS port with that token or a service token.
package access

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/edge"
)

var (
	// ErrSignInRequired means the edge did not accept the credential: none,
	// an expired or revoked session, or a bad service token.
	ErrSignInRequired = errors.New("sign-in required")
	// ErrNoAccess means the credential is good but no rule lets it in.
	ErrNoAccess = errors.New("no access")
)

// Target is a resource hostname, with the edge's port when it is not 443.
type Target struct {
	Host string // lowercase hostname, the credential's key
	Addr string // host:port to dial
}

// ParseTarget reads "host" or "host:port".
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "https://"))
	s = strings.TrimSuffix(s, "/")
	host, port := s, "443"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return Target{}, fmt.Errorf("%q: bad port", s)
	}
	host = strings.ToLower(host)
	if host == "" || strings.ContainsAny(host, "/?#@ ") {
		return Target{}, fmt.Errorf("%q is not a hostname", s)
	}
	return Target{Host: host, Addr: net.JoinHostPort(host, port)}, nil
}

// URL is the base URL of the target on the edge.
func (t Target) URL() string {
	if strings.HasSuffix(t.Addr, ":443") {
		return "https://" + t.Host
	}
	return "https://" + t.Addr
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Login signs in through the browser and returns a session token for the
// target. Open shows the sign-in URL, normally in a browser; Client posts
// the one-time code to the edge.
func Login(ctx context.Context, t Target, client *http.Client, open func(url string) error) (api.RedeemResponse, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return api.RedeemResponse{}, err
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	state, verifier := random(), random()
	sum := sha256.Sum256([]byte(verifier))

	got := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/callback" || q.Get("state") != state || q.Get("code") == "" {
			http.Error(w, "This sign-in does not belong to the waiting command.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><title>Signed in</title><p>Signed in. You can close this tab and return to the terminal.</p>")
		select {
		case got <- q.Get("code"):
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	q := url.Values{"port": {strconv.Itoa(port)}, "state": {state}, "challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	if err := open(t.URL() + edge.CLILoginPath + "?" + q.Encode()); err != nil {
		return api.RedeemResponse{}, err
	}
	var code string
	select {
	case code = <-got:
	case <-ctx.Done():
		return api.RedeemResponse{}, errors.New("timed out waiting for the browser sign-in")
	}

	body, _ := json.Marshal(api.CLITokenRequest{Code: code, Verifier: verifier})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL()+edge.CLITokenPath, bytes.NewReader(body))
	if err != nil {
		return api.RedeemResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return api.RedeemResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e api.Error
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		return api.RedeemResponse{}, fmt.Errorf("the edge refused the sign-in: %s %s", resp.Status, e.Error)
	}
	var out api.RedeemResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Token == "" {
		return api.RedeemResponse{}, errors.New("the edge sent no token")
	}
	return out, nil
}

// Logout ends the session a token belongs to.
func Logout(ctx context.Context, t Target, client *http.Client, token string) error {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL()+edge.CLILogoutPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("sign-out: %s", resp.Status)
	}
	return nil
}

// Dialer opens TCP streams to a target.
type Dialer struct {
	Target Target
	// Token is a session token from Login; ServiceToken, if set, is sent
	// instead.
	Token        string
	ServiceToken string
	// TLS is the base TLS config, for example with a private CA. ServerName
	// and NextProtos are set by Dial.
	TLS *tls.Config
	// DialContext replaces the plain TCP dial, for tests.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Dial opens one stream. It returns ErrSignInRequired or ErrNoAccess,
// wrapped, when the edge refuses the credential.
func (d *Dialer) Dial(ctx context.Context) (net.Conn, error) {
	dial := d.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	raw, err := dial(ctx, "tcp", d.Target.Addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{}
	if d.TLS != nil {
		cfg = d.TLS.Clone()
	}
	cfg.ServerName = d.Target.Host
	cfg.NextProtos = []string{"http/1.1"}
	conn := tls.Client(raw, cfg)
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	req, _ := http.NewRequest(http.MethodGet, d.Target.URL()+"/", nil)
	req.Host = d.Target.Host
	if p := hostPort(d.Target.Addr); p != "443" {
		req.Host = d.Target.Addr
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", edge.StreamProtocol)
	switch {
	case d.ServiceToken != "":
		req.Header.Set(edge.ServiceTokenHeader, d.ServiceToken)
	case d.Token != "":
		req.Header.Set("Authorization", "Bearer "+d.Token)
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		conn.Close()
		text := strings.TrimSpace(string(msg))
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return nil, fmt.Errorf("%w: %s", ErrSignInRequired, text)
		case http.StatusForbidden:
			return nil, fmt.Errorf("%w: %s", ErrNoAccess, text)
		}
		return nil, fmt.Errorf("edge: %s %s", resp.Status, text)
	}
	_ = conn.SetDeadline(time.Time{})
	return &streamConn{Conn: conn, r: br}, nil
}

func hostPort(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// streamConn reads through the buffer that held the 101 response.
type streamConn struct {
	*tls.Conn
	r *bufio.Reader
}

func (c *streamConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// Credentials are the session tokens "st access login" saved, by hostname.
type Credentials map[string]api.RedeemResponse

var credMu sync.Mutex

// Path is where credentials are kept.
func Path() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "securetunnel", "access.json"), nil
}

// LoadToken returns the saved, unexpired token for a hostname.
func LoadToken(host string) (string, bool) {
	credMu.Lock()
	defer credMu.Unlock()
	c := load()
	t, ok := c[host]
	if !ok || !time.Now().Before(t.ExpiresAt) {
		return "", false
	}
	return t.Token, true
}

// SaveToken saves a hostname's token and drops expired ones.
func SaveToken(host string, t api.RedeemResponse) error {
	credMu.Lock()
	defer credMu.Unlock()
	c := load()
	for h, v := range c {
		if !time.Now().Before(v.ExpiresAt) {
			delete(c, h)
		}
	}
	c[host] = t
	return store(c)
}

// RemoveToken forgets a hostname's token and returns it.
func RemoveToken(host string) (string, error) {
	credMu.Lock()
	defer credMu.Unlock()
	c := load()
	t := c[host]
	delete(c, host)
	return t.Token, store(c)
}

func load() Credentials {
	c := Credentials{}
	p, err := Path()
	if err != nil {
		return c
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	return c
}

func store(c Credentials) error {
	p, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
