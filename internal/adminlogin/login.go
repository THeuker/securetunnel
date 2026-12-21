// Package adminlogin signs "st admin" in through the console in a browser,
// the way "gh auth login" does: the command waits on a loopback port, the
// browser signs in with the identity provider, and the console redirects
// back to the loopback port with a one-time code. Only this process knows
// the PKCE verifier that turns the code into a personal token.
package adminlogin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// Options configure a login.
type Options struct {
	Console string // https://console.example.com
	Org     string // empty for provider staff
	Client  *http.Client
	// Open shows the sign-in URL to the user, normally in a browser.
	Open func(url string) error
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Login runs the browser sign-in and returns a personal API token.
func Login(ctx context.Context, opt Options) (api.APIToken, error) {
	console := strings.TrimRight(opt.Console, "/")
	if u, err := url.Parse(console); err != nil || u.Scheme != "https" || u.Host == "" {
		return api.APIToken{}, errors.New("console must be an https:// URL")
	}
	client := opt.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return api.APIToken{}, err
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	state, verifier := random(), random()
	sum := sha256.Sum256([]byte(verifier))

	type result struct {
		code string
		err  error
	}
	got := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if q.Get("state") != state || q.Get("code") == "" {
			http.Error(w, "This sign-in does not belong to the waiting command.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>Signed in</title><p>Signed in. You can close this tab and return to the terminal.</p>"))
		select {
		case got <- result{code: q.Get("code")}:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	q := url.Values{"cli_port": {strconv.Itoa(port)}, "cli_state": {state},
		"cli_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	if opt.Org != "" {
		q.Set("org", opt.Org)
	}
	if err := opt.Open(console + "/login?" + q.Encode()); err != nil {
		return api.APIToken{}, err
	}
	var r result
	select {
	case r = <-got:
	case <-ctx.Done():
		return api.APIToken{}, errors.New("timed out waiting for the browser sign-in")
	}

	body, _ := json.Marshal(api.CLITokenRequest{Code: r.code, Verifier: verifier})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, console+"/api/cli/token", bytes.NewReader(body))
	if err != nil {
		return api.APIToken{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return api.APIToken{}, err
	}
	defer resp.Body.Close()
	var t api.APIToken
	if resp.StatusCode != http.StatusCreated {
		var e api.Error
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return api.APIToken{}, fmt.Errorf("console refused the sign-in: %s %s", resp.Status, e.Error)
	}
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil || t.Token == "" {
		return api.APIToken{}, errors.New("console sent no token")
	}
	return t, nil
}

// Credentials are what "st admin login" saves.
type Credentials struct {
	Console   string    `json:"console"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Path is where credentials are kept.
func Path() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "securetunnel", "admin.json"), nil
}

func Save(c Credentials) error {
	p, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

// Load returns saved credentials that have not expired.
func Load() (Credentials, error) {
	p, err := Path()
	if err != nil {
		return Credentials{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil {
		return Credentials{}, err
	}
	if !c.ExpiresAt.IsZero() && time.Now().After(c.ExpiresAt) {
		return Credentials{}, errors.New("the saved sign-in has expired: run st admin login again")
	}
	return c, nil
}

func Remove() error {
	p, err := Path()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
