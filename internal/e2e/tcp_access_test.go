package e2e

import (
	"bytes"
	"context"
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
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/access"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/edge"
)

// echoTarget is a TCP server that sends back what it reads.
func echoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// echoes checks one round trip through a stream.
func echoes(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := io.WriteString(c, "hello\n"); err != nil {
		return err
	}
	b := make([]byte, 6)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if string(b) != "hello\n" {
		return fmt.Errorf("echo: %q", b)
	}
	return nil
}

// waitClosed waits for the edge to close a stream.
func waitClosed(t *testing.T, c net.Conn, why string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("%s: the open stream was not closed (%v)", why, err)
	}
}

// accessDialer dials a TCP resource the way "st access tcp" does, through
// the edge at edgeAddr.
func accessDialer(cp *cpEnv, edgeAddr string, target access.Target) *access.Dialer {
	return &access.Dialer{
		Target: target,
		TLS:    &tls.Config{RootCAs: cp.srv.CAPool()},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, edgeAddr)
		},
	}
}

// accessLogin runs "st access login" with the test browser.
func accessLogin(t *testing.T, browser *http.Client, target access.Target) api.RedeemResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := access.Login(ctx, target, browser, func(u string) error {
		go func() {
			if resp, err := browser.Get(u); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	})
	if err != nil {
		t.Fatalf("st access login %s: %v", target.Host, err)
	}
	return r
}

func TestTCPAccessEndToEnd(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	echo := echoTarget(t)
	for name, bad := range map[string]api.Resource{
		"no hostname: sign-in is the default": {Name: "x", Type: "tcp", ListenPort: freePort(t), Site: "home", Target: echo},
		"a port and sign-in":                  {Name: "x", Type: "tcp", Access: "sso", Hostname: "x.acme.test", ListenPort: freePort(t), Site: "home", Target: echo},
		"a public port with a hostname":       {Name: "x", Type: "tcp", Access: "public", Hostname: "x.acme.test", ListenPort: freePort(t), Site: "home", Target: echo},
		"allowed addresses behind sign-in":    {Name: "x", Type: "tcp", Hostname: "x.acme.test", Site: "home", Target: echo, AllowIPs: []string{"10.0.0.0/8"}},
		"an allowed address that is not one":  {Name: "x", Type: "tcp", Access: "public", ListenPort: freePort(t), Site: "home", Target: echo, AllowIPs: []string{"office"}},
		"a hostname outside verified domains": {Name: "x", Type: "tcp", Hostname: "ssh.globex.example", Site: "home", Target: echo},
	} {
		if code := cp.call("POST", "/v1/orgs/acme/resources", bad, nil); code != 400 && code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "ssh", Type: "tcp", Hostname: "ssh.acme.test", Site: "home", Target: echo,
		AllowEmails: []string{"alice@acme.test"}, AllowServiceTokens: []string{"ci"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "db", Type: "tcp", Hostname: "db.acme.test", Site: "home", Target: echo,
		AllowGroups: []string{"dba"}}, nil, 201)
	open, closed := freePort(t), freePort(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "open", Type: "tcp", Access: "public", ListenPort: open, Site: "home", Target: echo,
		AllowIPs: []string{"127.0.0.1"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "closed", Type: "tcp", Access: "public", ListenPort: closed, Site: "home", Target: echo,
		AllowIPs: []string{"192.0.2.0/24"}}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	edgeAddr := cp.edge.Addrs().HTTPS
	b := ssoBrowser(t, cp, s.idp, edgeAddr, true)
	ssh := access.Target{Host: "ssh.acme.test", Addr: fmt.Sprintf("ssh.acme.test:%d", s.port)}
	db := access.Target{Host: "db.acme.test", Addr: fmt.Sprintf("db.acme.test:%d", s.port)}
	dial := func(target access.Target, token, svc string) (net.Conn, error) {
		d := accessDialer(cp, edgeAddr, target)
		d.Token, d.ServiceToken = token, svc
		return d.Dial(context.Background())
	}

	eventually(t, "tcp hostname served", func() bool {
		resp, body := fetch(t, b, s.app("ssh.acme.test")+"/")
		return resp.StatusCode == 200 && strings.Contains(body, "st access tcp ssh.acme.test")
	})
	if _, err := dial(ssh, "", ""); !errors.Is(err, access.ErrSignInRequired) {
		t.Fatalf("without signing in: %v", err)
	}

	var tok string
	t.Run("st access login gets a session token for the hostname", func(t *testing.T) {
		r := accessLogin(t, b, ssh)
		if !strings.HasPrefix(r.Token, "st1.") || !r.ExpiresAt.After(time.Now()) {
			t.Fatalf("token: %+v", r)
		}
		tok = r.Token
		var events []api.AuditEvent
		cp.mustCall("GET", "/v1/orgs/acme/audit", nil, &events, 200)
		if len(events) == 0 || events[0].Action != "user.access.cli" || events[0].Target != "ssh" {
			t.Fatalf("audit: %+v", events[:1])
		}
	})

	t.Run("streams carry TCP to the target", func(t *testing.T) {
		c, err := dial(ssh, tok, "")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for range 3 {
			if err := echoes(c); err != nil {
				t.Fatal(err)
			}
		}
		// The token is for ssh only.
		if _, err := dial(db, tok, ""); !errors.Is(err, access.ErrSignInRequired) {
			t.Fatalf("ssh token on db: %v", err)
		}
	})

	t.Run("a sign-in code needs the verifier, once", func(t *testing.T) {
		raw := ssoBrowser(t, cp, s.idp, edgeAddr, false)
		raw.Jar = b.Jar // signed in on the login host already
		verifier := strings.Repeat("v", 43)
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{"port": {"50000"}, "state": {strings.Repeat("s", 20)}, "challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
		next := s.app("ssh.acme.test") + edge.CLILoginPath + "?" + q.Encode()
		var code string
		for range 4 {
			resp, _ := fetch(t, raw, next)
			if resp.StatusCode != 302 {
				t.Fatalf("GET %s: %d", next, resp.StatusCode)
			}
			loc, _ := url.Parse(resp.Header.Get("Location"))
			if loc.Host == "127.0.0.1:50000" {
				if loc.Scheme != "http" || loc.Path != "/callback" || loc.Query().Get("state") != q.Get("state") {
					t.Fatalf("back to %s", loc)
				}
				code = loc.Query().Get("code")
				break
			}
			next = loc.String()
		}
		if code == "" {
			t.Fatal("no code for the loopback port")
		}
		redeem := func(v string) int {
			body, _ := json.Marshal(api.CLITokenRequest{Code: code, Verifier: v})
			resp, err := raw.Post(s.app("ssh.acme.test")+edge.CLITokenPath, "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		if c := redeem(strings.Repeat("w", 43)); c != 401 {
			t.Fatalf("wrong verifier: %d", c)
		}
		if c := redeem(verifier); c != 401 {
			t.Fatalf("a used code: %d", c)
		}
		// A browser cannot use a TCP hostname's sign-in for a cookie.
		resp, _ := fetch(t, raw, s.authURL+"/auth/start?rd="+url.QueryEscape(s.app("ssh.acme.test")+"/"))
		if resp.StatusCode != 400 {
			t.Fatalf("browser sign-in to a tcp resource: %d", resp.StatusCode)
		}
	})

	t.Run("no sign-in code for users the rules leave out", func(t *testing.T) {
		raw := ssoBrowser(t, cp, s.idp, edgeAddr, true)
		raw.Jar = b.Jar
		sum := sha256.Sum256([]byte("x"))
		q := url.Values{"port": {"50000"}, "state": {strings.Repeat("s", 20)}, "challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
		resp, body := fetch(t, raw, s.app("db.acme.test")+edge.CLILoginPath+"?"+q.Encode())
		if resp.StatusCode != 403 || !strings.Contains(body, "alice@acme.test") {
			t.Fatalf("db sign-in: %d %s", resp.StatusCode, body)
		}
	})

	t.Run("service tokens open streams", func(t *testing.T) {
		var ci api.ServiceToken
		cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "ci"}, &ci, 201)
		var c net.Conn
		eventually(t, "service token admitted", func() bool {
			var err error
			c, err = dial(ssh, "", ci.Token)
			return err == nil
		})
		defer c.Close()
		if err := echoes(c); err != nil {
			t.Fatal(err)
		}
		if _, err := dial(ssh, "", ci.Token+"x"); !errors.Is(err, access.ErrSignInRequired) {
			t.Fatalf("bad token: %v", err)
		}
		if _, err := dial(db, "", ci.Token); !errors.Is(err, access.ErrNoAccess) {
			t.Fatalf("token not listed on db: %v", err)
		}
		cp.mustCall("DELETE", "/v1/orgs/acme/service-tokens/ci", nil, nil, 204)
		waitClosed(t, c, "deleted service token")
	})

	t.Run("policy changes close open streams", func(t *testing.T) {
		c, err := dial(ssh, tok, "")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		cp.mustCall("PUT", "/v1/orgs/acme/policies/no-ssh", api.Policy{Text: `forbid (principal, action == Action::"access", resource == Resource::"ssh") when { context.method == "CONNECT" };`}, nil, 201)
		waitClosed(t, c, "forbid policy")
		if _, err := dial(ssh, tok, ""); !errors.Is(err, access.ErrNoAccess) {
			t.Fatalf("after forbid: %v", err)
		}
		cp.mustCall("DELETE", "/v1/orgs/acme/policies/no-ssh", nil, nil, 204)
		eventually(t, "allowed again", func() bool {
			c, err := dial(ssh, tok, "")
			if err == nil {
				c.Close()
			}
			return err == nil
		})
	})

	t.Run("revoking a user's sessions closes their streams", func(t *testing.T) {
		c, err := dial(ssh, tok, "")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var users []api.User
		cp.mustCall("GET", "/v1/orgs/acme/users", nil, &users, 200)
		cp.mustCall("DELETE", "/v1/orgs/acme/users/"+users[0].ID+"/sessions", nil, nil, 204)
		waitClosed(t, c, "revoked sessions")
		if _, err := dial(ssh, tok, ""); !errors.Is(err, access.ErrSignInRequired) {
			t.Fatalf("revoked token: %v", err)
		}
	})

	t.Run("st access logout ends the session", func(t *testing.T) {
		r := accessLogin(t, b, ssh)
		if c, err := dial(ssh, r.Token, ""); err != nil {
			t.Fatal(err)
		} else {
			c.Close()
		}
		client := ssoBrowser(t, cp, s.idp, edgeAddr, false)
		if err := access.Logout(context.Background(), ssh, client, r.Token); err != nil {
			t.Fatal(err)
		}
		eventually(t, "signed-out token refused", func() bool {
			_, err := dial(ssh, r.Token, "")
			return errors.Is(err, access.ErrSignInRequired)
		})
	})

	t.Run("public ports let in only allowed addresses", func(t *testing.T) {
		var c net.Conn
		eventually(t, "open port", func() bool {
			var err error
			c, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", open), time.Second)
			return err == nil
		})
		defer c.Close()
		if err := echoes(c); err != nil {
			t.Fatal(err)
		}
		c2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", closed), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		waitClosed(t, c2, "address not allowed")
	})
}
