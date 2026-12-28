package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/access"
	"github.com/THeuker/securetunnel/internal/agent"
	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/controlplane"
	"github.com/THeuker/securetunnel/internal/edge"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// recorder is an origin that remembers the headers of the last request.
type recorder struct {
	mu   sync.Mutex
	last http.Header
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.last = req.Header.Clone()
	r.mu.Unlock()
	fmt.Fprintf(w, "app %s %s", req.Host, req.URL.RequestURI())
}

func (r *recorder) header() http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func newRecorder(t *testing.T) (*recorder, string) {
	rec := &recorder{}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	return rec, strings.TrimPrefix(srv.URL, "http://")
}

// ssoBrowser is a browser: a cookie jar, redirects followed, *.test sent to
// the edge, and both the control plane CA and the IdP trusted.
func ssoBrowser(t *testing.T, cp *cpEnv, idp *oidctest.IdP, edgeAddr string, follow bool) *http.Client {
	pool := cp.srv.CAPool().Clone()
	pool.AddCert(idp.Server.Certificate())
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if h, _, _ := net.SplitHostPort(addr); strings.HasSuffix(h, ".test") {
				addr = edgeAddr
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	if !follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

func fetch(t *testing.T, c *http.Client, u string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("X-St-Identity", "forged") // must never reach the app
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// verifyIdentity checks an X-St-Identity token against the organization's
// published JWKS, the way an app would.
func verifyIdentity(t *testing.T, c *http.Client, authURL, org, tok, aud string) map[string]any {
	t.Helper()
	resp, body := fetch(t, c, authURL+"/o/"+org+"/jwks.json")
	if resp.StatusCode != 200 {
		t.Fatalf("jwks: %d %s", resp.StatusCode, body)
	}
	var set oidc.JWKS
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		t.Fatal(err)
	}
	h, payload, in, sig, err := oidc.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	var verified bool
	for _, k := range set.Keys {
		if k.Kid != h.Kid {
			continue
		}
		pub, err := k.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		verified = oidc.VerifySignature(h.Alg, pub, in, sig) == nil
	}
	if !verified || h.Alg != "ES256" {
		t.Fatalf("identity token does not verify against %s's JWKS", org)
	}
	var claims map[string]any
	_ = json.Unmarshal(payload, &claims)
	if claims["aud"] != aud || claims["iss"] != authURL+"/o/"+org {
		t.Fatalf("identity claims %v", claims)
	}
	exp, iat := claims["exp"].(float64), claims["iat"].(float64)
	if exp-iat > 61 || time.Unix(int64(exp), 0).Before(time.Now()) {
		t.Fatalf("identity token lifetime: iat %v exp %v", iat, exp)
	}
	return claims
}

type ssoEnv struct {
	cp         *cpEnv
	idp        *oidctest.IdP
	authURL    string
	consoleURL string
	port       int
}

func newSSOEnv(t *testing.T, embedded bool) *ssoEnv {
	return newSSOEnvWith(t, embedded, freePort(t), nil)
}

func newSSOEnvWith(t *testing.T, embedded bool, port int, configure func(*controlplane.Config)) *ssoEnv {
	idp := oidctest.New()
	t.Cleanup(idp.Close)
	cp := newCPFull(t, embedded, &ssoOpts{edgePort: port, idpClient: idp.Server.Client(), console: true}, configure)
	authURL := fmt.Sprintf("https://auth.test:%d", port)
	consoleURL := fmt.Sprintf("https://console.test:%d", port)
	idp.RequireRedirect(authURL+"/auth/callback", consoleURL+"/callback")
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)
	var got api.IdentityProvider
	cp.mustCall("PUT", "/v1/orgs/acme/identity-provider", api.IdentityProvider{
		Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
	}, &got, 200)
	if got.ClientSecret != "" || !got.SecretSet || got.RedirectURI != authURL+"/auth/callback" {
		t.Fatalf("identity provider read back as %+v", got)
	}
	return &ssoEnv{cp: cp, idp: idp, authURL: authURL, consoleURL: consoleURL, port: port}
}

func (s *ssoEnv) app(host string) string { return fmt.Sprintf("https://%s:%d", host, s.port) }

func TestSSOEndToEnd(t *testing.T) {
	s := newSSOEnv(t, true)
	cp := s.cp
	rec, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "wiki", Hostname: "wiki.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "ops", Hostname: "ops.acme.test", Site: "home", Target: target, AllowGroups: []string{"ops"}}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "pub", Hostname: "pub.acme.test", Site: "home", Target: target, Access: "public"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "raw", Type: "tcp", ListenPort: freePort(t), Site: "home", Target: target, Access: "sso"}, nil, 400)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "pub2", Hostname: "pub2.acme.test", Site: "home", Target: target, Access: "public", AllowGroups: []string{"x"}}, nil, 400)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	edgeAddr := cp.edge.Addrs().HTTPS

	// Unauthenticated: a redirect to the login host, carrying the URL.
	raw := ssoBrowser(t, cp, s.idp, edgeAddr, false)
	eventually(t, "sso route pushed", func() bool {
		resp, _ := fetch(t, raw, s.app("app.acme.test")+"/x")
		return resp.StatusCode == 302
	})
	resp, _ := fetch(t, raw, s.app("app.acme.test")+"/x?y=1")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Host != fmt.Sprintf("auth.test:%d", s.port) || loc.Path != "/auth/start" || loc.Query().Get("rd") != s.app("app.acme.test")+"/x?y=1" {
		t.Fatalf("redirect to %s", loc)
	}
	// Non-GET requests get 401 instead of a redirect.
	req, _ := http.NewRequest("POST", s.app("app.acme.test")+"/x", nil)
	if r, err := raw.Do(req); err != nil || r.StatusCode != 401 {
		t.Fatalf("POST without session: %v %v", r, err)
	}
	// Public resources need no sign-in.
	if r, _ := fetch(t, raw, s.app("pub.acme.test")+"/"); r.StatusCode != 200 {
		t.Fatalf("public resource: %d", r.StatusCode)
	}

	b := ssoBrowser(t, cp, s.idp, edgeAddr, true)
	resp, body := fetch(t, b, s.app("app.acme.test")+"/hello?x=1")
	if resp.StatusCode != 200 || body != "app app.acme.test:"+fmt.Sprint(s.port)+" /hello?x=1" {
		t.Fatalf("after sign-in: %d %q", resp.StatusCode, body)
	}
	h := rec.header()
	if strings.Contains(h.Get("Cookie"), "st_session") {
		t.Fatalf("app received the session cookie: %q", h.Get("Cookie"))
	}
	claims := verifyIdentity(t, b, s.authURL, "acme", h.Get("X-St-Identity"), "app.acme.test")
	if claims["email"] != "alice@acme.test" || claims["org"] != "acme" {
		t.Fatalf("identity claims %v", claims)
	}
	if s.idp.Logins() != 1 {
		t.Fatalf("IdP logins = %d", s.idp.Logins())
	}

	t.Run("single sign-on across apps", func(t *testing.T) {
		resp, _ := fetch(t, b, s.app("wiki.acme.test")+"/")
		if resp.StatusCode != 200 || s.idp.Logins() != 1 {
			t.Fatalf("wiki: %d, IdP logins %d", resp.StatusCode, s.idp.Logins())
		}
	})

	t.Run("rules deny users outside the group", func(t *testing.T) {
		resp, body := fetch(t, b, s.app("ops.acme.test")+"/")
		if resp.StatusCode != 403 || !strings.Contains(body, "alice@acme.test") {
			t.Fatalf("ops: %d %s", resp.StatusCode, body)
		}
	})

	t.Run("cookies do not work on another host", func(t *testing.T) {
		u, _ := url.Parse(s.app("app.acme.test"))
		var tok string
		for _, c := range b.Jar.Cookies(u) {
			if c.Name == "__Host-st_session" {
				tok = c.Value
			}
		}
		if tok == "" {
			t.Fatal("no session cookie for app host")
		}
		req, _ := http.NewRequest("GET", s.app("wiki.acme.test")+"/", nil)
		req.AddCookie(&http.Cookie{Name: "__Host-st_session", Value: tok})
		r, err := ssoBrowser(t, cp, s.idp, edgeAddr, false).Do(req)
		if err != nil || r.StatusCode != 302 {
			t.Fatalf("app cookie on wiki host: %v %v", r, err)
		}
	})

	t.Run("open redirects are refused", func(t *testing.T) {
		for _, rd := range []string{"https://evil.test/", "http://app.acme.test/", "javascript:alert(1)", s.app("pub.acme.test") + "/"} {
			r, _ := fetch(t, raw, s.authURL+"/auth/start?rd="+url.QueryEscape(rd))
			if r.StatusCode != 400 {
				t.Errorf("rd=%s: %d", rd, r.StatusCode)
			}
		}
		// The callback only redirects to paths on its own host.
		r, _ := fetch(t, raw, s.app("app.acme.test")+"/.st/auth/callback?code=x&rd="+url.QueryEscape("//evil.test/"))
		if r.StatusCode != 401 {
			t.Errorf("callback with bad code: %d", r.StatusCode)
		}
	})

	t.Run("codes are single use, host bound and browser bound", func(t *testing.T) {
		nb := ssoBrowser(t, cp, s.idp, edgeAddr, false)
		next := s.app("wiki.acme.test") + "/w"
		var callback string
		for range 6 {
			r, _ := fetch(t, nb, next)
			if r.StatusCode != 302 {
				t.Fatalf("GET %s: %d", next, r.StatusCode)
			}
			next = r.Header.Get("Location")
			if strings.Contains(next, "/.st/auth/callback") {
				callback = next
				break
			}
		}
		if callback == "" {
			t.Fatal("never reached the app callback")
		}
		// The code for wiki does not work on app.
		other := strings.Replace(callback, "wiki.acme.test", "app.acme.test", 1)
		if r, _ := fetch(t, ssoBrowser(t, cp, s.idp, edgeAddr, false), other); r.StatusCode != 401 {
			t.Fatalf("code on another host: %d", r.StatusCode)
		}
		// ...and that attempt burned it.
		if r, _ := fetch(t, nb, callback); r.StatusCode != 401 {
			t.Fatalf("code after misuse: %d", r.StatusCode)
		}

		// A login completed in another browser (login CSRF) is refused.
		start := s.authURL + "/auth/start?rd=" + url.QueryEscape(s.app("wiki.acme.test")+"/")
		victim, attacker := ssoBrowser(t, cp, s.idp, edgeAddr, false), ssoBrowser(t, cp, s.idp, edgeAddr, false)
		r1, _ := fetch(t, attacker, start)
		r2, _ := fetch(t, attacker, r1.Header.Get("Location")) // IdP -> callback URL with code and state
		if r, body := fetch(t, victim, r2.Header.Get("Location")); r.StatusCode != 400 {
			t.Fatalf("callback in another browser: %d %s", r.StatusCode, body)
		}
	})

	t.Run("admin sees users", func(t *testing.T) {
		var users []api.User
		cp.mustCall("GET", "/v1/orgs/acme/users", nil, &users, 200)
		if len(users) != 1 || users[0].Email != "alice@acme.test" || users[0].Groups[0] != "staff" {
			t.Fatalf("users %+v", users)
		}
	})

	t.Run("sign out ends the session everywhere", func(t *testing.T) {
		u, _ := url.Parse(s.app("app.acme.test"))
		old := b.Jar.Cookies(u)
		resp, _ := fetch(t, ssoBrowser(t, cp, s.idp, edgeAddr, false), s.app("app.acme.test")+"/") // sanity: no cookie, redirect
		if resp.StatusCode != 302 {
			t.Fatalf("no cookie: %d", resp.StatusCode)
		}
		resp, body := fetch(t, b, s.app("app.acme.test")+"/.st/auth/logout")
		if resp.StatusCode != 200 || !strings.Contains(body, "signed out") {
			t.Fatalf("logout: %d %s", resp.StatusCode, body)
		}
		// The old cookie, replayed, stops working once edges learn of it.
		replay := ssoBrowser(t, cp, s.idp, edgeAddr, false)
		replay.Jar.SetCookies(u, old)
		eventually(t, "revoked session refused", func() bool {
			r, _ := fetch(t, replay, s.app("app.acme.test")+"/")
			return r.StatusCode == 302
		})
		// The central session is gone too: wiki needs a new IdP login.
		before := s.idp.Logins()
		if r, _ := fetch(t, b, s.app("wiki.acme.test")+"/again"); r.StatusCode != 200 || s.idp.Logins() != before+1 {
			t.Fatalf("after sign-out: %d, logins %d -> %d", r.StatusCode, before, s.idp.Logins())
		}
	})

	t.Run("admin revokes a user's sessions", func(t *testing.T) {
		var users []api.User
		cp.mustCall("GET", "/v1/orgs/acme/users", nil, &users, 200)
		cp.mustCall("DELETE", "/v1/orgs/acme/users/"+users[0].ID+"/sessions", nil, nil, 204)
		noFollow := ssoBrowser(t, cp, s.idp, edgeAddr, false)
		u, _ := url.Parse(s.app("wiki.acme.test"))
		noFollow.Jar.SetCookies(u, b.Jar.Cookies(u))
		eventually(t, "revoked user refused", func() bool {
			r, _ := fetch(t, noFollow, s.app("wiki.acme.test")+"/")
			return r.StatusCode == 302
		})
	})

	t.Run("a session from another organization does not open acme apps", func(t *testing.T) {
		idp2 := oidctest.New()
		t.Cleanup(idp2.Close)
		idp2.RequireRedirect(s.authURL + "/auth/callback")
		idp2.SetUser(oidctest.User{Subject: "eve", Email: "eve@globex.test", EmailVerified: true})
		cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "globex"}, nil, 201)
		cp.mustCall("POST", "/v1/orgs/globex/sites", api.Site{Name: "home"}, nil, 201)
		cp.mustCall("PUT", "/v1/orgs/globex/identity-provider", api.IdentityProvider{Issuer: idp2.Issuer, ClientID: idp2.ClientID, ClientSecret: idp2.ClientSecret}, nil, 200)
		cp.mustCall("POST", "/v1/orgs/globex/resources", api.Resource{Name: "app", Hostname: "app.globex.test", Site: "home", Target: target}, nil, 201)
		cp.enrollConnector("globex", "home", "c1", cp.edge)

		eve := ssoBrowser(t, cp, s.idp, edgeAddr, true)
		eventually(t, "eve signs in to globex", func() bool {
			r, _ := fetch(t, eve, s.app("app.globex.test")+"/")
			return r.StatusCode == 200
		})
		if idp2.Logins() != 1 {
			t.Fatalf("globex IdP logins %d", idp2.Logins())
		}
		claims := verifyIdentity(t, eve, s.authURL, "globex", rec.header().Get("X-St-Identity"), "app.globex.test")
		if claims["email"] != "eve@globex.test" {
			t.Fatalf("claims %v", claims)
		}
		// acme's JWKS must not verify globex tokens.
		var acmeSet oidc.JWKS
		_, body := fetch(t, eve, s.authURL+"/o/acme/jwks.json")
		_ = json.Unmarshal([]byte(body), &acmeSet)
		h, _, _, _, _ := oidc.Parse(rec.header().Get("X-St-Identity"))
		for _, k := range acmeSet.Keys {
			if k.Kid == h.Kid {
				t.Fatal("globex token signed with an acme key")
			}
		}

		// eve's globex cookie, replayed on an acme host, is refused.
		gu, _ := url.Parse(s.app("app.globex.test"))
		au, _ := url.Parse(s.app("app.acme.test"))
		cross := ssoBrowser(t, cp, s.idp, edgeAddr, false)
		for _, c := range eve.Jar.Cookies(gu) {
			cross.Jar.SetCookies(au, []*http.Cookie{{Name: c.Name, Value: c.Value, Path: "/", Secure: true}})
		}
		if r, _ := fetch(t, cross, s.app("app.acme.test")+"/"); r.StatusCode != 302 {
			t.Fatalf("globex cookie on acme host: %d", r.StatusCode)
		}
		// Following through, eve must sign in with acme's IdP, not reuse
		// her globex session.
		before := s.idp.Logins()
		s.idp.SetUser(oidctest.User{Subject: "eve-acme", Email: "eve@globex.test", EmailVerified: true})
		if r, _ := fetch(t, eve, s.app("app.acme.test")+"/"); r.StatusCode != 200 || s.idp.Logins() != before+1 {
			t.Fatalf("acme app for eve: %d, acme IdP logins %d -> %d", r.StatusCode, before, s.idp.Logins())
		}
	})
}

func TestSSOThroughRemoteEdge(t *testing.T) {
	s := newSSOEnv(t, false)
	cp := s.cp
	rec, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target, AllowDomains: []string{"acme.test"}}, nil, 201)

	var tok api.EnrollmentToken
	cp.mustCall("POST", "/v1/edges/enrollment-tokens", api.CreateEnrollmentToken{Name: "ams1"}, &tok, 201)
	dir := t.TempDir()
	if _, err := agent.Enroll(context.Background(), cp.url, tok.Token, tok.CAPin, dir); err != nil {
		t.Fatal(err)
	}
	ag, err := agent.Load(dir, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	e, err := edge.New(edge.Config{
		Listen:            edge.Listen{HTTPS: fmt.Sprintf("127.0.0.1:%d", s.port), QUIC: "127.0.0.1:0"},
		TLS:               edge.TLS{Mode: "internal"},
		ConnectorCAPool:   ag.CAPool(),
		GetCertificate:    cp.srv.InternalCertificates(),
		Auth:              ag.AuthBackend(),
		SessionKey:        ag.SigningKey(),
		TokenUseInterval:  200 * time.Millisecond,
		AccessLogInterval: 200 * time.Millisecond,
	}, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		ag.Watch(ctx, "/v1/edge/config", "edge-config.json", func(b []byte) (int64, error) {
			var c api.EdgeConfig
			if err := json.Unmarshal(b, &c); err != nil {
				return 0, err
			}
			return c.Version, e.Apply(c)
		})
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done; e.Close() })
	cp.enrollConnector("acme", "home", "c1", e)
	// Health checks: the control plane's API, and any hostname on an edge.
	var health map[string]string
	cp.mustCall("GET", "/v1/health", nil, &health, 200)
	if health["status"] != "ok" || health["version"] == "" {
		t.Fatalf("health: %v", health)
	}
	if resp, body := fetch(t, ssoBrowser(t, cp, s.idp, e.Addrs().HTTPS, false), s.app("anything.test")+edge.HealthPath); resp.StatusCode != 200 || body != "ok\n" {
		t.Fatalf("edge health: %d %q", resp.StatusCode, body)
	}
	// The edge and the connector report the config they applied.
	eventually(t, "edge and connector report a current config", func() bool {
		var edges []api.Edge
		cp.mustCall("GET", "/v1/edges", nil, &edges, 200)
		var conns []api.Connector
		cp.mustCall("GET", "/v1/orgs/acme/sites/home/connectors", nil, &conns, 200)
		return len(edges) == 1 && edges[0].ConfigCurrent && edges[0].ConfigVersion != nil && edges[0].Version != "" && edges[0].ConfigError == "" &&
			len(conns) == 1 && conns[0].ConfigCurrent && conns[0].Version != ""
	})

	b := ssoBrowser(t, cp, s.idp, e.Addrs().HTTPS, true)
	eventually(t, "sign-in through the remote edge", func() bool {
		resp, _ := fetch(t, b, s.app("app.acme.test")+"/r")
		return resp.StatusCode == 200
	})
	verifyIdentity(t, b, s.authURL, "acme", rec.header().Get("X-St-Identity"), "app.acme.test")

	// The console works through a remote edge too.
	cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: "alice@acme.test", Role: "viewer"}, nil, 201)
	if who := consoleSignIn(t, s, e.Addrs().HTTPS, oidctest.User{Subject: "u-1", Email: "alice@acme.test", EmailVerified: true}, "acme"); who.Org != "acme" || who.Role != "viewer" {
		t.Fatalf("console through remote edge: %+v", who)
	}

	// A user from another domain signs in but is not allowed in.
	s.idp.SetUser(oidctest.User{Subject: "u-2", Email: "mallory@evil.test", EmailVerified: true})
	b2 := ssoBrowser(t, cp, s.idp, e.Addrs().HTTPS, true)
	if resp, _ := fetch(t, b2, s.app("app.acme.test")+"/"); resp.StatusCode != 403 {
		t.Fatalf("mallory: %d", resp.StatusCode)
	}
	// An unverified email in an allowed domain is not trusted either.
	s.idp.SetUser(oidctest.User{Subject: "u-3", Email: "bob@acme.test", EmailVerified: false})
	b3 := ssoBrowser(t, cp, s.idp, e.Addrs().HTTPS, true)
	if resp, _ := fetch(t, b3, s.app("app.acme.test")+"/"); resp.StatusCode != 403 {
		t.Fatalf("unverified email: %d", resp.StatusCode)
	}
	// The access log has both: the visit from the remote edge, and the
	// refusal from the control plane.
	eventually(t, "access log of a remote edge", func() bool {
		opened := cp.accessLog("acme", "outcome=opened&q=alice@")
		refused := cp.accessLog("acme", "outcome=refused&q=mallory@")
		return len(opened) > 0 && opened[0].Path == "/r" && len(refused) == 1 && refused[0].Reason == "No rule lets them in" && refused[0].Client == "127.0.0.1"
	})

	// Service tokens work on a remote edge, which reports their use back.
	var tk api.ServiceToken
	cp.mustCall("POST", "/v1/orgs/acme/service-tokens", api.ServiceToken{Name: "ci"}, &tk, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "api", Hostname: "api.acme.test", Site: "home", Target: target, AllowServiceTokens: []string{"ci"}}, nil, 201)
	eventually(t, "service token through the remote edge", func() bool {
		return machineGet(t, b3, s.app("api.acme.test")+"/", map[string]string{"X-St-Service-Token": tk.Token}) == 200
	})
	eventually(t, "last use reported by the remote edge", func() bool {
		var list []api.ServiceToken
		cp.mustCall("GET", "/v1/orgs/acme/service-tokens", nil, &list, 200)
		return len(list) == 1 && !list[0].LastUsed.IsZero()
	})

	// TCP behind sign-in: the command-line code and its verifier go through
	// the remote edge to the control plane.
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "ssh", Type: "tcp", Hostname: "ssh.acme.test", Site: "home", Target: echoTarget(t)}, nil, 201)
	eb := ssoBrowser(t, cp, s.idp, e.Addrs().HTTPS, true)
	ssh := access.Target{Host: "ssh.acme.test", Addr: fmt.Sprintf("ssh.acme.test:%d", s.port)}
	eventually(t, "tcp hostname on the remote edge", func() bool {
		resp, _ := fetch(t, eb, s.app("ssh.acme.test")+"/")
		return resp.StatusCode == 200
	})
	d := accessDialer(cp, e.Addrs().HTTPS, ssh)
	d.Token = accessLogin(t, eb, ssh).Token
	c, err := d.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echoes(c); err != nil {
		t.Fatal(err)
	}
}
