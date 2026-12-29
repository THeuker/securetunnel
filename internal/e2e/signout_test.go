package e2e

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc/oidctest"
)

// vaultApp has a session of its own, in cookies for all of it and for one
// folder, live connections, and answers that take a while.
func vaultApp(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") != "":
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
			_ = rw.Flush()
			_, _ = io.Copy(conn, rw)
		case r.URL.Path == "/login":
			http.SetCookie(w, &http.Cookie{Name: "APPSESSION", Value: "a", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "secret", Value: "b", Path: "/vault/one"})
			http.SetCookie(w, &http.Cookie{Name: "named", Value: "c", Path: "/", Domain: strings.Split(r.Host, ":")[0]})
		case r.URL.Path == "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		case r.URL.Path == "/slow":
			select {
			case <-time.After(20 * time.Second):
			case <-r.Context().Done():
			}
		default:
			fmt.Fprintf(w, "cookies=%q", r.Header.Get("Cookie"))
		}
	}))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return strings.TrimPrefix(srv.URL, "http://")
}

func newSignOutEnv(t *testing.T) *ssoEnv {
	s := newSSOEnv(t, true)
	target := vaultApp(t)
	for _, n := range []string{"vault", "wiki"} {
		s.cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: n, Hostname: n + ".acme.test", Site: "home", Target: target}, nil, 201)
	}
	s.cp.enrollConnector("acme", "home", "c1", s.cp.edge)
	b := s.browser(t)
	eventually(t, "the app opens", func() bool { r, _ := fetch(t, b, s.app("vault.acme.test")+"/"); return r.StatusCode == 200 })
	return s
}

func (s *ssoEnv) browser(t *testing.T) *http.Client {
	return ssoBrowser(t, s.cp, s.idp, s.cp.edge.Addrs().HTTPS, true)
}

func (s *ssoEnv) signOut(t *testing.T, email string) {
	t.Helper()
	var users []api.User
	s.cp.mustCall("GET", "/v1/orgs/acme/users", nil, &users, 200)
	for _, u := range users {
		if u.Email == email {
			s.cp.mustCall("DELETE", "/v1/orgs/acme/users/"+u.ID+"/sessions", nil, nil, 204)
			v := s.cp.edge.ConfigVersion()
			eventually(t, "the edge knows", func() bool {
				cfg, err := s.cp.srv.EdgeConfig(t.Context())
				return err == nil && s.cp.edge.ConfigVersion() >= max(v, cfg.Version)
			})
			return
		}
	}
	t.Fatalf("no user %s in %+v", email, users)
}

func (s *ssoEnv) opens(t *testing.T, b *http.Client, u string) string {
	t.Helper()
	r, body := fetch(t, b, u)
	if r.StatusCode != 200 {
		t.Fatalf("%s: %d %s", u, r.StatusCode, body)
	}
	return body
}

// live opens a WebSocket-like connection with a browser's cookies. The
// function it returns reports whether the connection still works.
func (s *ssoEnv) live(t *testing.T, b *http.Client, host string) func() bool {
	t.Helper()
	conn, err := tls.Dial("tcp", s.cp.edge.Addrs().HTTPS, &tls.Config{RootCAs: s.cp.srv.CAPool(), ServerName: host, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	u, _ := url.Parse(s.app(host))
	req, _ := http.NewRequest("GET", s.app(host)+"/live", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	for _, c := range b.Jar.Cookies(u) {
		req.AddCookie(c)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	return func() bool {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err := io.WriteString(conn, "ping\n")
		if err != nil {
			return false
		}
		l, err := br.ReadString('\n')
		return err == nil && l == "ping\n"
	}
}

// Whoever was signed out everywhere signs in at the identity provider again,
// in each browser, although the provider still knows them.
func TestSignOutEverywhereNeedsANewSignIn(t *testing.T) {
	s := newSignOutEnv(t)
	vault, wiki := s.app("vault.acme.test"), s.app("wiki.acme.test")
	one, two := s.browser(t), s.browser(t)
	s.opens(t, one, vault+"/")
	s.opens(t, one, wiki+"/")
	s.opens(t, two, vault+"/")
	if n := s.idp.SignIns(); n != 0 {
		t.Fatalf("%d sign-ins at the provider before", n)
	}
	s.signOut(t, "alice@acme.test")

	// The first app asks, and the others go by that.
	for i, u := range []string{vault + "/", wiki + "/", vault + "/again"} {
		s.opens(t, one, u)
		if n := s.idp.SignIns(); n != 1 {
			t.Fatalf("after visit %d in the first browser: %d sign-ins, want 1", i+1, n)
		}
	}
	s.opens(t, two, vault+"/")
	if n := s.idp.SignIns(); n != 2 {
		t.Fatalf("the second browser got in without a sign-in (%d)", n)
	}
	// A browser without any cookie of ours, but known to the provider.
	three := s.browser(t)
	s.opens(t, three, vault+"/")
	if n := s.idp.SignIns(); n != 3 {
		t.Fatalf("a new browser got in without a sign-in (%d)", n)
	}
	// From then on, signing in is as easy as before.
	s.opens(t, three, vault+"/.st/auth/logout")
	s.opens(t, three, vault+"/")
	if n := s.idp.SignIns(); n != 3 {
		t.Fatalf("asked again without a reason (%d)", n)
	}
	// The next time counts again, also right after.
	s.signOut(t, "alice@acme.test")
	s.signOut(t, "alice@acme.test")
	s.opens(t, three, vault+"/")
	if n := s.idp.SignIns(); n != 4 {
		t.Fatalf("after signing out once more: %d sign-ins, want 4", n)
	}
	// Nobody else notices.
	s.idp.SetUser(oidctest.User{Subject: "u-2", Email: "bob@acme.test", EmailVerified: true})
	s.opens(t, s.browser(t), vault+"/")
	if n := s.idp.SignIns(); n != 4 {
		t.Fatalf("someone else had to sign in again (%d)", n)
	}
}

// Providers that say when someone signed in are held to it.
func TestSignInAgainIsChecked(t *testing.T) {
	s := newSignOutEnv(t)
	vault := s.app("vault.acme.test")
	b := s.browser(t)
	s.opens(t, b, vault+"/")
	s.signOut(t, "alice@acme.test")
	s.idp.Behave(true, true)
	s.idp.SignedInAt(time.Now().Add(-time.Hour))
	if r, body := fetch(t, b, vault+"/"); r.StatusCode != 401 || !strings.Contains(body, "did not ask you to sign in again") {
		t.Fatalf("a provider that did not ask: %d %s", r.StatusCode, body)
	}
	s.idp.Behave(true, false)
	s.opens(t, b, vault+"/")
	if n := s.idp.SignIns(); n != 1 {
		t.Fatalf("%d sign-ins, want 1", n)
	}
}

// What is open closes at once, in every tab, and only for that person.
func TestSignOutEverywhereCutsWhatIsOpen(t *testing.T) {
	s := newSignOutEnv(t)
	vault := s.app("vault.acme.test")
	alice, bob := s.browser(t), s.browser(t)
	s.opens(t, alice, vault+"/")
	s.idp.SetUser(oidctest.User{Subject: "u-2", Email: "bob@acme.test", EmailVerified: true})
	s.opens(t, bob, vault+"/")
	first, second, other := s.live(t, alice, "vault.acme.test"), s.live(t, alice, "vault.acme.test"), s.live(t, bob, "vault.acme.test")
	events, err := alice.Get(vault + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer events.Body.Close()
	type answer struct {
		code int
		body string
	}
	slow := make(chan answer, 1)
	go func() {
		r, err := alice.Get(vault + "/slow")
		if err != nil {
			slow <- answer{0, err.Error()}
			return
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		slow <- answer{r.StatusCode, string(b)}
	}()
	time.Sleep(300 * time.Millisecond)
	if !first() || !second() || !other() {
		t.Fatal("the connections do not work")
	}
	start := time.Now()
	s.signOut(t, "alice@acme.test")
	eventually(t, "both connections to close", func() bool { return !first() && !second() })
	_, _ = io.Copy(io.Discard, events.Body)
	if a := <-slow; a.code != 401 || !strings.Contains(a.body, "signed out") {
		t.Errorf("the request under way: %d %q", a.code, a.body)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s", d)
	}
	if !other() {
		t.Error("someone else's connection closed too")
	}
}

// The app's own session goes with it, on every hostname.
func TestSignOutEverywhereForgetsTheApp(t *testing.T) {
	s := newSignOutEnv(t)
	vault, wiki := s.app("vault.acme.test"), s.app("wiki.acme.test")
	b := s.browser(t)
	for _, u := range []string{vault, wiki} {
		s.opens(t, b, u+"/login")
		if got := s.opens(t, b, u+"/vault/one/x"); strings.Count(got, "=") != 4 {
			t.Fatalf("before: %s", got)
		}
	}
	s.signOut(t, "alice@acme.test")
	raw := *b
	raw.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r, _ := fetch(t, &raw, vault+"/vault/one/x")
	if got := r.Header.Get("Clear-Site-Data"); r.StatusCode != 302 || got != `"cache", "storage"` {
		t.Fatalf("%d, Clear-Site-Data %q", r.StatusCode, got)
	}
	for _, u := range []string{vault, wiki} {
		if got := s.opens(t, b, u+"/vault/one/x"); got != `cookies=""` {
			t.Errorf("the app at %s still knows them: %s", u, got)
		}
	}

	// Also when the session has expired since, so that the browser no longer
	// says who it was.
	s.opens(t, b, vault+"/login")
	s.signOut(t, "alice@acme.test")
	u, _ := url.Parse(vault)
	b.Jar.SetCookies(u, []*http.Cookie{{Name: "__Host-st_session", Path: "/", MaxAge: -1, Secure: true}})
	if got := s.opens(t, b, vault+"/"); got != `cookies=""` {
		t.Errorf("after the session expired: %s", got)
	}
}

// An admin of the organization is signed out of the console too, and staff
// who happen to use the same provider are not.
func TestSignOutEverywhereIncludesTheConsole(t *testing.T) {
	s := newSignOutEnv(t)
	addr := s.cp.edge.Addrs().HTTPS
	alice := oidctest.User{Subject: "u-1", Email: "alice@acme.test", EmailVerified: true}
	sam := oidctest.User{Subject: "s-1", Email: "sam@msp.test", EmailVerified: true}
	s.cp.mustCall("PUT", "/v1/provider/identity-provider", s.provider(), nil, 200)
	s.cp.mustCall("POST", "/v1/admins", api.Admin{Email: sam.Email, Role: "admin"}, nil, 201)
	s.cp.mustCall("POST", "/v1/orgs/acme/admins", api.Admin{Email: alice.Email, Role: "admin"}, nil, 201)
	staff, _, _ := consoleLogin(t, s, addr, sam, "")
	admin, _, _ := consoleLogin(t, s, addr, alice, "acme")
	admin.whoami()
	s.signOut(t, alice.Email)
	if c, _ := admin.call("GET", "/v1/me", nil, true); c != 401 {
		t.Fatalf("the console after signing out: %d", c)
	}
	staff.whoami()
	consoleSignIn(t, s, addr, alice, "acme")
	if n := s.idp.SignIns(); n != 1 {
		t.Fatalf("%d sign-ins at the provider, want 1", n)
	}
}

// A new PIN closes what was opened with the old one.
func TestNewPINCutsWhatIsOpen(t *testing.T) {
	s := newSignOutEnv(t)
	res := api.Resource{Name: "vault", Hostname: "vault.acme.test", Site: "home", Target: ""}
	var list []api.Resource
	s.cp.mustCall("GET", "/v1/orgs/acme/resources", nil, &list, 200)
	for _, r := range list {
		if r.Name == res.Name {
			res = r
		}
	}
	res.PIN = "48213907"
	s.cp.mustCall("PUT", "/v1/orgs/acme/resources/vault", res, nil, 200)
	b := s.browser(t)
	eventually(t, "in with the PIN", func() bool {
		r, err := b.PostForm(s.authURL+"/auth/pin?rd="+url.QueryEscape(s.app("vault.acme.test")+"/"), url.Values{"pin": {res.PIN}})
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			return false
		}
		r, _ = fetch(t, b, s.app("vault.acme.test")+"/")
		return r.StatusCode == 200
	})
	open := s.live(t, b, "vault.acme.test")
	if !open() {
		t.Fatal("the connection does not work")
	}
	res.PIN = "73920184"
	s.cp.mustCall("PUT", "/v1/orgs/acme/resources/vault", res, nil, 200)
	eventually(t, "the connection to close", func() bool { return !open() })
}
