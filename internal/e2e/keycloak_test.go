package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/pki"
)

// TestKeycloak signs in through a real Keycloak in Docker, using its own
// login form, discovery document, RS256 keys and group mapper. It runs only
// when ST_KEYCLOAK_IMAGE names a Keycloak image, for example
//
//	ST_KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:26.7.4-0 go test ./internal/e2e -run Keycloak -v
func TestKeycloak(t *testing.T) {
	image := os.Getenv("ST_KEYCLOAK_IMAGE")
	if image == "" {
		t.Skip("set ST_KEYCLOAK_IMAGE to run against a real Keycloak")
	}
	kc := startKeycloak(t, image)

	port := freePort(t)
	authURL := fmt.Sprintf("https://auth.test:%d", port)
	cp := newCPWith(t, true, &ssoOpts{edgePort: port, idpClient: kc.client})
	cp.mustCall("POST", "/v1/orgs", api.Organization{Slug: "acme"}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/sites", api.Site{Name: "home"}, nil, 201)

	secret := oidc.RandomString(24)
	kc.setupRealm(t, "acme", secret, authURL+"/auth/callback")
	alicePW, bobPW := oidc.RandomString(16), oidc.RandomString(16)
	kc.addUser(t, "acme", "alice", "alice@acme.test", true, alicePW, "staff")
	kc.addUser(t, "acme", "bob", "bob@acme.test", false, bobPW)

	// Saving the provider runs discovery against Keycloak.
	cp.mustCall("PUT", "/v1/orgs/acme/identity-provider", api.IdentityProvider{
		Issuer: kc.url + "/realms/acme", ClientID: "securetunnel", ClientSecret: secret,
	}, nil, 200)

	rec, target := newRecorder(t)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "app", Hostname: "app.acme.test", Site: "home", Target: target}, nil, 201)
	cp.mustCall("POST", "/v1/orgs/acme/resources", api.Resource{Name: "staff", Hostname: "staff.acme.test", Site: "home", Target: target, AllowGroups: []string{"staff"}}, nil, 201)
	cp.enrollConnector("acme", "home", "c1", cp.edge)
	app := func(host string) string { return fmt.Sprintf("https://%s:%d/", host, port) }

	t.Run("wrong password stays at Keycloak", func(t *testing.T) {
		b := kc.browser(cp, cp.edge.Addrs().HTTPS)
		eventually(t, "route pushed", func() bool {
			resp, err := b.Get(app("app.acme.test"))
			if err != nil {
				return false
			}
			resp.Body.Close()
			return strings.HasPrefix(resp.Request.URL.String(), kc.url)
		})
		resp, body := kc.login(t, b, app("app.acme.test"), "alice", "wrong")
		if !strings.HasPrefix(resp.Request.URL.String(), kc.url) || rec.header() != nil {
			t.Fatalf("ended at %s: %d %.200s", resp.Request.URL, resp.StatusCode, body)
		}
	})

	t.Run("sign in with groups and verified email", func(t *testing.T) {
		b := kc.browser(cp, cp.edge.Addrs().HTTPS)
		resp, body := kc.login(t, b, app("staff.acme.test"), "alice", alicePW)
		if resp.StatusCode != 200 || !strings.HasPrefix(body, "app staff.acme.test") {
			t.Fatalf("after sign-in: %s %d %.300s", resp.Request.URL, resp.StatusCode, body)
		}
		claims := verifyIdentity(t, b, authURL, "acme", rec.header().Get("X-St-Identity"), "staff.acme.test")
		groups, _ := claims["groups"].([]any)
		if claims["email"] != "alice@acme.test" || claims["name"] != "Alice Test" || len(groups) != 1 || groups[0] != "staff" {
			t.Fatalf("identity claims from Keycloak: %v", claims)
		}
		// Single sign-on: the second app needs no Keycloak round trip.
		r2, err := b.Get(app("app.acme.test"))
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		for r := r2.Request; r != nil; r = redirectedFrom(r) {
			if strings.HasPrefix(r.URL.String(), kc.url) {
				t.Fatal("second app went back to Keycloak")
			}
		}
		if r2.StatusCode != 200 {
			t.Fatalf("second app: %d", r2.StatusCode)
		}
	})

	t.Run("unverified email is dropped and group rules deny", func(t *testing.T) {
		b := kc.browser(cp, cp.edge.Addrs().HTTPS)
		resp, body := kc.login(t, b, app("app.acme.test"), "bob", bobPW)
		if resp.StatusCode != 200 {
			t.Fatalf("bob on app: %d %.300s", resp.StatusCode, body)
		}
		claims := verifyIdentity(t, b, authURL, "acme", rec.header().Get("X-St-Identity"), "app.acme.test")
		if e, ok := claims["email"]; ok && e != "" {
			t.Fatalf("unverified email passed through: %v", claims)
		}
		r, err := b.Get(app("staff.acme.test"))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 403 {
			t.Fatalf("bob on staff app: %d", r.StatusCode)
		}
	})
}

func redirectedFrom(r *http.Request) *http.Request {
	if r.Response == nil {
		return nil
	}
	return r.Response.Request
}

type keycloak struct {
	url    string // https://localhost:port
	ca     *x509.Certificate
	client *http.Client
	admin  string // bootstrap admin password
}

func startKeycloak(t *testing.T, image string) *keycloak {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	ca, err := pki.NewCA("st keycloak test CA")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueServer([]string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)

	port := freePort(t)
	kc := &keycloak{
		url:    fmt.Sprintf("https://localhost:%d", port),
		ca:     ca.Cert,
		client: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
		admin:  oidc.RandomString(20),
	}
	name := "st-keycloak-test-" + strings.ToLower(oidc.RandomString(6))
	cmd := exec.Command("docker", "run", "-d", "--rm", "--name", name,
		"-p", fmt.Sprintf("127.0.0.1:%d:8443", port),
		"-v", dir+":/certs:ro",
		"-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD="+kc.admin,
		image, "start-dev",
		"--https-certificate-file=/certs/tls.crt", "--https-certificate-key-file=/certs/tls.key",
		"--hostname="+kc.url, "--http-enabled=false")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", name).CombinedOutput()
			t.Logf("keycloak logs:\n%s", out)
		}
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})
	deadline := time.Now().Add(3 * time.Minute)
	for {
		resp, err := kc.client.Get(kc.url + "/realms/master/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("keycloak did not start: %v", err)
		}
		time.Sleep(time.Second)
	}
	return kc
}

func (kc *keycloak) adminCall(t *testing.T, method, path string, body any) {
	t.Helper()
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {kc.admin}}
	resp, err := kc.client.PostForm(kc.url+"/realms/master/protocol/openid-connect/token", form)
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	resp.Body.Close()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, kc.url+"/admin"+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err = kc.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		out, _ := io.ReadAll(resp.Body)
		t.Fatalf("keycloak %s %s: %d %s", method, path, resp.StatusCode, out)
	}
}

func (kc *keycloak) setupRealm(t *testing.T, realm, secret, redirect string) {
	kc.adminCall(t, "POST", "/realms", map[string]any{"realm": realm, "enabled": true})
	kc.adminCall(t, "POST", "/realms/"+realm+"/groups", map[string]any{"name": "staff"})
	kc.adminCall(t, "POST", "/realms/"+realm+"/clients", map[string]any{
		"clientId": "securetunnel", "secret": secret, "publicClient": false,
		"standardFlowEnabled": true, "directAccessGrantsEnabled": false,
		"redirectUris": []string{redirect},
		"attributes":   map[string]string{"pkce.code.challenge.method": "S256"},
		"protocolMappers": []map[string]any{{
			"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
			"config": map[string]string{"claim.name": "groups", "full.path": "false",
				"id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"},
		}},
	})
}

func (kc *keycloak) addUser(t *testing.T, realm, user, email string, verified bool, password string, groups ...string) {
	paths := []string{}
	for _, g := range groups {
		paths = append(paths, "/"+g)
	}
	kc.adminCall(t, "POST", "/realms/"+realm+"/users", map[string]any{
		"username": user, "email": email, "emailVerified": verified, "enabled": true,
		"firstName": strings.ToUpper(user[:1]) + user[1:], "lastName": "Test",
		"credentials": []map[string]any{{"type": "password", "value": password, "temporary": false}},
		"groups":      paths,
	})
}

// browser trusts the control plane's CA and the Keycloak test CA, and
// sends *.test to the edge.
func (kc *keycloak) browser(cp *cpEnv, edgeAddr string) *http.Client {
	pool := cp.srv.CAPool().Clone()
	pool.AddCert(kc.ca)
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if h, _, _ := net.SplitHostPort(addr); strings.HasSuffix(h, ".test") {
				addr = edgeAddr
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
}

var formAction = regexp.MustCompile(`(?s)<form[^>]*id="kc-form-login"[^>]*>`)
var actionAttr = regexp.MustCompile(`action="([^"]+)"`)

// login opens start, fills in Keycloak's login form and follows the
// redirects back.
func (kc *keycloak) login(t *testing.T, b *http.Client, start, user, password string) (*http.Response, string) {
	t.Helper()
	resp, err := b.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	form := formAction.Find(page)
	m := actionAttr.FindSubmatch(form)
	if m == nil {
		t.Fatalf("no Keycloak login form at %s (%d)", resp.Request.URL, resp.StatusCode)
	}
	resp, err = b.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {password}, "credentialId": {""}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}
