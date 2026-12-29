// Package oidctest is a fake OpenID provider for tests. Its authorize
// endpoint logs in the configured user at once, without a login page.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/THeuker/securetunnel/internal/oidc"
)

// User is who the provider logs in.
type User struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
	Methods       []string // the amr claim; none leaves it out
}

// IdP is a running fake provider.
type IdP struct {
	Server       *httptest.Server
	Issuer       string
	ClientID     string
	ClientSecret string

	key *rsa.PrivateKey
	mu  sync.Mutex
	// User is logged in by the next authorize request.
	user      User
	codes     map[string]grant
	logins    int
	again     int       // logins that had to ask for a password
	since     time.Time // when the user signed in here: the provider's own session
	authTime  bool      // say so in ID tokens
	deaf      bool      // ignore prompt=login
	redirects []string  // registered redirect URIs; none accepts any
}

type grant struct {
	nonce, challenge, redirect string
	user                       User
	since                      time.Time
}

// New starts a provider on loopback TLS. Its certificate is trusted by
// Server.Client().
func New() *IdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	p := &IdP{ClientID: "securetunnel", ClientSecret: "s3cret/+&=", key: key, codes: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /keys", p.jwks)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	p.Server = httptest.NewTLSServer(mux)
	p.Issuer, p.since = p.Server.URL, time.Now()
	p.user = User{Subject: "u-1", Email: "alice@acme.test", EmailVerified: true, Name: "Alice", Groups: []string{"staff"}}
	return p
}

func (p *IdP) Close() { p.Server.Close() }

// SetUser changes who the next login is.
func (p *IdP) SetUser(u User) {
	p.mu.Lock()
	p.user = u
	p.mu.Unlock()
}

// RequireRedirect makes authorize refuse any redirect URI but these.
func (p *IdP) RequireRedirect(u ...string) {
	p.mu.Lock()
	p.redirects = u
	p.mu.Unlock()
}

// Logins counts completed authorize requests.
func (p *IdP) Logins() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.logins
}

// SignIns counts the authorize requests for which the user had to enter their
// password. The others went by the session they have at the provider.
func (p *IdP) SignIns() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.again
}

// Behave sets whether ID tokens say when the user signed in, and whether the
// provider ignores a request to have them do it again.
func (p *IdP) Behave(authTime, deaf bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.authTime, p.deaf = authTime, deaf
}

// SignedInAt changes when the user signed in at the provider.
func (p *IdP) SignedInAt(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.since = t
}

func (p *IdP) discovery(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(oidc.Discovery{
		Issuer: p.Issuer, AuthorizationEndpoint: p.Issuer + "/authorize",
		TokenEndpoint: p.Issuer + "/token", JWKSURI: p.Issuer + "/keys",
	})
}

func (p *IdP) jwks(w http.ResponseWriter, _ *http.Request) {
	e := big.NewInt(int64(p.key.E)).Bytes()
	_ = json.NewEncoder(w).Encode(oidc.JWKS{Keys: []oidc.JWK{{
		Kty: "RSA", Kid: "k1", Use: "sig", Alg: "RS256",
		N: base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()), E: base64.RawURLEncoding.EncodeToString(e),
	}}})
}

func (p *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case q.Get("client_id") != p.ClientID, q.Get("response_type") != "code",
		q.Get("code_challenge_method") != "S256", q.Get("code_challenge") == "",
		!strings.Contains(" "+q.Get("scope")+" ", " openid "):
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	case len(p.redirects) > 0 && !slices.Contains(p.redirects, q.Get("redirect_uri")):
		http.Error(w, "redirect_uri not registered", http.StatusBadRequest)
		return
	}
	if q.Get("prompt") == "login" && !p.deaf {
		p.again++
		p.since = time.Now()
	}
	code := oidc.RandomString(16)
	p.codes[code] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), user: p.user, since: p.since}
	p.logins++
	u, _ := url.Parse(q.Get("redirect_uri"))
	v := u.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *IdP) token(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	if !ok || id != p.ClientID || secret != p.ClientSecret {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
		return
	}
	_ = r.ParseForm()
	p.mu.Lock()
	g, found := p.codes[r.Form.Get("code")]
	delete(p.codes, r.Form.Get("code"))
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if !found || g.redirect != r.Form.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": p.Issuer, "aud": p.ClientID, "sub": g.user.Subject, "iat": now, "exp": now + 300,
		"nonce": g.nonce, "email": g.user.Email, "email_verified": g.user.EmailVerified,
		"name": g.user.Name, "groups": g.user.Groups,
	}
	if len(g.user.Methods) > 0 {
		claims["amr"] = g.user.Methods
	}
	p.mu.Lock()
	if p.authTime {
		claims["auth_time"] = g.since.Unix()
	}
	p.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]string{"id_token": p.Sign(claims), "token_type": "Bearer", "access_token": "unused"})
}

// Sign makes an RS256 token with the provider's key, for tests that forge
// or tweak tokens.
func (p *IdP) Sign(claims any) string {
	h, _ := json.Marshal(oidc.Header{Alg: "RS256", Kid: "k1", Typ: "JWT"})
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}
