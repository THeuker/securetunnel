package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config is one identity provider registration.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string // openid is always added
	// GroupsClaim names the ID token claim holding group names.
	GroupsClaim string
}

// Discovery is the part of the provider metadata we use.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint,omitempty"`
}

// Provider is a discovered identity provider with a key cache.
type Provider struct {
	cfg    Config
	disc   Discovery
	client *http.Client

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	unnamed   []crypto.PublicKey // keys without kid
	fetchedAt time.Time
}

// Discover fetches the provider metadata. The issuer it reports must be the
// one configured, exactly.
func Discover(ctx context.Context, client *http.Client, cfg Config) (*Provider, error) {
	if !strings.HasPrefix(cfg.Issuer, "https://") {
		return nil, errors.New("oidc: issuer must be an https:// URL")
	}
	u := strings.TrimRight(cfg.Issuer, "/") + "/.well-known/openid-configuration"
	var d Discovery
	if err := getJSON(ctx, client, u, &d); err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	if d.Issuer != cfg.Issuer {
		return nil, fmt.Errorf("oidc discovery: issuer %q does not match configured %q", d.Issuer, cfg.Issuer)
	}
	for _, e := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.JWKSURI} {
		if !strings.HasPrefix(e, "https://") {
			return nil, fmt.Errorf("oidc discovery: endpoint %q is not https", e)
		}
	}
	return &Provider{cfg: cfg, disc: d, client: client}, nil
}

// Discovery returns the provider metadata.
func (p *Provider) Discovery() Discovery { return p.disc }

// NewPKCE returns a code verifier and its S256 challenge.
func NewPKCE() (verifier, challenge string) {
	verifier = RandomString(32)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, b64.EncodeToString(sum[:])
}

// RandomString returns n random bytes, base64url encoded.
func RandomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

const google = "https://accounts.google.com"

// Ask is what a sign-in needs from the provider.
type Ask struct {
	Again   bool // not to go by a session it has, but to have the user sign in
	Methods bool // to say how the user signed in
}

// AuthCodeURL is where to send the browser to log in.
func (p *Provider) AuthCodeURL(redirectURI, state, nonce, challenge string, ask Ask) string {
	scopes := []string{"openid"}
	for _, s := range p.cfg.Scopes {
		if s != "openid" && !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	v := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if ask.Methods && p.cfg.Issuer == google {
		// Others send the amr claim, or not, as set up there. Google wants
		// to be asked, too.
		v.Set("claims", `{"id_token":{"amr":{"essential":true}}}`)
	}
	if ask.Again {
		v.Set("prompt", "login")
		if p.cfg.Issuer == google {
			// Google has no "login". This at least stops at its page.
			v.Set("prompt", "select_account")
		}
	}
	sep := "?"
	if strings.Contains(p.disc.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return p.disc.AuthorizationEndpoint + sep + v.Encode()
}

// Exchange trades an authorization code for an ID token and verifies it.
func (p *Provider) Exchange(ctx context.Context, code, redirectURI, verifier, nonce string) (*Claims, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// client_secret_basic, with the form encoding RFC 6749 asks for.
	req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var tr struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &tr)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc token: %d %s %s", resp.StatusCode, tr.Error, tr.Desc)
	}
	if tr.IDToken == "" {
		return nil, errors.New("oidc token: no id_token in response")
	}
	return p.VerifyIDToken(ctx, tr.IDToken, nonce)
}

// Claims are the ID token claims SecureTunnel uses.
type Claims struct {
	Subject string
	Email   string // empty if the provider says it is not verified
	Name    string
	Groups  []string
	Expiry  time.Time
	// AuthTime is when the user signed in at the provider, zero if it does
	// not say.
	AuthTime time.Time
	// Methods are how the user signed in: the amr claim (RFC 8176), empty
	// if the provider does not say.
	Methods []string
}

// MFA is whether the provider says the user signed in with more than one
// factor. Only its own word for that counts: which methods add up to two
// factors is not ours to guess.
func (c *Claims) MFA() bool {
	return slices.Contains(c.Methods, "mfa") || slices.Contains(c.Methods, "multipleauthn")
}

const skew = 2 * time.Minute

// VerifyIDToken checks an ID token's signature, issuer, audience, expiry
// and nonce.
func (p *Provider) VerifyIDToken(ctx context.Context, raw, nonce string) (*Claims, error) {
	h, payload, input, sig, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	key, err := p.key(ctx, h.Kid, h.Alg)
	if err != nil {
		return nil, err
	}
	if err := VerifySignature(h.Alg, key, input, sig); err != nil {
		return nil, err
	}
	var c map[string]any
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("id token: %w", err)
	}
	if iss, _ := c["iss"].(string); iss != p.cfg.Issuer {
		return nil, fmt.Errorf("id token: issuer %q", iss)
	}
	aud := stringList(c["aud"])
	if !slices.Contains(aud, p.cfg.ClientID) {
		return nil, errors.New("id token: not issued for this client")
	}
	if len(aud) > 1 {
		if azp, _ := c["azp"].(string); azp != p.cfg.ClientID {
			return nil, errors.New("id token: azp does not name this client")
		}
	}
	now := time.Now()
	exp, ok := numericDate(c["exp"])
	if !ok || now.After(exp.Add(skew)) {
		return nil, errors.New("id token: expired")
	}
	if iat, ok := numericDate(c["iat"]); ok && iat.After(now.Add(skew)) {
		return nil, errors.New("id token: issued in the future")
	}
	if n, _ := c["nonce"].(string); nonce == "" || n != nonce {
		return nil, errors.New("id token: nonce mismatch")
	}
	sub, _ := c["sub"].(string)
	if sub == "" {
		return nil, errors.New("id token: no subject")
	}
	out := &Claims{Subject: sub, Expiry: exp}
	out.AuthTime, _ = numericDate(c["auth_time"])
	out.Methods = stringList(c["amr"])
	out.Email, _ = c["email"].(string)
	if v, ok := c["email_verified"].(bool); ok && !v {
		out.Email = ""
	}
	out.Email = strings.ToLower(out.Email)
	out.Name, _ = c["name"].(string)
	gc := p.cfg.GroupsClaim
	if gc == "" {
		gc = "groups"
	}
	out.Groups = stringList(c[gc])
	return out, nil
}

// key finds the verification key, refetching the JWKS (at most every 30
// seconds) when the kid is unknown, so provider key rotation works.
func (p *Provider) key(ctx context.Context, kid, alg string) (crypto.PublicKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	find := func() crypto.PublicKey {
		if kid != "" {
			return p.keys[kid]
		}
		if len(p.unnamed)+len(p.keys) == 1 {
			for _, k := range p.keys {
				return k
			}
			return p.unnamed[0]
		}
		return nil
	}
	if k := find(); k != nil {
		return k, nil
	}
	if time.Since(p.fetchedAt) < 30*time.Second {
		return nil, fmt.Errorf("id token: unknown key %q", kid)
	}
	var set JWKS
	if err := getJSON(ctx, p.client, p.disc.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	p.fetchedAt = time.Now()
	p.keys, p.unnamed = map[string]crypto.PublicKey{}, nil
	for _, j := range set.Keys {
		if j.Use != "" && j.Use != "sig" {
			continue
		}
		k, err := j.PublicKey()
		if err != nil {
			continue
		}
		if j.Kid == "" {
			p.unnamed = append(p.unnamed, k)
		} else {
			p.keys[j.Kid] = k
		}
	}
	if k := find(); k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("id token: unknown key %q", kid)
}

func getJSON(ctx context.Context, c *http.Client, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func numericDate(v any) (time.Time, bool) {
	f, ok := v.(float64)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}
