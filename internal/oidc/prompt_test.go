package oidc

import (
	"net/url"
	"testing"
)

// Google knows no prompt=login, and would refuse the whole request.
func TestSignInAgainPrompt(t *testing.T) {
	for issuer, want := range map[string]string{"https://login.example.com": "login", "https://accounts.google.com": "select_account"} {
		p := &Provider{cfg: Config{Issuer: issuer}, disc: Discovery{AuthorizationEndpoint: issuer + "/auth"}}
		for again, want := range map[bool]string{true: want, false: ""} {
			u, err := url.Parse(p.AuthCodeURL("https://x.test/cb", "s", "n", "c", again))
			if err != nil || u.Query().Get("prompt") != want {
				t.Errorf("%s, again %v: %s", issuer, again, u)
			}
		}
	}
}
