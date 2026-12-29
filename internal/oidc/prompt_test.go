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
			u, err := url.Parse(p.AuthCodeURL("https://x.test/cb", "s", "n", "c", Ask{Again: again}))
			if err != nil || u.Query().Get("prompt") != want {
				t.Errorf("%s, again %v: %s", issuer, again, u)
			}
		}
	}
}

// Google says how someone signed in only when asked; others may refuse what
// they do not know.
func TestAskForMethods(t *testing.T) {
	for issuer, want := range map[string]bool{"https://login.example.com": false, "https://accounts.google.com": true} {
		p := &Provider{cfg: Config{Issuer: issuer}, disc: Discovery{AuthorizationEndpoint: issuer + "/auth"}}
		for _, ask := range []bool{true, false} {
			u, _ := url.Parse(p.AuthCodeURL("https://x.test/cb", "s", "n", "c", Ask{Methods: ask}))
			if got := u.Query().Get("claims"); (got != "") != (want && ask) {
				t.Errorf("%s, ask %v: claims %q", issuer, ask, got)
			}
		}
	}
}

func TestMFA(t *testing.T) {
	for _, c := range []struct {
		methods []string
		want    bool
	}{
		{nil, false}, {[]string{"pwd"}, false}, {[]string{"pwd", "mfa"}, true}, {[]string{"fido", "mfa"}, true},
		{[]string{"multipleauthn"}, true}, {[]string{"pwd", "rsa"}, false}, {[]string{"MFA?"}, false},
	} {
		if got := (&Claims{Methods: c.methods}).MFA(); got != c.want {
			t.Errorf("%q: %v", c.methods, got)
		}
	}
}
