package controlplane

import (
	"context"
	"net/http"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
)

// "Sign out everywhere" ends every session here, but the identity provider
// has one of its own, in each browser, that would let the user back in
// without a question. So after it, a sign-in only counts if the provider was
// told to ask for it again. That is per browser: one that did so has a cookie
// that says when, because not every provider says when someone signed in.

const (
	againCookieLife = 400 * 24 * time.Hour // the longest browsers allow
	againSkew       = 2 * time.Minute      // between the provider's clock and ours
)

func againCookie(org string) string { return "__Host-st_again_" + org }

type signInVerdict int

const (
	signInCounts signInVerdict = iota
	signInAgain                // send them back to sign in again
	signInStale                // they were sent, and the provider did not ask
)

// judgeSignIn says whether a sign-in counts. asked is when the provider was
// told to ask for it, or zero.
func (s *Server) judgeSignIn(ctx context.Context, r *http.Request, org api.Organization, c *oidc.Claims, asked time.Time) (signInVerdict, error) {
	id, out, err := s.store.SignedOutAt(ctx, org.ID, c.Subject)
	if err != nil || out.IsZero() {
		return signInCounts, err
	}
	switch {
	case !asked.IsZero() && !asked.Before(out):
		if !c.AuthTime.IsZero() && c.AuthTime.Add(againSkew).Before(asked) {
			return signInStale, nil
		}
		return signInCounts, nil
	case c.AuthTime.After(out.Add(againSkew)):
		return signInCounts, nil
	}
	if ck, err := r.Cookie(againCookie(org.Slug)); err == nil {
		p, err := api.VerifySession(s.SigningPublicKey(), ck.Value)
		if err == nil && p.Kind == api.SessionAgain && p.Org == org.Slug && p.User == id && time.UnixMilli(p.At).After(out) {
			return signInCounts, nil
		}
	}
	return signInAgain, nil
}

// setAgain remembers in the browser that its user signed in again.
func (s *Server) setAgain(w http.ResponseWriter, org api.Organization, userID string, asked time.Time) {
	tok := api.SignSession(s.signKey, api.SessionClaims{Kind: api.SessionAgain, Org: org.Slug, User: userID, At: asked.UnixMilli(), Expires: time.Now().Add(againCookieLife).Unix()})
	http.SetCookie(w, &http.Cookie{Name: againCookie(org.Slug), Value: tok, Path: "/", MaxAge: int(againCookieLife / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

const staleSignIn = "You were signed out, and your identity provider did not ask you to sign in again. Sign out there first, and then try again."
