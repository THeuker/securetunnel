package controlplane

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/page"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/store"
)

// Guests are people without an account at the organization's identity
// provider. A resource lists them in allow_guests, and they prove who they
// are with a code sent to their email address:
//
//  1. /auth/start offers both ways in when the resource has guests.
//  2. POST /auth/email sends a code to an address on the list. For any other
//     address it says the same, so that nobody can find out who is on it.
//  3. POST /auth/email/code checks the code, in the browser that asked for
//     it, and starts a session. The page then goes back to /auth/start,
//     which finds that session.
//
// A code only shows that someone reads that mailbox. So it never stands in
// for an account: guests get into the resources that list them, not into
// those that let in the same address through the identity provider.
const (
	guestCookie  = "__Host-st_guest"
	guestCodeTTL = 10 * time.Minute
)

var guestEmail = regexp.MustCompile(`^[a-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// takesGuests says whether people can ask for a code for a resource.
func (s *Server) takesGuests(res api.Resource) bool {
	return len(res.AllowGuests) > 0 && s.cfg.SMTP != nil
}

func startURL(rd *url.URL, more url.Values) string {
	q := url.Values{"rd": {rd.String()}}
	for k, v := range more {
		q[k] = v
	}
	return "/auth/start?" + q.Encode()
}

// guestStart asks people whether they have an account.
func (s *Server) guestStart(w http.ResponseWriter, r *http.Request, org api.Organization, res api.Resource, rd *url.URL) {
	name := firstNonEmpty(org.Name, org.Slug)
	mail, pin := s.takesGuests(res), res.PINID != ""
	message, body, label := "Enter your email address, and you get a code to sign in with.", "", "Email address"
	switch {
	case mail && pin:
		message, label = "Enter the PIN, or get a code by email.", "No PIN? Get a code by email"
	case pin:
		message = "Enter the PIN to open it."
	}
	pinLabel := "PIN"
	if _, _, err := s.identityProvider(r.Context(), org.ID); err == nil {
		message = "Use your account at " + name + ", if you have one."
		body = `<p><a class="button" href="` + html.EscapeString(startURL(rd, url.Values{"with": {"account"}})) + `">Sign in with your account</a></p>`
		label, pinLabel = "No account there? Get a code by email", "No account there? Enter the PIN"
		if pin {
			label = "Or get a code by email"
		}
	}
	if pin {
		body += pinForm(rd, pinLabel, "Open")
	}
	if mail {
		body += `<form method="post" action="` + html.EscapeString("/auth/email?"+url.Values{"rd": {rd.String()}}.Encode()) + `">` +
			`<label for="email">` + label + `</label>` +
			`<input id="email" name="email" type="email" autocomplete="email" maxlength="254" required placeholder="you@example.com">` +
			`<button>Send the code</button></form>`
	}
	page.Form(w, http.StatusOK, "Sign in to "+res.Hostname, message, body)
}

// guestForm reads a form from the login host's own pages.
func (s *Server) guestForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if http.NewCrossOriginProtection().Check(r) != nil || r.ParseForm() != nil {
		page.Write(w, http.StatusBadRequest, "Bad request", "Open the application again to sign in.")
		return false
	}
	return true
}

func (s *Server) guestEmail(w http.ResponseWriter, r *http.Request) {
	if !s.guestForm(w, r) {
		return
	}
	ctx := r.Context()
	rd, res, ok := s.redirectTarget(ctx, w, r.URL.Query().Get("rd"))
	if !ok {
		return
	}
	org, err := s.store.GetOrg(ctx, res.Org)
	if err != nil || !s.takesGuests(res) {
		page.Write(w, http.StatusForbidden, page.NoAccess, res.Hostname+" does not send codes by email.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PostForm.Get("email")))
	if len(email) > 254 || !guestEmail.MatchString(email) {
		page.Form(w, http.StatusBadRequest, "That is not an email address", "Check it and try again.", startAgain(rd))
		return
	}
	code := ""
	if policy.GuestListed(res.AllowGuests, email) {
		if code, err = newGuestCode(); err != nil {
			page.Write(w, http.StatusInternalServerError, "Error", "Could not start sign-in.")
			return
		}
	}
	browser := oidc.RandomString(24)
	err = s.store.SaveGuestCode(ctx, browser, code, store.GuestLogin{OrgID: org.ID, Email: email, Redirect: rd.String()}, guestCodeTTL)
	if errors.Is(err, store.ErrTooManyCodes) {
		w.Header().Set("Retry-After", "3600")
		page.Write(w, http.StatusTooManyRequests, "Too many codes", "This address asked for too many codes. Use the newest one you got, or try again in an hour.")
		return
	}
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not start sign-in.")
		return
	}
	if code != "" {
		// Not waiting for the mail server: that takes time only for
		// addresses on the list.
		go s.sendGuestCode(org, res, email, code)
	}
	http.SetCookie(w, &http.Cookie{Name: guestCookie, Value: browser, Path: "/", MaxAge: int(guestCodeTTL / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	guestCodePage(w, http.StatusOK, "Check your email", "If "+email+" may open "+res.Hostname+", a code is on its way. It works for 10 minutes, in this browser.", rd)
}

func newGuestCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08d", n), nil
}

func (s *Server) sendGuestCode(org api.Organization, res api.Resource, email, code string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body := "Your code to sign in to " + res.Hostname + ":\n\n    " + code[:4] + " " + code[4:] + "\n\n" +
		"It works for 10 minutes, in the browser where you asked for it.\n\n" +
		"Give it to nobody, also not to someone who says they are from " + firstNonEmpty(org.Name, org.Slug) + ". If you did not ask for it, you can ignore this email.\n"
	if err := s.cfg.SMTP.Send(ctx, []string{email}, "Your code for "+res.Hostname, body); err != nil {
		s.log.Error("send a guest's sign-in code", "org", org.Slug, "err", err)
		s.audit(ctx, "guest:"+email, org.ID, "user.code.failed", res.Name, "the mail server did not take it: "+err.Error())
		return
	}
	s.audit(ctx, "guest:"+email, org.ID, "user.code.sent", res.Name, "")
}

func guestCodePage(w http.ResponseWriter, status int, title, message string, rd *url.URL) {
	page.Form(w, status, title, message,
		`<form method="post" action="/auth/email/code"><label for="code">Code</label>`+
			`<input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required autofocus placeholder="1234 5678">`+
			`<button>Sign in</button></form>`+startAgain(rd))
}

func startAgain(rd *url.URL) string {
	return `<p><a href="` + html.EscapeString(startURL(rd, nil)) + `">Start again</a></p>`
}

func (s *Server) guestCode(w http.ResponseWriter, r *http.Request) {
	if !s.guestForm(w, r) {
		return
	}
	ctx := r.Context()
	expired := func() {
		page.Write(w, http.StatusUnauthorized, "Code expired", "Codes work for 10 minutes and a few tries, in the browser where you asked for them. Open the application again to get a new one.")
	}
	bc, err := r.Cookie(guestCookie)
	if err != nil {
		expired()
		return
	}
	code := strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' {
			return c
		}
		return -1
	}, r.PostForm.Get("code"))
	g, err := s.store.TryGuestCode(ctx, bc.Value, code)
	switch {
	case errors.Is(err, store.ErrWrongCode):
		rd, err := url.Parse(g.Redirect)
		if err != nil {
			expired()
			return
		}
		s.audit(ctx, "guest:"+g.Email, g.OrgID, "user.login.failed", "", "wrong code")
		guestCodePage(w, http.StatusUnauthorized, "That code is not right", "Check the newest email and try again.", rd)
		return
	case errors.Is(err, store.ErrNotFound):
		expired()
		return
	case err != nil:
		page.Write(w, http.StatusInternalServerError, "Error", "Could not check the code.")
		return
	}
	rd, res, ok := s.redirectTarget(ctx, w, g.Redirect)
	if !ok {
		return
	}
	org, err := s.store.GetOrgByID(ctx, g.OrgID)
	if err != nil || res.Org != org.Slug || !policy.GuestListed(res.AllowGuests, g.Email) {
		page.Write(w, http.StatusForbidden, page.NoAccess, "You do not have access to "+res.Hostname+".")
		return
	}
	u, err := s.store.UpsertUser(ctx, org.ID, org.Slug, api.GuestSubject+g.Email, g.Email, "", nil)
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not record the sign-in.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: guestCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	s.guestIn(w, r, org, u, res, rd, "with a code by email")
}

// guestIn starts a guest's session and takes them back to where they were.
func (s *Server) guestIn(w http.ResponseWriter, r *http.Request, org api.Organization, u api.User, res api.Resource, rd *url.URL, how string) {
	ctx := r.Context()
	sid, exp, err := s.store.CreateSession(ctx, org.ID, u.ID, s.cfg.SessionLifetime, false)
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not start a session.")
		return
	}
	s.audit(ctx, "guest:"+userLabel(u), org.ID, "user.login", firstNonEmpty(u.Email, res.Name), how)
	s.setCentral(w, org, u, sid, exp)
	// Not a redirect: browsers apply form-action 'self' to every redirect
	// after a form, and the next ones go to the application's own host.
	next := startURL(rd, nil)
	w.Header().Set("Refresh", "0; url="+next)
	page.Form(w, http.StatusOK, "You are signed in", "Taking you to "+res.Hostname+".", `<p><a href="`+html.EscapeString(next)+`">Continue</a></p>`)
}
