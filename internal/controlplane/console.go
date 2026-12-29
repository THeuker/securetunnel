package controlplane

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/store"
)

// The console host (console_url) is where admins sign in. Edges serve it
// like the login host. It has:
//
//	/login[?org=<slug>]  sign in: provider staff with the provider's identity
//	                     provider, or with ?org= an organization's admins
//	                     with that organization's provider
//	/login/org?org=<slug> where the sign-in form goes; it continues to
//	                     /login?org=<slug> (see consoleOrgLogin)
//	/callback            the identity provider's redirect
//	/logout              end the session (POST)
//	/api/v1/...          the admin API, with the session cookie or a bearer token
//	/api/cli/token       trades a one-time code for a personal token, for
//	                     "st admin login"
//
// Admin accounts must exist before anyone signs in; the identity provider
// proves who someone is, the account says what they may do.

const (
	consoleLoginCookie = "st_console_login"
	cliCodeLifetime    = 60 * time.Second
)

var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func (s *Server) consoleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.consoleHome)
	s.setupRoutes(mux)
	mux.HandleFunc("GET /login", s.consoleLogin)
	mux.HandleFunc("GET /login/org", s.consoleOrgLogin)
	mux.HandleFunc("GET /callback", s.consoleCallback)
	mux.HandleFunc("POST /logout", s.consoleLogout)
	mux.HandleFunc("POST /api/cli/token", s.cliToken)
	mux.Handle("GET /assets/", consoleAssets())
	apiMux := http.NewServeMux()
	s.adminRoutes(apiMux)
	mux.Handle("/api/", http.StripPrefix("/api", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		apiMux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), consoleKey{}, true)))
	})))
}

func (s *Server) consoleCallbackURL() string { return s.cfg.ConsoleURL + "/callback" }

// consoleHome serves the web console. The sign-in panel is in the page
// itself, so it works without scripts; for a valid session it starts hidden
// and the app takes over.
func (s *Server) consoleHome(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), consoleKey{}, true)
	_, err := s.authenticate(r.WithContext(ctx))
	if err != nil && s.isEmpty(ctx) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	s.serveIndex(w, err == nil)
}

// serveIndex sends the app's page, with the sign-in panel hidden or not.
func (s *Server) serveIndex(w http.ResponseWriter, hideSignIn bool) {
	doc := consoleIndex
	if hideSignIn {
		doc = strings.Replace(doc, `<section id="signin"`, `<section id="signin" hidden`, 1)
	}
	nonce := oidc.RandomString(18)
	doc = strings.Replace(doc, nonceMarker, nonce, 1)
	consoleHeaders(w, nonce)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, doc)
}

func (s *Server) consoleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	l := store.ConsoleLogin{Nonce: oidc.RandomString(24)}
	if slug := q.Get("org"); slug != "" {
		org, err := s.store.GetOrg(ctx, slug)
		if err != nil {
			consolePage(w, http.StatusNotFound, "Unknown organization", "There is no organization by that name.")
			return
		}
		l.OrgID = org.ID
	}
	if p := q.Get("cli_port"); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1024 || port > 65535 || !challengePattern.MatchString(q.Get("cli_challenge")) || len(q.Get("cli_state")) < 16 || len(q.Get("cli_state")) > 128 {
			consolePage(w, http.StatusBadRequest, "Bad request", "The sign-in request from the command line is malformed.")
			return
		}
		l.CLIPort, l.CLIState, l.CLIChallenge = port, q.Get("cli_state"), q.Get("cli_challenge")
	}
	prov, err := s.provider(ctx, l.OrgID)
	if err != nil {
		s.log.Warn("console sign-in unavailable", "org", q.Get("org"), "err", err)
		consolePage(w, http.StatusServiceUnavailable, "Sign-in unavailable", "No identity provider is set up for this sign-in, or it cannot be reached.")
		return
	}
	s.startConsoleLogin(w, r, prov, l)
}

// startConsoleLogin remembers a sign-in and sends the browser to the
// identity provider.
func (s *Server) startConsoleLogin(w http.ResponseWriter, r *http.Request, prov *oidc.Provider, l store.ConsoleLogin) {
	ctx := r.Context()
	state, browser := oidc.RandomString(24), oidc.RandomString(24)
	verifier, challenge := oidc.NewPKCE()
	l.Verifier = verifier
	if err := s.store.SaveConsoleLogin(ctx, state, browser, l, stateLifetime); err != nil {
		consolePage(w, http.StatusInternalServerError, "Error", "Could not start sign-in.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: consoleLoginCookie, Value: browser, Path: "/callback", MaxAge: int(stateLifetime / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, prov.AuthCodeURL(s.consoleCallbackURL(), state, l.Nonce, challenge, oidc.Ask{Again: !l.Again.IsZero(), Methods: true}), http.StatusFound)
}

// consoleOrgLogin is where the sign-in page's organization form goes. The
// console's policy has form-action 'self', and browsers apply that to every
// redirect after a form too, so the form cannot lead straight to /login,
// which redirects to the identity provider on another host. This page
// continues with a refresh instead: a new navigation, not the form's, that
// works without scripts. The link is there if the refresh does not happen.
func (s *Server) consoleOrgLogin(w http.ResponseWriter, r *http.Request) {
	slug := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("org")))
	if !pki.ValidName(slug) {
		consolePage(w, http.StatusBadRequest, "Unknown organization", "There is no organization by that name.")
		return
	}
	next := html.EscapeString("/login?" + url.Values{"org": {slug}}.Encode())
	consoleHeaders(w, "")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">`+
		`<meta http-equiv="refresh" content="0; url=`+next+`"><title>Signing in - SecureTunnel</title>`+consoleStylesheet+
		`<main class="mx-auto max-w-md px-4 py-24 font-sans text-foreground"><p class="font-semibold tracking-tight">SecureTunnel</p>`+
		`<h1 class="mt-8 text-2xl font-semibold tracking-tight">Signing in</h1>`+
		`<p class="mt-3 text-muted-foreground">Taking you to your organization’s sign-in.</p>`+
		`<p class="mt-6"><a class="font-medium underline underline-offset-4" href="`+next+`">Continue</a></p></main></html>`)
}

func (s *Server) consoleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		if s.hasSetupSession(r) {
			s.log.Warn("setup sign-in refused by the identity provider", "error", e, "description", q.Get("error_description"))
			s.setupProblem(w, r, "refused")
			return
		}
		consolePage(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider reported: "+e+" "+q.Get("error_description"))
		return
	}
	bc, err := r.Cookie(consoleLoginCookie)
	if err != nil {
		consolePage(w, http.StatusBadRequest, "Sign-in expired", "Your sign-in took too long or started in another browser. Start again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: consoleLoginCookie, Path: "/callback", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	l, err := s.store.TakeConsoleLogin(ctx, q.Get("state"), bc.Value)
	if err != nil {
		consolePage(w, http.StatusBadRequest, "Sign-in expired", "Your sign-in took too long or started in another browser. Start again.")
		return
	}
	if l.Setup && !s.hasSetupSession(r) {
		s.setupProblem(w, r, "session")
		return
	}
	prov, err := s.provider(ctx, l.OrgID)
	if err != nil {
		if l.Setup {
			s.setupProblem(w, r, "unreachable")
			return
		}
		consolePage(w, http.StatusServiceUnavailable, "Sign-in unavailable", "The identity provider cannot be reached.")
		return
	}
	claims, err := prov.Exchange(ctx, q.Get("code"), s.consoleCallbackURL(), l.Verifier, l.Nonce)
	if err != nil {
		s.log.Warn("console sign-in rejected", "err", err)
		s.audit(ctx, "anonymous", l.OrgID, "admin.login.failed", "", err.Error())
		if l.Setup {
			s.setupProblem(w, r, "rejected")
			return
		}
		consolePage(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider's answer could not be verified.")
		return
	}
	if l.Setup {
		a, err := s.finishSetup(ctx, claims)
		if err != nil {
			s.log.Error("finish setup", "err", err)
			s.setupProblem(w, r, "failed")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: setupCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		s.audit(ctx, adminActor(a).Label, "", "admin.login", a.Email, a.Role)
		s.startAdminSession(w, r, a, howSignedIn(claims))
		return
	}
	if l.OrgID != "" {
		org, err := s.store.GetOrgByID(ctx, l.OrgID)
		if err != nil {
			consolePage(w, http.StatusNotFound, "Unknown organization", "This organization no longer exists.")
			return
		}
		verdict, err := s.judgeSignIn(ctx, r, org, claims, l.Again)
		switch {
		case err != nil:
			consolePage(w, http.StatusInternalServerError, "Error", "Could not check the sign-in.")
			return
		case verdict == signInAgain:
			l.Again, l.Nonce = time.Now(), oidc.RandomString(24)
			s.startConsoleLogin(w, r, prov, l)
			return
		case verdict == signInStale:
			s.audit(ctx, "anonymous", l.OrgID, "admin.login.failed", firstNonEmpty(claims.Email, claims.Subject), "the identity provider did not ask for a new sign-in")
			consolePage(w, http.StatusUnauthorized, "Sign in again", staleSignIn)
			return
		}
		if !l.Again.IsZero() {
			if id, _, err := s.store.SignedOutAt(ctx, org.ID, claims.Subject); err == nil && id != "" {
				s.setAgain(w, org, id, l.Again)
			}
		}
	}
	if s.refuseWithoutMFA(ctx, w, l.OrgID, claims) {
		return
	}
	a, err := s.store.AdminSignIn(ctx, l.OrgID, claims.Subject, claims.Email, claims.Name)
	if err != nil {
		who := firstNonEmpty(claims.Email, claims.Subject)
		detail := "no admin account"
		if errors.Is(err, store.ErrAdminMismatch) {
			detail = "account bound to another identity"
		} else if !errors.Is(err, store.ErrNotFound) {
			consolePage(w, http.StatusInternalServerError, "Error", "Could not check the admin account.")
			return
		}
		s.audit(ctx, "anonymous", l.OrgID, "admin.login.denied", who, detail)
		consolePage(w, http.StatusForbidden, "No admin access", "You signed in as "+who+", but that is not an admin account here. Ask an admin to add you.")
		return
	}
	act := adminActor(a)
	s.audit(ctx, act.Label, l.OrgID, "admin.login", a.Email, a.Role)

	if l.CLIPort != 0 {
		code, err := s.store.CreateCLICode(ctx, a.ID, l.CLIChallenge, cliCodeLifetime)
		if err != nil {
			consolePage(w, http.StatusInternalServerError, "Error", "Could not finish sign-in.")
			return
		}
		// Only ever to this machine's loopback, so not an open redirect.
		back := url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(l.CLIPort), Path: "/callback",
			RawQuery: url.Values{"code": {code}, "state": {l.CLIState}}.Encode()}
		http.Redirect(w, r, back.String(), http.StatusFound)
		return
	}
	s.startAdminSession(w, r, a, howSignedIn(claims))
}

func (s *Server) startAdminSession(w http.ResponseWriter, r *http.Request, a api.Admin, how store.SignIn) {
	tok, exp, err := s.store.CreateAdminSession(r.Context(), a.ID, how, s.cfg.SessionLifetime)
	if err != nil {
		consolePage(w, http.StatusInternalServerError, "Error", "Could not start a session.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: tok, Path: "/", MaxAge: int(time.Until(exp) / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) consoleLogout(w http.ResponseWriter, r *http.Request) {
	// A form post from the console itself; refuse other origins.
	if o := r.Header.Get("Origin"); o != "" && o != s.cfg.ConsoleURL {
		consolePage(w, http.StatusForbidden, "Forbidden", "Sign out from the console.")
		return
	}
	if c, err := r.Cookie(consoleCookie); err == nil {
		_ = s.store.EndAdminSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// cliToken trades a one-time code plus the PKCE verifier that only the
// waiting "st admin login" knows for a personal token.
func (s *Server) cliToken(w http.ResponseWriter, r *http.Request) {
	var in api.CLITokenRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	adminID, challenge, err := s.store.TakeCLICode(r.Context(), in.Code)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "code is invalid, expired or already used")
		return
	}
	sum := sha256.Sum256([]byte(in.Verifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
		writeErr(w, http.StatusUnauthorized, "code is invalid, expired or already used")
		return
	}
	a, err := s.store.GetAdmin(r.Context(), adminID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "admin account no longer exists")
		return
	}
	t, err := s.personalToken(r.Context(), a.ID, store.CLILoginToken, s.cfg.SessionLifetime)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create a token")
		return
	}
	act := adminActor(a)
	s.audit(r.Context(), act.Label, s.orgIDOf(r.Context(), a.Org), "admin.login.cli", a.Email, t.ExpiresAt.Format(time.RFC3339))
	writeJSON(w, http.StatusCreated, t)
}

// consolePage is a message on the console host, such as a failed sign-in,
// styled with the console's own stylesheet.
func consolePage(w http.ResponseWriter, status int, title, msg string) {
	consoleHeaders(w, "")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">`+
		`<title>`+html.EscapeString(title)+` - SecureTunnel</title>`+consoleStylesheet+
		`<main class="mx-auto max-w-md px-4 py-24 font-sans text-foreground"><p class="font-semibold tracking-tight">SecureTunnel</p>`+
		`<h1 class="mt-8 text-2xl font-semibold tracking-tight">`+html.EscapeString(title)+`</h1>`+
		`<p class="mt-3 text-muted-foreground">`+html.EscapeString(msg)+`</p>`+
		`<p class="mt-6"><a class="font-medium underline underline-offset-4" href="/">Back to sign-in</a></p></main></html>`)
}

// consoleHeaders sets a strict policy: scripts, styles and fonts only from
// this host, no inline scripts, no framing, and Trusted Types so the app
// cannot write HTML from strings. A page may carry a one-time nonce for
// the few style elements its components add; scripts never get one.
func consoleHeaders(w http.ResponseWriter, styleNonce string) {
	style := "style-src 'self'"
	if styleNonce != "" {
		style += " 'nonce-" + styleNonce + "'"
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; "+style+"; font-src 'self'; img-src 'self' data:; connect-src 'self'; "+
		"form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types default")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
}

// The console is built from web/ (React, TypeScript, Vite) into ./web and
// committed, so go build needs no Node. See web/README.md.
//
//go:embed web
var webFiles embed.FS

// nonceMarker is in the built page; each response puts a fresh nonce there.
const nonceMarker = "__ST_CSP_NONCE__"

var consoleIndex = func() string {
	b, err := webFiles.ReadFile("web/index.html")
	if err != nil {
		panic(err)
	}
	return string(b)
}()

// consoleStylesheet is the built page's icon and stylesheet links, for
// message pages.
var consoleStylesheet = strings.Join(regexp.MustCompile(`<link rel="(?:icon|stylesheet)"[^>]*>`).FindAllString(consoleIndex, -1), "")

// consoleAssets serves the built scripts, styles and fonts. Their names
// carry a content hash, so browsers may keep them for good.
func consoleAssets() http.Handler {
	sub, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	files := http.FileServerFS(sub)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		consoleHeaders(w, "")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		files.ServeHTTP(w, r)
	})
}
