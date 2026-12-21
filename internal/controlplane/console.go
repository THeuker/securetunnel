package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/store"
)

// The console host (console_url) is where admins sign in. Edges serve it
// like the login host. It has:
//
//	/login[?org=<slug>]  sign in: provider staff with the provider's identity
//	                     provider, or with ?org= an organization's admins
//	                     with that organization's provider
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
	mux.HandleFunc("GET /login", s.consoleLogin)
	mux.HandleFunc("GET /callback", s.consoleCallback)
	mux.HandleFunc("POST /logout", s.consoleLogout)
	mux.HandleFunc("POST /api/cli/token", s.cliToken)
	apiMux := http.NewServeMux()
	s.adminRoutes(apiMux)
	mux.Handle("/api/", http.StripPrefix("/api", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		apiMux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), consoleKey{}, true)))
	})))
}

func (s *Server) consoleCallbackURL() string { return s.cfg.ConsoleURL + "/callback" }

func (s *Server) consoleHome(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), consoleKey{}, true)
	if act, err := s.authenticate(r.WithContext(ctx)); err == nil {
		scope := "provider staff"
		if act.OrgSlug != "" {
			scope = "organization " + act.OrgSlug
		}
		consolePage(w, http.StatusOK, "SecureTunnel console",
			"<p>Signed in as <b>"+html.EscapeString(act.Email)+"</b> ("+html.EscapeString(act.Role)+", "+html.EscapeString(scope)+").</p>"+
				"<p>The web console is not built yet. The admin API is at <code>/api/v1</code> on this host; from a terminal, use <code>st admin login</code>.</p>"+
				`<form method="post" action="/logout"><button>Sign out</button></form>`)
		return
	}
	consolePage(w, http.StatusOK, "SecureTunnel console",
		`<p><a href="/login">Sign in as provider staff</a></p><p>Customer admins: open <code>/login?org=&lt;your organization&gt;</code>.</p>`)
}

func (s *Server) consoleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	l := store.ConsoleLogin{Nonce: oidc.RandomString(24)}
	if slug := q.Get("org"); slug != "" {
		org, err := s.store.GetOrg(ctx, slug)
		if err != nil {
			page(w, http.StatusNotFound, "Unknown organization", "There is no organization by that name.")
			return
		}
		l.OrgID = org.ID
	}
	if p := q.Get("cli_port"); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1024 || port > 65535 || !challengePattern.MatchString(q.Get("cli_challenge")) || len(q.Get("cli_state")) < 16 || len(q.Get("cli_state")) > 128 {
			page(w, http.StatusBadRequest, "Bad request", "The sign-in request from the command line is malformed.")
			return
		}
		l.CLIPort, l.CLIState, l.CLIChallenge = port, q.Get("cli_state"), q.Get("cli_challenge")
	}
	prov, err := s.provider(ctx, l.OrgID)
	if err != nil {
		s.log.Warn("console sign-in unavailable", "org", q.Get("org"), "err", err)
		page(w, http.StatusServiceUnavailable, "Sign-in unavailable", "No identity provider is set up for this sign-in, or it cannot be reached.")
		return
	}
	state, browser := oidc.RandomString(24), oidc.RandomString(24)
	verifier, challenge := oidc.NewPKCE()
	l.Verifier = verifier
	if err := s.store.SaveConsoleLogin(ctx, state, browser, l, stateLifetime); err != nil {
		page(w, http.StatusInternalServerError, "Error", "Could not start sign-in.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: consoleLoginCookie, Value: browser, Path: "/callback", MaxAge: int(stateLifetime / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, prov.AuthCodeURL(s.consoleCallbackURL(), state, l.Nonce, challenge), http.StatusFound)
}

func (s *Server) consoleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		page(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider reported: "+e+" "+q.Get("error_description"))
		return
	}
	bc, err := r.Cookie(consoleLoginCookie)
	if err != nil {
		page(w, http.StatusBadRequest, "Sign-in expired", "Your sign-in took too long or started in another browser. Start again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: consoleLoginCookie, Path: "/callback", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	l, err := s.store.TakeConsoleLogin(ctx, q.Get("state"), bc.Value)
	if err != nil {
		page(w, http.StatusBadRequest, "Sign-in expired", "Your sign-in took too long or started in another browser. Start again.")
		return
	}
	prov, err := s.provider(ctx, l.OrgID)
	if err != nil {
		page(w, http.StatusServiceUnavailable, "Sign-in unavailable", "The identity provider cannot be reached.")
		return
	}
	claims, err := prov.Exchange(ctx, q.Get("code"), s.consoleCallbackURL(), l.Verifier, l.Nonce)
	if err != nil {
		s.log.Warn("console sign-in rejected", "err", err)
		s.audit(ctx, "anonymous", l.OrgID, "admin.login.failed", "", err.Error())
		page(w, http.StatusUnauthorized, "Sign-in failed", "The identity provider's answer could not be verified.")
		return
	}
	a, err := s.store.AdminSignIn(ctx, l.OrgID, claims.Subject, claims.Email, claims.Name)
	if err != nil {
		who := firstNonEmpty(claims.Email, claims.Subject)
		detail := "no admin account"
		if errors.Is(err, store.ErrAdminMismatch) {
			detail = "account bound to another identity"
		} else if !errors.Is(err, store.ErrNotFound) {
			page(w, http.StatusInternalServerError, "Error", "Could not check the admin account.")
			return
		}
		s.audit(ctx, "anonymous", l.OrgID, "admin.login.denied", who, detail)
		page(w, http.StatusForbidden, "No admin access", "You signed in as "+who+", but that is not an admin account here. Ask an admin to add you.")
		return
	}
	act := adminActor(a)
	s.audit(ctx, act.Label, l.OrgID, "admin.login", a.Email, a.Role)

	if l.CLIPort != 0 {
		code, err := s.store.CreateCLICode(ctx, a.ID, l.CLIChallenge, cliCodeLifetime)
		if err != nil {
			page(w, http.StatusInternalServerError, "Error", "Could not finish sign-in.")
			return
		}
		// Only ever to this machine's loopback, so not an open redirect.
		back := url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(l.CLIPort), Path: "/callback",
			RawQuery: url.Values{"code": {code}, "state": {l.CLIState}}.Encode()}
		http.Redirect(w, r, back.String(), http.StatusFound)
		return
	}
	tok, exp, err := s.store.CreateAdminSession(ctx, a.ID, s.cfg.SessionLifetime)
	if err != nil {
		page(w, http.StatusInternalServerError, "Error", "Could not start a session.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: tok, Path: "/", MaxAge: int(time.Until(exp) / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) consoleLogout(w http.ResponseWriter, r *http.Request) {
	// A form post from the console itself; refuse other origins.
	if o := r.Header.Get("Origin"); o != "" && o != s.cfg.ConsoleURL {
		page(w, http.StatusForbidden, "Forbidden", "Sign out from the console.")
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
	t, err := s.personalToken(r.Context(), a.ID, "st admin login", s.cfg.SessionLifetime)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create a token")
		return
	}
	act := adminActor(a)
	s.audit(r.Context(), act.Label, s.orgIDOf(r.Context(), a.Org), "admin.login.cli", a.Email, t.ExpiresAt.Format(time.RFC3339))
	writeJSON(w, http.StatusCreated, t)
}

func consolePage(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>` + html.EscapeString(title) +
		`</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#222}code{background:#f2f2f2;padding:0 .2em}</style><h1>` +
		html.EscapeString(title) + `</h1>` + body))
}
