package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/store"
)

// Setup in the browser, on the console host:
//
//	/setup                         the wizard; the link's token is in the fragment
//	/setup/api/state               where setup stands
//	/setup/api/session             trades the link's token for a session cookie
//	/setup/api/instance            who the instance is for
//	/setup/api/identity-provider   staff sign-in
//	/setup/login                   signs in; whoever does becomes a staff admin
//
// It saves the same settings as the admin API, so an instance can also be
// set up with "st admin", or half and half. Setup is done once there is an
// identity provider and a staff admin. After that a link made with "st
// server setup-link" only repairs staff sign-in.

const (
	setupCookie          = "__Host-st_setup"
	setupLinkLifetime    = 24 * time.Hour
	setupSessionLifetime = 24 * time.Hour

	metaSetupDone = "setup_done"
	metaInstance  = "instance"
	// metaChecklist is also written by schema version 11.
	metaChecklist = "checklist_dismissed"
)

func (s *Server) setupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("GET /setup/api/state", s.setupState)
	mux.HandleFunc("POST /setup/api/session", s.setupSession)
	mux.HandleFunc("PUT /setup/api/instance", s.inSetup(s.setupInstance))
	mux.HandleFunc("PUT /setup/api/identity-provider", s.inSetup(s.setupIdP))
	mux.HandleFunc("GET /setup/login", s.setupLogin)
}

// setupDone says whether staff can sign in, or once could.
func (s *Server) setupDone(ctx context.Context) (bool, error) {
	if s.isSetUp.Load() {
		return true, nil
	}
	v, err := s.store.GetMeta(ctx, metaSetupDone)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	done := v == "1"
	if !done {
		if done, err = s.store.HasStaffSignIn(ctx); err != nil || !done {
			return false, err
		}
		if err := s.store.SetMeta(ctx, metaSetupDone, "1"); err != nil {
			return false, err
		}
	}
	s.isSetUp.Store(true)
	return true, nil
}

// SetupLink makes a new one-time setup link, replacing any before it. On an
// instance that is set up, it is a way back in when staff sign-in broke.
func (s *Server) SetupLink(ctx context.Context) (string, error) {
	if s.cfg.ConsoleURL == "" {
		return "", errors.New("setup in the browser needs console_url (or domain) in the server config")
	}
	tok, err := s.store.NewSetupToken(ctx, setupLinkLifetime)
	if err != nil {
		return "", err
	}
	if done, err := s.setupDone(ctx); err != nil {
		return "", err
	} else if done {
		s.audit(ctx, "server", "", "setup.link", "", "made on the server, to repair staff sign-in")
	}
	// In the fragment, which browsers keep out of requests and logs.
	return s.cfg.ConsoleURL + "/setup#" + tok, nil
}

// SetupNeeded says whether nobody can sign in to the console yet, and it is
// there to be set up.
func (s *Server) SetupNeeded(ctx context.Context) bool {
	done, err := s.setupDone(ctx)
	return err == nil && !done && s.cfg.ConsoleURL != ""
}

// isEmpty says whether the instance needs setup and holds nothing yet. One
// that was filled with "st admin" may have organizations whose admins sign
// in already, so it keeps its sign-in page and its bootstrap token.
func (s *Server) isEmpty(ctx context.Context) bool {
	if !s.SetupNeeded(ctx) {
		return false
	}
	orgs, err := s.store.ListOrgs(ctx)
	return err == nil && len(orgs) == 0
}

func (s *Server) hasSetupSession(r *http.Request) bool {
	c, err := r.Cookie(setupCookie)
	return err == nil && s.store.CheckSetupSession(r.Context(), c.Value) == nil
}

// inSetup guards the steps: a live setup session, and for the browser's
// sake the header that other sites cannot send.
func (s *Server) inSetup(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.setupWriteAllowed(r) {
			writeErr(w, http.StatusForbidden, "changes from the console need the "+consoleCSRFHdr+": 1 header")
			return
		}
		if !s.hasSetupSession(r) {
			writeErr(w, http.StatusUnauthorized, "this setup session has ended; make a new link with: st server setup-link")
			return
		}
		h(w, r)
	}
}

func (s *Server) setupWriteAllowed(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return r.Header.Get(consoleCSRFHdr) == "1" && (o == "" || o == s.cfg.ConsoleURL)
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) { s.serveIndex(w, true) }

func (s *Server) setupState(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	done, err := s.setupDone(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the setup state")
		return
	}
	st := api.SetupState{Needed: !done, Session: s.hasSetupSession(r), RedirectURIs: []string{}}
	if !st.Session {
		writeJSON(w, http.StatusOK, st)
		return
	}
	st.Recover = done
	st.DefaultDomain = s.cfg.DefaultDomain
	st.RedirectURIs = append(st.RedirectURIs, s.consoleCallbackURL())
	if s.cfg.AuthURL != "" {
		st.RedirectURIs = append(st.RedirectURIs, s.callbackURL())
	}
	if st.Instance, _, err = s.instance(ctx); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the setup state")
		return
	}
	if p, err := s.store.ProviderIdentityProvider(ctx); err == nil {
		p.ClientSecret = ""
		st.IdentityProvider = &p
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) setupSession(w http.ResponseWriter, r *http.Request) {
	if !s.setupWriteAllowed(r) {
		writeErr(w, http.StatusForbidden, "changes from the console need the "+consoleCSRFHdr+": 1 header")
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tok, err := s.store.RedeemSetupToken(r.Context(), in.Token, setupSessionLifetime)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusForbidden, "this setup link has expired or was used already; make a new one with: st server setup-link")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not start setup")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: setupCookie, Value: tok, Path: "/", MaxAge: int(setupSessionLifetime / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) setupInstance(w http.ResponseWriter, r *http.Request) {
	if done, err := s.setupDone(r.Context()); err != nil || done {
		writeErr(w, http.StatusConflict, "this instance is set up already; change this in the console")
		return
	}
	var in api.Instance
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if err := checkInstance(in.Type, in.Name); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !pki.ValidName(in.Org) {
		writeErr(w, http.StatusBadRequest, "the short name must be lowercase letters, digits and dashes, up to 63 characters")
		return
	}
	if s.reservedSlug(in.Org) {
		writeErr(w, http.StatusBadRequest, reservedMsg(in.Org))
		return
	}
	if err := s.saveInstance(r.Context(), in); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save this")
		return
	}
	writeJSON(w, http.StatusOK, in)
}

func (s *Server) setupIdP(w http.ResponseWriter, r *http.Request) {
	var in api.IdentityProvider
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkIdP(r.Context(), &in, false); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	was, err := s.store.ProviderIdentityProvider(r.Context())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		storeErr(w, err, "identity provider")
		return
	}
	if err := s.store.PutProviderIdentityProvider(r.Context(), in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if otherIdP(was, in) {
		err := s.store.ForgetMFA(r.Context(), nil)
		if err == nil && was.RequireMFA {
			// The new one may not say who used MFA. Whoever has a setup
			// link has the server, and can turn this on again.
			if err = s.store.RequireMFA(r.Context(), nil, false); err == nil {
				s.audit(r.Context(), "setup", "", "provider.idp.mfa", "", "not required: another identity provider")
			}
		}
		if err != nil {
			storeErr(w, err, "identity provider")
			return
		}
	}
	s.audit(r.Context(), "setup", "", "provider.idp.set", in.Issuer, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) setupLogin(w http.ResponseWriter, r *http.Request) {
	if !s.hasSetupSession(r) {
		s.setupProblem(w, r, "session")
		return
	}
	if done, _ := s.setupDone(r.Context()); !done {
		if in, saved, err := s.instance(r.Context()); err != nil || !saved || in.Org == "" {
			http.Redirect(w, r, "/setup", http.StatusFound)
			return
		}
	}
	prov, err := s.provider(r.Context(), "")
	if err != nil {
		s.log.Warn("setup sign-in unavailable", "err", err)
		s.setupProblem(w, r, "unreachable")
		return
	}
	s.startConsoleLogin(w, r, prov, store.ConsoleLogin{Nonce: oidc.RandomString(24), Setup: true})
}

// setupProblem sends the browser back to the wizard, which explains the
// code.
func (s *Server) setupProblem(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/setup?"+url.Values{"problem": {code}}.Encode(), http.StatusFound)
}

// finishSetup makes the person who signed in a staff admin, and on the
// first time creates the instance's own organization. On an instance that
// was still empty it deletes the bootstrap token, which nothing uses yet.
func (s *Server) finishSetup(ctx context.Context, claims *oidc.Claims) (api.Admin, error) {
	done, err := s.setupDone(ctx)
	if err != nil {
		return api.Admin{}, err
	}
	empty := s.isEmpty(ctx)
	if !done {
		in, _, err := s.instance(ctx)
		if err != nil {
			return api.Admin{}, err
		}
		if err := s.ownOrg(ctx, in); err != nil {
			return api.Admin{}, err
		}
	}
	a, err := s.store.SetupAdmin(ctx, claims.Subject, claims.Email, claims.Name)
	if err != nil {
		return a, err
	}
	act := adminActor(a)
	if done {
		s.audit(ctx, act.Label, "", "setup.recover", a.Email, "signed in through a setup link made on the server")
	} else {
		if err := s.store.SetMeta(ctx, metaSetupDone, "1"); err != nil {
			return a, err
		}
		s.isSetUp.Store(true)
		detail := "first staff admin"
		if empty {
			if err := s.store.DeleteBootstrapToken(ctx); err != nil {
				return a, err
			}
			if err := os.Remove(filepath.Join(s.cfg.DataDir, adminTokenFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.log.Warn("the bootstrap token no longer works, but its file could not be deleted", "err", err)
			}
			detail += "; bootstrap token deleted"
		}
		s.audit(ctx, act.Label, "", "setup.finish", a.Email, detail)
	}
	return a, s.store.EndSetup(ctx)
}

// ownOrg creates the instance's own organization, unless the terminal did,
// and lets it use staff sign-in.
func (s *Server) ownOrg(ctx context.Context, in api.Instance) error {
	o, err := s.store.GetOrg(ctx, in.Org)
	if errors.Is(err, store.ErrNotFound) {
		if o, err = s.store.CreateOrg(ctx, in.Org, firstNonEmpty(in.Name, in.Org)); err == nil {
			s.audit(ctx, "setup", o.ID, "org.create", o.Slug, "")
		}
	}
	if err != nil {
		return err
	}
	if _, _, err := s.store.IdentityKey(ctx, o.ID); err != nil {
		return err
	}
	return s.store.SetStaffSignIn(ctx, o.ID, true)
}

// --- the instance ---

// instance returns who the instance is for, and whether anyone said so.
// Instances from before this was asked count as an MSP's: they show
// everything.
func (s *Server) instance(ctx context.Context) (api.Instance, bool, error) {
	v, err := s.store.GetMeta(ctx, metaInstance)
	if errors.Is(err, store.ErrNotFound) {
		return api.Instance{Type: api.AccountMSP}, false, nil
	}
	var in api.Instance
	if err == nil {
		err = json.Unmarshal([]byte(v), &in)
	}
	return in, err == nil, err
}

func (s *Server) saveInstance(ctx context.Context, in api.Instance) error {
	b, _ := json.Marshal(in)
	return s.store.SetMeta(ctx, metaInstance, string(b))
}

func checkInstance(typ, name string) error {
	if !slices.Contains([]string{api.AccountSolo, api.AccountCompany, api.AccountMSP}, typ) {
		return errors.New("type must be solo, company or msp")
	}
	if len(name) > 200 {
		return errors.New("the name is too long")
	}
	return nil
}

func (s *Server) updateInstance(w http.ResponseWriter, r *http.Request, actor string) {
	var in api.UpdateInstance
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	cur, _, err := s.instance(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the settings")
		return
	}
	if in.Type != nil || in.Name != nil {
		if in.Type != nil {
			cur.Type = *in.Type
		}
		if in.Name != nil {
			cur.Name = strings.TrimSpace(*in.Name)
		}
		if err := checkInstance(cur.Type, cur.Name); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.saveInstance(ctx, cur); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save the settings")
			return
		}
		s.audit(ctx, actor, "", "instance.update", cur.Name, cur.Type)
	}
	if in.Checklist != nil {
		v := "1"
		if *in.Checklist {
			v = "0"
		}
		if err := s.store.SetMeta(ctx, metaChecklist, v); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save the settings")
			return
		}
	}
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) checklist(w http.ResponseWriter, r *http.Request, _ string) {
	c, err := s.store.Checklist(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the checklist")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) tourSeen(w http.ResponseWriter, r *http.Request, _ string) {
	if id := actorOf(r).AdminID; id != "" {
		if err := s.store.SetTourSeen(r.Context(), id); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save this")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// setStaffSignIn lets an organization without its own identity provider
// sign in with the provider's. Only the provider decides that.
func (s *Server) setStaffSignIn(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SetStaffSignIn(r.Context(), o.ID, in.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save this")
		return
	}
	detail := "off"
	if in.Enabled {
		detail = "on"
	}
	s.audit(r.Context(), actor, o.ID, "org.staff-sign-in", o.Slug, detail)
	w.WriteHeader(http.StatusNoContent)
}

// --- reserved names ---

// reservedSlug says whether an organization's default hostnames would take
// one of the server's own: with everything under one domain, that is
// console, auth, edge and api.
func (s *Server) reservedSlug(slug string) bool {
	if s.cfg.DefaultDomain == "" {
		return false
	}
	own := append([]string{s.EdgeHostname(), s.consoleHost}, s.cfg.Hostnames...)
	if u, err := url.Parse(s.cfg.AuthURL); err == nil {
		own = append(own, u.Hostname())
	}
	host := slug + "." + s.cfg.DefaultDomain
	return slices.ContainsFunc(own, func(h string) bool { return strings.EqualFold(h, host) })
}

func reservedMsg(slug string) string {
	return "the short name " + slug + " is taken by this server's own address; choose another"
}
