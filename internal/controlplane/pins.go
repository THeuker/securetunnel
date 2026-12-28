package controlplane

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/page"
	"github.com/THeuker/securetunnel/internal/store"
)

// A resource can have a PIN, for people who are not worth an account or a
// place on a list. Whoever enters it is a guest without a name: one user of
// the organization stands for all of them, with the PIN's ID in its subject.
// Edges compare that ID with the resource's, so a new PIN ends every session
// that began with the old one, and a PIN opens no other resource.

var pinPattern = regexp.MustCompile(`^[A-Za-z0-9]{8,64}$`)

// cleanPIN drops what people put in a PIN to read it more easily.
func cleanPIN(pin string) string { return strings.NewReplacer(" ", "", "-", "").Replace(pin) }

func checkPIN(pin string) error {
	if !pinPattern.MatchString(pin) {
		return errors.New("the PIN must have 8 to 64 digits or letters")
	}
	different := map[rune]bool{}
	up, down := true, true
	for i, c := range pin {
		different[c] = true
		if i > 0 {
			step := int(c) - int(pin[i-1])
			up, down = up && step == 1, down && step == -1
		}
	}
	if len(different) < 4 || up || down {
		return errors.New("the PIN is too easy to guess")
	}
	return nil
}

// pinClient is what counts as one address for wrong PINs. An IPv6 user has a
// whole /64.
func pinClient(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

func pinForm(rd *url.URL, label, button string) string {
	return `<form method="post" action="` + html.EscapeString("/auth/pin?"+url.Values{"rd": {rd.String()}}.Encode()) + `">` +
		`<label for="pin">` + label + `</label>` +
		`<input id="pin" name="pin" type="password" autocomplete="off" maxlength="100" required>` +
		`<button>` + button + `</button></form>`
}

func (s *Server) enterPIN(w http.ResponseWriter, r *http.Request) {
	if !s.guestForm(w, r) {
		return
	}
	ctx := r.Context()
	rd, res, ok := s.redirectTarget(ctx, w, r.URL.Query().Get("rd"))
	if !ok {
		return
	}
	org, err := s.store.GetOrg(ctx, res.Org)
	if err != nil || res.PINID == "" {
		page.Write(w, http.StatusForbidden, page.NoAccess, res.Hostname+" has no PIN.")
		return
	}
	client := pinClient(s.clientIP(r))
	err = s.store.TryPIN(ctx, res, cleanPIN(r.PostForm.Get("pin")), client)
	switch {
	case errors.Is(err, store.ErrWrongPIN), errors.Is(err, store.ErrNotFound): // or changed just now
		s.audit(ctx, "anonymous", org.ID, "user.login.failed", res.Name, "wrong PIN from "+client)
		page.Form(w, http.StatusUnauthorized, "That PIN is not right", "Check it and try again.", pinForm(rd, "PIN", "Open")+startAgain(rd))
		return
	case errors.Is(err, store.ErrTooManyPINs):
		w.Header().Set("Retry-After", "3600")
		page.Write(w, http.StatusTooManyRequests, "Too many wrong PINs", "Try again in an hour.")
		return
	case err != nil:
		page.Write(w, http.StatusInternalServerError, "Error", "Could not check the PIN.")
		return
	}
	u, err := s.store.UpsertUser(ctx, org.ID, org.Slug, api.PINSubject(res.Name, res.PINID), "", api.PINVisitor, nil)
	if err != nil {
		page.Write(w, http.StatusInternalServerError, "Error", "Could not record the sign-in.")
		return
	}
	s.guestIn(w, r, org, u, res, rd, "with the PIN, from "+client)
}

// retirePIN cleans up after a resource's PIN changed or went. Access ended
// with the change itself.
func (s *Server) retirePIN(ctx context.Context, org api.Organization, old api.Resource) {
	if old.PINID == "" {
		return
	}
	if err := s.store.ForgetPINUser(ctx, org, old.Name, old.PINID); err != nil {
		s.log.Error("forget the user of an old PIN", "org", org.Slug, "resource", old.Name, "err", err)
	}
}
