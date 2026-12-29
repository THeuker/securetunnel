package controlplane

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/oidc"
	"github.com/THeuker/securetunnel/internal/store"
)

// An identity provider can be set to require MFA of the admins who sign in
// to the console with it. The provider does the MFA and says so in the ID
// token's amr claim; this only refuses who comes without. A setup link, made
// on the server, still lets someone in: that is the way back.

func howSignedIn(c *oidc.Claims) store.SignIn {
	return store.SignIn{Methods: c.Methods, MFA: c.MFA()}
}

// refuseWithoutMFA answers a console sign-in that needed MFA and did not have
// it, and says whether it did.
func (s *Server) refuseWithoutMFA(ctx context.Context, w http.ResponseWriter, orgID string, c *oidc.Claims) bool {
	idp, _, err := s.identityProvider(ctx, orgID)
	if err != nil {
		consolePage(w, http.StatusInternalServerError, "Error", "Could not check the sign-in.")
		return true
	}
	if !idp.RequireMFA || c.MFA() {
		return false
	}
	detail := "signed in without MFA: " + strings.Join(c.Methods, " ")
	msg := "This console needs multi-factor authentication, and your identity provider says you signed in without it. Set it up there, sign out there, and then try again."
	if len(c.Methods) == 0 {
		detail = "the identity provider did not say whether MFA was used"
		msg = "This console needs multi-factor authentication, but your identity provider did not say whether you used it. Ask whoever manages it to send the amr claim."
	}
	s.audit(ctx, "anonymous", orgID, "admin.login.denied", firstNonEmpty(c.Email, c.Subject), detail)
	consolePage(w, http.StatusForbidden, "Multi-factor authentication needed", msg)
	return true
}

var errMFARequired = errors.New("multi-factor authentication is required with this identity provider: turn that off before you change the issuer or client ID, and on again after you signed in with the new one")

// otherIdP says whether in is another registration than the one in use.
func otherIdP(was, in api.IdentityProvider) bool {
	return was.Issuer != in.Issuer || was.ClientID != in.ClientID
}

// requireMFA turns the requirement on or off, for staff sign-in or an
// organization's.
func (s *Server) requireMFA(w http.ResponseWriter, r *http.Request, actor string) {
	org, ok := s.adminScope(w, r)
	if !ok {
		return
	}
	var in api.RequireMFA
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	orgID, action := "", "provider.idp.mfa"
	if org != nil {
		orgID, action = org.ID, "idp.mfa"
	}
	_, own, err := s.identityProvider(r.Context(), orgID)
	if err != nil {
		storeErr(w, err, "identity provider")
		return
	}
	if org != nil && !own {
		writeErr(w, http.StatusBadRequest, "this organization uses staff sign-in, and what is required there")
		return
	}
	// Whoever turns it on must have come in that way, so that it cannot
	// lock everyone out. Staff can always turn a customer's off again.
	a := actorOf(r)
	if in.Required && !a.how.MFA && (org == nil || !a.provider()) {
		msg := "sign in to the console with multi-factor authentication first, then turn this on there"
		if len(a.how.Methods) > 0 {
			msg = "you signed in without multi-factor authentication (" + strings.Join(a.how.Methods, ", ") + "): sign in with it first"
		}
		writeErr(w, http.StatusConflict, msg)
		return
	}
	if err := s.store.RequireMFA(r.Context(), org, in.Required); err != nil {
		storeErr(w, err, "identity provider")
		return
	}
	detail := "not required"
	if in.Required {
		detail = "required"
	}
	s.audit(r.Context(), actor, orgID, action, "", detail)
	if org != nil {
		s.getIdP(w, r, actor)
		return
	}
	s.getProviderIdP(w, r, actor)
}
