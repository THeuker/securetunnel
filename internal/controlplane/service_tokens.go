package controlplane

import (
	"net/http"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
)

// Service tokens let scripts and machines use an organization's SSO
// resources. Edges check them offline against SHA-256 hashes in their
// config; a token is let in only by a resource's allow_service_tokens or a
// Cedar policy naming it.

func (s *Server) listServiceTokens(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListServiceTokens(r.Context(), o)
	if err != nil {
		storeErr(w, err, "service token")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) createServiceToken(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in api.ServiceToken
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !pki.ValidName(in.Name) {
		writeErr(w, http.StatusBadRequest, "name must be lowercase letters, digits and dashes")
		return
	}
	ttl, err := parseTTL(in.TTL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.store.NewServiceToken(r.Context(), o, in.Name, ttl)
	if err != nil {
		storeErr(w, err, "service token")
		return
	}
	detail := "never expires"
	if !t.ExpiresAt.IsZero() {
		detail = "expires " + t.ExpiresAt.Format("2006-01-02T15:04:05Z")
	}
	s.audit(r.Context(), actor, o.ID, "service_token.create", t.Name, detail)
	s.changed(r.Context())
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) deleteServiceToken(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.store.DeleteServiceToken(r.Context(), o, name); err != nil {
		storeErr(w, err, "service token")
		return
	}
	s.audit(r.Context(), actor, o.ID, "service_token.delete", name, "")
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// serviceTokensUsedHandler takes an edge's report of token use.
func (s *Server) serviceTokensUsedHandler(w http.ResponseWriter, r *http.Request, m machine) {
	if m.id.Kind != pki.KindEdge {
		writeErr(w, http.StatusForbidden, "edges only")
		return
	}
	var in api.ServiceTokensUsed
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(in.Used) > 10000 {
		writeErr(w, http.StatusBadRequest, "too many entries")
		return
	}
	if err := s.ServiceTokensUsed(r.Context(), in.Used); err != nil {
		writeErr(w, http.StatusInternalServerError, "record use")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
