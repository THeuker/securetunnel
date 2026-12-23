package controlplane

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/notify"
	"github.com/THeuker/securetunnel/internal/store"
)

func (s *Server) alertRoutes(route func(string, scope, string, func(http.ResponseWriter, *http.Request, string))) {
	const v, a = api.RoleViewer, api.RoleAdmin
	route("GET /v1/alerts", scopeProvider, v, s.listAlerts(false))
	route("GET /v1/channels", scopeProvider, v, s.listChannels(false))
	route("POST /v1/channels", scopeProvider, a, s.createChannel(false))
	route("DELETE /v1/channels/{id}", scopeProvider, a, s.deleteChannel(false))
	route("POST /v1/channels/{id}/test", scopeProvider, a, s.testChannel(false))
	route("GET /v1/orgs/{org}/alerts", scopeOrg, v, s.listAlerts(true))
	route("GET /v1/orgs/{org}/channels", scopeOrg, v, s.listChannels(true))
	route("POST /v1/orgs/{org}/channels", scopeOrg, a, s.createChannel(true))
	route("DELETE /v1/orgs/{org}/channels/{id}", scopeOrg, a, s.deleteChannel(true))
	route("POST /v1/orgs/{org}/channels/{id}/test", scopeOrg, a, s.testChannel(true))
}

// scoped finds the organization of an organization route; for provider
// routes it returns nil.
func (s *Server) scoped(w http.ResponseWriter, r *http.Request, inOrg bool) (*api.Organization, bool) {
	if !inOrg {
		return nil, true
	}
	o, ok := s.org(w, r)
	return &o, ok
}

func orgID(o *api.Organization) string {
	if o == nil {
		return ""
	}
	return o.ID
}

func (s *Server) listAlerts(inOrg bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		o, ok := s.scoped(w, r, inOrg)
		if !ok {
			return
		}
		list, err := s.store.ListAlerts(r.Context(), o, auditLimit(r))
		if err != nil {
			storeErr(w, err, "alert")
			return
		}
		writeJSON(w, http.StatusOK, list)
	}
}

// publicChannel is what reads show: where it sends, not the URL or secret.
func publicChannel(c store.Channel) api.Channel {
	out := c.Channel
	if t, err := target(c); err == nil {
		out.Hint = notify.Hint(t)
	}
	out.Target, out.Secret = "", ""
	return out
}

func (s *Server) listChannels(inOrg bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		o, ok := s.scoped(w, r, inOrg)
		if !ok {
			return
		}
		list, err := s.store.ListChannels(r.Context(), o)
		if err != nil {
			storeErr(w, err, "channel")
			return
		}
		out := []api.Channel{}
		for _, c := range list {
			out = append(out, publicChannel(c))
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) checkChannel(in *api.Channel, guarded bool) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return errors.New("name must be 1 to 100 characters")
	}
	in.Target = strings.TrimSpace(in.Target)
	switch in.Type {
	case api.ChannelTeams, api.ChannelSlack, api.ChannelWebhook:
		if err := notify.CheckWebhookURL(in.Target, guarded && !s.cfg.AllowPrivateWebhooks); err != nil {
			return err
		}
	case api.ChannelEmail:
		if s.cfg.SMTP == nil {
			return errors.New("email is not set up on this server: add smtp to its config")
		}
		to, err := notify.ParseRecipients(in.Target)
		if err != nil {
			return err
		}
		in.Target = strings.Join(to, ", ")
	default:
		return errors.New("type must be teams, slack, webhook or email")
	}
	for _, k := range in.Kinds {
		if !slices.Contains(api.AlertKinds, k) {
			return errors.New("unknown alert kind " + k)
		}
	}
	slices.Sort(in.Kinds)
	in.Kinds = slices.Compact(in.Kinds)
	if len(in.Kinds) == len(api.AlertKinds) {
		in.Kinds = nil // every kind, also ones added later
	}
	return nil
}

func (s *Server) createChannel(inOrg bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, actor string) {
		o, ok := s.scoped(w, r, inOrg)
		if !ok {
			return
		}
		var in api.Channel
		if err := readJSON(r, &in); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.checkChannel(&in, inOrg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var secret string
		if in.Type == api.ChannelWebhook {
			b := make([]byte, 32)
			_, _ = rand.Read(b)
			secret = hex.EncodeToString(b)
		}
		c, err := s.store.CreateChannel(r.Context(), o, api.Channel{Name: in.Name, Type: in.Type, Kinds: in.Kinds}, in.Target, secret)
		if err != nil {
			storeErr(w, err, "channel (name)")
			return
		}
		out := publicChannel(store.Channel{Channel: c, Target: in.Target})
		out.Secret = secret // shown once
		s.audit(r.Context(), actor, orgID(o), "channel.create", c.Name, c.Type+" "+out.Hint)
		writeJSON(w, http.StatusCreated, out)
	}
}

func (s *Server) deleteChannel(inOrg bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, actor string) {
		o, ok := s.scoped(w, r, inOrg)
		if !ok {
			return
		}
		c, err := s.store.GetChannel(r.Context(), o, r.PathValue("id"))
		if err != nil {
			storeErr(w, err, "channel")
			return
		}
		if err := s.store.DeleteChannel(r.Context(), o, c.ID); err != nil {
			storeErr(w, err, "channel")
			return
		}
		s.audit(r.Context(), actor, orgID(o), "channel.delete", c.Name, c.Type)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) testChannel(inOrg bool) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		o, ok := s.scoped(w, r, inOrg)
		if !ok {
			return
		}
		c, err := s.store.GetChannel(r.Context(), o, r.PathValue("id"))
		if err != nil {
			storeErr(w, err, "channel")
			return
		}
		err = s.send(r.Context(), c, notify.Message{Event: notify.Test})
		_ = s.store.ChannelResult(r.Context(), c.ID, err)
		if err != nil {
			writeJSON(w, http.StatusOK, api.ChannelTest{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, api.ChannelTest{OK: true})
	}
}
