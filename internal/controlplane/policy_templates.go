package controlplane

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/pki"
	"github.com/THeuker/securetunnel/internal/policy"
	"github.com/THeuker/securetunnel/internal/store"
)

// Policy templates are policies that the provider writes once. They count
// as policies of every organization they apply to, which can read but not
// change them.

func (s *Server) listPolicyTemplates(w http.ResponseWriter, r *http.Request, _ string) {
	list, err := s.store.ListPolicyTemplates(r.Context())
	if err != nil {
		storeErr(w, err, "policy template")
		return
	}
	writeJSON(w, http.StatusOK, checkedTemplates(list))
}

// listOrgPolicyTemplates lists what applies to one organization.
func (s *Server) listOrgPolicyTemplates(w http.ResponseWriter, r *http.Request, _ string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	list, err := s.store.OrgPolicyTemplates(r.Context(), o)
	if err != nil {
		storeErr(w, err, "policy template")
		return
	}
	writeJSON(w, http.StatusOK, checkedTemplates(list))
}

// checkedTemplates sets Error on those that no longer validate.
func checkedTemplates(list []api.PolicyTemplate) []api.PolicyTemplate {
	for i := range list {
		if _, err := policy.Parse(policy.TemplatePolicyID(list[i].Name), list[i].Text); err != nil {
			list[i].Error = err.Error()
		}
	}
	return list
}

func (s *Server) getPolicyTemplate(w http.ResponseWriter, r *http.Request, _ string) {
	t, err := s.store.GetPolicyTemplate(r.Context(), r.PathValue("name"))
	if err != nil {
		storeErr(w, err, "policy template")
		return
	}
	writeJSON(w, http.StatusOK, checkedTemplates([]api.PolicyTemplate{t})[0])
}

// completeTemplate checks a template as it was sent and fills in the rest.
func completeTemplate(t *api.PolicyTemplate) error {
	if !pki.ValidName(t.Name) {
		return errors.New("name must be lowercase letters, digits and dashes")
	}
	t.Label = strings.TrimSpace(t.Label)
	if len(t.Label) > 200 {
		return errors.New("label is too long")
	}
	for i, a := range t.AllowIPs {
		p, err := parsePrefix(a)
		if err != nil {
			return fmt.Errorf("allow_ips: %q is not an address or CIDR", a)
		}
		t.AllowIPs[i] = p.String()
	}
	return policy.CompleteTemplate(t)
}

func (s *Server) putPolicyTemplate(w http.ResponseWriter, r *http.Request, actor string) {
	var in api.PolicyTemplate
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		writeErr(w, http.StatusBadRequest, "name in the body does not match the URL")
		return
	}
	in.Name = name
	if err := completeTemplate(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.AllOrgs && len(in.Orgs) > 0 {
		writeErr(w, http.StatusBadRequest, "set all_orgs or orgs, not both")
		return
	}
	slices.Sort(in.Orgs)
	in.Orgs = slices.Compact(in.Orgs)
	created, err := s.store.PutPolicyTemplate(r.Context(), in)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusBadRequest, "orgs: "+err.Error())
		return
	}
	if err != nil {
		storeErr(w, err, "policy template")
		return
	}
	action, status := "policy_template.update", http.StatusOK
	if created {
		action, status = "policy_template.create", http.StatusCreated
	}
	detail := "for " + strings.Join(in.Orgs, ", ")
	switch {
	case in.Disabled:
		detail = "disabled"
	case in.AllOrgs:
		detail = "for all organizations"
	case len(in.Orgs) == 0:
		detail = "for no organization"
	}
	s.audit(r.Context(), actor, "", action, name, detail)
	s.changed(r.Context())
	t, err := s.store.GetPolicyTemplate(r.Context(), name)
	if err != nil {
		storeErr(w, err, "policy template")
		return
	}
	writeJSON(w, status, t)
}

func (s *Server) deletePolicyTemplate(w http.ResponseWriter, r *http.Request, actor string) {
	name := r.PathValue("name")
	if err := s.store.DeletePolicyTemplate(r.Context(), name); err != nil {
		storeErr(w, err, "policy template")
		return
	}
	s.audit(r.Context(), actor, "", "policy_template.delete", name, "")
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// allPolicies returns every enabled policy, with the templates as policies
// of the organizations they apply to. Edges that predate templates enforce
// them too.
func (s *Server) allPolicies(ctx context.Context) ([]api.Policy, error) {
	own, err := s.store.AllPolicies(ctx)
	if err != nil {
		return nil, err
	}
	shared, err := s.store.AllTemplatePolicies(ctx)
	for i := range shared {
		shared[i].Name = policy.TemplatePolicyID(shared[i].Name)
	}
	return append(own, shared...), err
}
