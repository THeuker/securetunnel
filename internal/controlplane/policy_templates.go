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
	list, err := s.orgTemplates(r.Context(), o)
	if err != nil {
		storeErr(w, err, "policy template")
		return
	}
	writeJSON(w, http.StatusOK, checkedTemplates(list))
}

// orgTemplates returns the enabled templates for an organization, with its
// addresses filled in; those that are Missing them do not apply.
func (s *Server) orgTemplates(ctx context.Context, o api.Organization) ([]api.PolicyTemplate, error) {
	list, err := s.store.OrgPolicyTemplates(ctx, o)
	for i := range list {
		list[i] = policy.ForOrg(list[i], o)
	}
	return list, err
}

// checkedTemplates sets Error on those that no longer validate.
func checkedTemplates(list []api.PolicyTemplate) []api.PolicyTemplate {
	for i := range list {
		if list[i].OfficeIPs && list[i].Text == "" {
			continue // written per organization
		}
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
	t.Error, t.Missing = "", false
	t.Label = strings.TrimSpace(t.Label)
	if len(t.Label) > 200 {
		return errors.New("label is too long")
	}
	if err := cleanPrefixes("allow_ips", t.AllowIPs); err != nil {
		return err
	}
	return policy.CompleteTemplate(t)
}

func cleanPrefixes(field string, list []string) error {
	for i, a := range list {
		p, err := parsePrefix(a)
		if err != nil {
			return fmt.Errorf("%s: %q is not an address or CIDR", field, a)
		}
		list[i] = p.String()
	}
	return nil
}

// setOfficeIPs replaces the office addresses of an organization. Its own
// admins cannot: they would get around the templates that use them.
func (s *Server) setOfficeIPs(w http.ResponseWriter, r *http.Request, actor string) {
	o, ok := s.org(w, r)
	if !ok {
		return
	}
	var in api.OfficeIPs
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cleanPrefixes("office_ips", in.OfficeIPs); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.store.SetOfficeIPs(r.Context(), o, in.OfficeIPs)
	if errors.Is(err, store.ErrOfficeIPsUsed) {
		writeErr(w, http.StatusConflict, err.Error()+"; turn it off or take the organization out of it first")
		return
	}
	if err != nil {
		storeErr(w, err, "organization")
		return
	}
	detail := strings.Join(in.OfficeIPs, ", ")
	if detail == "" {
		detail = "none"
	}
	s.audit(r.Context(), actor, o.ID, "org.office-ips", o.Slug, detail)
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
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
	templates, err := s.store.ListPolicyTemplates(ctx)
	if err != nil || len(templates) == 0 {
		return own, err
	}
	orgs, err := s.store.ListOrgs(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range orgs {
		for _, t := range templates {
			if t.Disabled || !t.AllOrgs && !slices.Contains(t.Orgs, o.Slug) {
				continue
			}
			if t := policy.ForOrg(t, o); !t.Missing {
				own = append(own, api.Policy{Org: o.Slug, Name: policy.TemplatePolicyID(t.Name), Text: t.Text})
			}
		}
	}
	return own, nil
}
