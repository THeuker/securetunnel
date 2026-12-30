package store

import (
	"context"
	"fmt"

	"github.com/THeuker/securetunnel/internal/api"
)

// PutPolicyTemplate creates or replaces a policy template and the
// organizations it applies to, and reports whether it was new.
func (s *Store) PutPolicyTemplate(ctx context.Context, t api.PolicyTemplate) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	fresh := newID("tpl")
	var id string
	// On conflict the row keeps its old ID.
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO policy_templates (id, name, label, description, kind, allow_ips, text, disabled, all_orgs, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET label = excluded.label, description = excluded.description, kind = excluded.kind,
			allow_ips = excluded.allow_ips, text = excluded.text, disabled = excluded.disabled, all_orgs = excluded.all_orgs,
			updated_at = excluded.updated_at
		RETURNING id`,
		fresh, t.Name, t.Label, t.Description, t.Kind, jsonList(t.AllowIPs), t.Text, t.Disabled, t.AllOrgs, now(), now()).Scan(&id); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM policy_template_orgs WHERE template_id = ?", id); err != nil {
		return false, err
	}
	for _, slug := range t.Orgs {
		res, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO policy_template_orgs (template_id, org_id) SELECT ?, id FROM organizations WHERE slug = ?", id, slug)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return false, fmt.Errorf("organization %s: %w", slug, ErrNotFound)
		}
	}
	return id == fresh, tx.Commit()
}

// ListPolicyTemplates returns every template, with its organizations.
func (s *Store) ListPolicyTemplates(ctx context.Context) ([]api.PolicyTemplate, error) {
	return s.policyTemplates(ctx, "")
}

func (s *Store) GetPolicyTemplate(ctx context.Context, name string) (api.PolicyTemplate, error) {
	list, err := s.policyTemplates(ctx, "WHERE t.name = ?", name)
	if err != nil {
		return api.PolicyTemplate{}, err
	}
	if len(list) == 0 {
		return api.PolicyTemplate{}, ErrNotFound
	}
	return list[0], nil
}

// OrgPolicyTemplates returns the enabled templates that apply to an
// organization, without saying which others they apply to.
func (s *Store) OrgPolicyTemplates(ctx context.Context, org api.Organization) ([]api.PolicyTemplate, error) {
	list, err := s.policyTemplates(ctx, `WHERE t.disabled = 0 AND (t.all_orgs = 1 OR EXISTS (
		SELECT 1 FROM policy_template_orgs x WHERE x.template_id = t.id AND x.org_id = ?))`, org.ID)
	for i := range list {
		list[i].AllOrgs, list[i].Orgs = false, nil
	}
	return list, err
}

func (s *Store) policyTemplates(ctx context.Context, where string, args ...any) ([]api.PolicyTemplate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.name, t.label, t.description, t.kind, t.allow_ips, t.text, t.disabled, t.all_orgs, t.created_at, t.updated_at,
		(SELECT json_group_array(slug) FROM (SELECT o.slug FROM policy_template_orgs x JOIN organizations o ON o.id = x.org_id WHERE x.template_id = t.id ORDER BY o.slug))
		FROM policy_templates t `+where+` ORDER BY t.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.PolicyTemplate{}
	for rows.Next() {
		var t api.PolicyTemplate
		var ips, orgs string
		var c, u int64
		if err := rows.Scan(&t.Name, &t.Label, &t.Description, &t.Kind, &ips, &t.Text, &t.Disabled, &t.AllOrgs, &c, &u, &orgs); err != nil {
			return nil, err
		}
		t.AllowIPs, t.Orgs = parseList(ips), parseList(orgs)
		t.CreatedAt, t.UpdatedAt = unix(c), unix(u)
		out = append(out, t)
	}
	return out, rows.Err()
}

// AllTemplatePolicies returns each enabled template once for every
// organization it applies to, for edges.
func (s *Store) AllTemplatePolicies(ctx context.Context) ([]api.Policy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.name, o.slug, t.text FROM policy_templates t JOIN organizations o
		ON t.all_orgs = 1 OR EXISTS (SELECT 1 FROM policy_template_orgs x WHERE x.template_id = t.id AND x.org_id = o.id)
		WHERE t.disabled = 0 ORDER BY o.slug, t.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []api.Policy
	for rows.Next() {
		var p api.Policy
		if err := rows.Scan(&p.Name, &p.Org, &p.Text); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeletePolicyTemplate(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM policy_templates WHERE name = ?", name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
