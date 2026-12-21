package store

import (
	"context"

	"github.com/THeuker/securetunnel/internal/api"
)

// PutPolicy creates or replaces a policy and reports whether it was new.
func (s *Store) PutPolicy(ctx context.Context, org api.Organization, p api.Policy) (bool, error) {
	id := newID("pol")
	var got string
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO policies (id, org_id, name, description, text, disabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id, name) DO UPDATE SET description = excluded.description, text = excluded.text,
			disabled = excluded.disabled, updated_at = excluded.updated_at
		RETURNING id`,
		id, org.ID, p.Name, p.Description, p.Text, p.Disabled, now(), now()).Scan(&got)
	// On conflict the row keeps its old ID.
	return got == id, err
}

const policyCols = `p.name, o.slug, p.description, p.text, p.disabled, p.created_at, p.updated_at`

func (s *Store) scanPolicies(ctx context.Context, q string, args ...any) ([]api.Policy, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Policy{}
	for rows.Next() {
		var p api.Policy
		var c, u int64
		if err := rows.Scan(&p.Name, &p.Org, &p.Description, &p.Text, &p.Disabled, &c, &u); err != nil {
			return nil, err
		}
		p.CreatedAt, p.UpdatedAt = unix(c), unix(u)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListPolicies(ctx context.Context, org api.Organization) ([]api.Policy, error) {
	return s.scanPolicies(ctx, "SELECT "+policyCols+" FROM policies p JOIN organizations o ON o.id = p.org_id WHERE p.org_id = ? ORDER BY p.name", org.ID)
}

// AllPolicies returns every organization's enabled policies, for edges.
func (s *Store) AllPolicies(ctx context.Context) ([]api.Policy, error) {
	return s.scanPolicies(ctx, "SELECT "+policyCols+" FROM policies p JOIN organizations o ON o.id = p.org_id WHERE p.disabled = 0 ORDER BY o.slug, p.name")
}

func (s *Store) GetPolicy(ctx context.Context, org api.Organization, name string) (api.Policy, error) {
	list, err := s.scanPolicies(ctx, "SELECT "+policyCols+" FROM policies p JOIN organizations o ON o.id = p.org_id WHERE p.org_id = ? AND p.name = ?", org.ID, name)
	if err != nil {
		return api.Policy{}, err
	}
	if len(list) == 0 {
		return api.Policy{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Store) DeletePolicy(ctx context.Context, org api.Organization, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM policies WHERE org_id = ? AND name = ?", org.ID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
