package store

import (
	"context"
	"database/sql"

	"github.com/THeuker/securetunnel/internal/api"
)

// AddDomain records a domain an organization wants to use, unverified.
func (s *Store) AddDomain(ctx context.Context, org api.Organization, name string) (api.Domain, error) {
	d := api.Domain{Name: name, Org: org.Slug, Token: NewSecret("")[1:33], CreatedAt: unix(now())}
	_, err := s.db.ExecContext(ctx, `INSERT INTO domains (id, org_id, name, token, created_at) VALUES (?, ?, ?, ?, ?)`,
		newID("dom"), org.ID, name, d.Token, d.CreatedAt.Unix())
	return d, mapErr(err)
}

const domainCols = `d.name, o.slug, d.token, d.verified_at, d.lapsed_at, d.created_at`

func (s *Store) scanDomains(ctx context.Context, q string, args ...any) ([]api.Domain, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Domain{}
	for rows.Next() {
		var d api.Domain
		var verified, lapsed sql.NullInt64
		var created int64
		if err := rows.Scan(&d.Name, &d.Org, &d.Token, &verified, &lapsed, &created); err != nil {
			return nil, err
		}
		d.CreatedAt = unix(created)
		if verified.Valid {
			d.Verified, d.VerifiedAt = true, unix(verified.Int64)
		}
		if lapsed.Valid {
			d.LapsedAt = unix(lapsed.Int64)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) ListDomains(ctx context.Context, org api.Organization) ([]api.Domain, error) {
	return s.scanDomains(ctx, "SELECT "+domainCols+" FROM domains d JOIN organizations o ON o.id = d.org_id WHERE d.org_id = ? ORDER BY d.name", org.ID)
}

// VerifiedDomains returns every organization's verified domains.
func (s *Store) VerifiedDomains(ctx context.Context) ([]api.Domain, error) {
	return s.scanDomains(ctx, "SELECT "+domainCols+" FROM domains d JOIN organizations o ON o.id = d.org_id WHERE d.verified_at IS NOT NULL ORDER BY d.name")
}

// LapsedDomains returns every organization's domains that were verified and
// lost their TXT record.
func (s *Store) LapsedDomains(ctx context.Context) ([]api.Domain, error) {
	return s.scanDomains(ctx, "SELECT "+domainCols+" FROM domains d JOIN organizations o ON o.id = d.org_id WHERE d.lapsed_at IS NOT NULL ORDER BY d.name")
}

func (s *Store) MarkDomainLapsed(ctx context.Context, org api.Organization, name string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE domains SET verified_at = NULL, lapsed_at = ? WHERE org_id = ? AND name = ? AND verified_at IS NOT NULL", now(), org.ID, name)
	return err
}

func (s *Store) GetDomain(ctx context.Context, org api.Organization, name string) (api.Domain, error) {
	list, err := s.scanDomains(ctx, "SELECT "+domainCols+" FROM domains d JOIN organizations o ON o.id = d.org_id WHERE d.org_id = ? AND d.name = ?", org.ID, name)
	if err != nil {
		return api.Domain{}, err
	}
	if len(list) == 0 {
		return api.Domain{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Store) MarkDomainVerified(ctx context.Context, org api.Organization, name string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE domains SET verified_at = ?, lapsed_at = NULL WHERE org_id = ? AND name = ? AND verified_at IS NULL", now(), org.ID, name)
	return err
}

func (s *Store) DeleteDomain(ctx context.Context, org api.Organization, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM domains WHERE org_id = ? AND name = ?", org.ID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
