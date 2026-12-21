package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// NewServiceToken creates a service token in org. The returned token holds
// the secret, which is stored only as a hash. ttl 0 means no expiry.
func (s *Store) NewServiceToken(ctx context.Context, org api.Organization, name string, ttl time.Duration) (api.ServiceToken, error) {
	t := api.ServiceToken{ID: newID("svt"), Name: name, Org: org.Slug, Token: NewSecret("sts"), CreatedAt: unix(now())}
	var exp sql.NullInt64
	if ttl > 0 {
		t.ExpiresAt = t.CreatedAt.Add(ttl)
		exp = sql.NullInt64{Int64: t.ExpiresAt.Unix(), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO service_tokens (id, org_id, name, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.ID, org.ID, name, hashSecret(t.Token), t.CreatedAt.Unix(), exp)
	return t, mapErr(err)
}

// ListServiceTokens lists an organization's service tokens, expired ones
// included, without secrets.
func (s *Store) ListServiceTokens(ctx context.Context, org api.Organization) ([]api.ServiceToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at, expires_at, last_used FROM service_tokens WHERE org_id = ? ORDER BY name`, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.ServiceToken{}
	for rows.Next() {
		t := api.ServiceToken{Org: org.Slug}
		var created int64
		var exp, used sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Name, &created, &exp, &used); err != nil {
			return nil, err
		}
		t.CreatedAt = unix(created)
		if exp.Valid {
			t.ExpiresAt = unix(exp.Int64)
		}
		if used.Valid {
			t.LastUsed = unix(used.Int64)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteServiceToken deletes an organization's service token by name.
func (s *Store) DeleteServiceToken(ctx context.Context, org api.Organization, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM service_tokens WHERE org_id = ? AND name = ?", org.ID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AllServiceTokens returns every organization's unexpired service tokens,
// as hashes, for edges.
func (s *Store) AllServiceTokens(ctx context.Context) ([]api.EdgeServiceToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.id, o.slug, t.name, t.token_hash, t.expires_at
		FROM service_tokens t JOIN organizations o ON o.id = t.org_id
		WHERE t.expires_at IS NULL OR t.expires_at > ? ORDER BY o.slug, t.name`, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.EdgeServiceToken{}
	for rows.Next() {
		var t api.EdgeServiceToken
		var exp sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Org, &t.Name, &t.Hash, &exp); err != nil {
			return nil, err
		}
		if exp.Valid {
			t.ExpiresAt = unix(exp.Int64)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ServiceTokensUsed records when edges saw tokens used. Times only move
// forward, and never past now.
func (s *Store) ServiceTokensUsed(ctx context.Context, used []api.ServiceTokenUse) error {
	for _, u := range used {
		t := min(u.Time.Unix(), now())
		if _, err := s.db.ExecContext(ctx, `UPDATE service_tokens SET last_used = MAX(COALESCE(last_used, 0), ?)
			WHERE name = ? AND org_id = (SELECT id FROM organizations WHERE slug = ?)`, t, u.Name, u.Org); err != nil {
			return err
		}
	}
	return nil
}
