package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/THeuker/securetunnel/internal/api"
)

// GetResource finds one of an organization's resources by name.
func (s *Store) GetResource(ctx context.Context, org api.Organization, name string) (api.Resource, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+resourceCols+" "+resourceFrom+" WHERE r.org_id = ? AND r.name = ?", org.ID, name)
	if err != nil {
		return api.Resource{}, err
	}
	list, err := scanResources(rows)
	if err != nil {
		return api.Resource{}, err
	}
	if len(list) == 0 {
		return api.Resource{}, ErrNotFound
	}
	return list[0], nil
}

// UpdateResource replaces what a resource does, keeping its ID, name, type
// and creation time: policies name resources, and the type decides whether
// it has a hostname or a port.
func (s *Store) UpdateResource(ctx context.Context, org api.Organization, site api.Site, r api.Resource) (api.Resource, error) {
	var host sql.NullString
	if r.Hostname != "" {
		host = sql.NullString{String: r.Hostname, Valid: true}
	}
	port, udpPort := ports(r)
	pinHash := newPIN(&r)
	res, err := s.db.ExecContext(ctx, `
		UPDATE resources SET site_id = ?, hostname = ?, listen_port = ?, udp_port = ?, target = ?, scheme = ?, server_name = ?, insecure_skip_verify = ?,
			access = ?, allow_emails = ?, allow_domains = ?, allow_groups = ?, allow_service_tokens = ?, allow_ips = ?, policy_only = ?, rate_limit = ?, allow_guests = ?,
			pin_hash = CASE WHEN ? <> '' THEN ? WHEN ? = '' THEN '' ELSE pin_hash END, pin_id = ?, label = ?, share_connections = ?
		WHERE org_id = ? AND name = ?`,
		site.ID, host, port, udpPort, r.Target, r.Scheme, r.ServerName, r.InsecureSkipVerify,
		r.Access, jsonList(r.AllowEmails), jsonList(r.AllowDomains), jsonList(r.AllowGroups), jsonList(r.AllowServiceTokens), jsonList(r.AllowIPs), r.PolicyOnly, r.RateLimit, jsonList(r.AllowGuests),
		pinHash, pinHash, r.PINID, r.PINID, r.Label, r.ShareConnections,
		org.ID, r.Name)
	if err != nil {
		return api.Resource{}, mapErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return api.Resource{}, ErrNotFound
	}
	return s.GetResource(ctx, org, r.Name)
}

// RenameOrg changes an organization's display name. Its short name stays:
// it is in connector certificates and hostnames.
func (s *Store) RenameOrg(ctx context.Context, org api.Organization, name string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE organizations SET name = ? WHERE id = ?", name, org.ID)
	return err
}

// SiteInUseError says what keeps a site from being deleted.
type SiteInUseError struct {
	Resources  []string
	Connectors []string
}

func (e *SiteInUseError) Error() string {
	var parts []string
	if n := len(e.Connectors); n > 0 {
		parts = append(parts, fmt.Sprintf("%d active connector%s: %s", n, plural(n), strings.Join(e.Connectors, ", ")))
	}
	if n := len(e.Resources); n > 0 {
		parts = append(parts, fmt.Sprintf("%d resource%s: %s", n, plural(n), strings.Join(e.Resources, ", ")))
	}
	return "the site still has " + strings.Join(parts, " and ") + "; revoke or move them first"
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// DeleteSite deletes an empty site: one with no active connectors and no
// resources. Its revoked connectors go with it; their certificates stay
// revoked.
func (s *Store) DeleteSite(ctx context.Context, org api.Organization, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var siteID string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM sites WHERE org_id = ? AND name = ?", org.ID, name).Scan(&siteID); err != nil {
		return mapErr(err)
	}
	var inUse SiteInUseError
	if inUse.Resources, err = names(ctx, tx, "SELECT name FROM resources WHERE site_id = ? ORDER BY name", siteID); err != nil {
		return err
	}
	if inUse.Connectors, err = names(ctx, tx, "SELECT name FROM connectors WHERE site_id = ? AND status = 'active' ORDER BY name", siteID); err != nil {
		return err
	}
	if len(inUse.Resources) > 0 || len(inUse.Connectors) > 0 {
		return &inUse
	}
	// Certificates have no link to the site; make sure none of its
	// connectors' stay usable, whatever their state.
	if _, err := tx.ExecContext(ctx, `UPDATE certificates SET revoked = 1
		WHERE subject_kind = 'connector' AND subject_id IN (SELECT id FROM connectors WHERE site_id = ?)`, siteID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sites WHERE id = ?", siteID); err != nil {
		return err
	}
	return tx.Commit()
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// CountOrg counts what an organization holds.
func (s *Store) CountOrg(ctx context.Context, org api.Organization) (api.OrgContents, error) {
	return countOrg(ctx, s.db, org.ID)
}

func countOrg(ctx context.Context, q queryer, orgID string) (api.OrgContents, error) {
	var c api.OrgContents
	for _, f := range []struct {
		table string
		into  *int
	}{
		{"sites", &c.Sites}, {"connectors", &c.Connectors}, {"resources", &c.Resources}, {"users", &c.Users}, {"admins", &c.Admins},
	} {
		where := "org_id = ?"
		if f.table == "connectors" {
			where += " AND status = 'active'"
		}
		if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+f.table+" WHERE "+where, orgID).Scan(f.into); err != nil {
			return c, err
		}
	}
	return c, nil
}

// DeleteOrg deletes an organization and everything in it, in one
// transaction. Two things outlive its rows on purpose, because a new
// organization may take the same short name and hostnames: its connectors'
// certificates are revoked, so edges refuse them, and its unexpired
// sessions are kept as ended, so edges refuse their cookies. Its audit
// events stay.
func (s *Store) DeleteOrg(ctx context.Context, org api.Organization) (api.OrgContents, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return api.OrgContents{}, err
	}
	defer tx.Rollback()
	c, err := countOrg(ctx, tx, org.ID)
	if err != nil {
		return c, err
	}
	for _, q := range []string{
		`UPDATE certificates SET revoked = 1
			WHERE subject_kind = 'connector' AND subject_id IN (SELECT id FROM connectors WHERE org_id = ?)`,
		`INSERT OR IGNORE INTO ended_sessions (id, expires_at)
			SELECT id, expires_at FROM sessions WHERE org_id = ? AND expires_at > ` + fmt.Sprint(now()),
		// Resources hold on to their site (ON DELETE RESTRICT); remove them
		// before the cascade reaches the sites.
		"DELETE FROM resources WHERE org_id = ?",
		"DELETE FROM organizations WHERE id = ?",
	} {
		if _, err := tx.ExecContext(ctx, q, org.ID); err != nil {
			return c, err
		}
	}
	return c, tx.Commit()
}

func names(ctx context.Context, q queryer, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
