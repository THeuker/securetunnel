// Package store keeps the control plane's state in SQLite (pure Go, no cgo).
// Tenant data is always read and written with an organization ID, so one
// organization's queries cannot touch another's rows.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/THeuker/securetunnel/internal/api"
	"github.com/THeuker/securetunnel/internal/tunnel"
)

//go:embed schema.sql
var schemaV1 string

//go:embed schema_v2.sql
var schemaV2 string

//go:embed schema_v3.sql
var schemaV3 string

//go:embed schema_v4.sql
var schemaV4 string

//go:embed schema_v5.sql
var schemaV5 string

//go:embed schema_v6.sql
var schemaV6 string

//go:embed schema_v7.sql
var schemaV7 string

//go:embed schema_v8.sql
var schemaV8 string

//go:embed schema_v9.sql
var schemaV9 string

//go:embed schema_v10.sql
var schemaV10 string

//go:embed schema_v11.sql
var schemaV11 string

//go:embed schema_v12.sql
var schemaV12 string

//go:embed schema_v13.sql
var schemaV13 string

//go:embed schema_v14.sql
var schemaV14 string

//go:embed schema_v15.sql
var schemaV15 string

//go:embed schema_v16.sql
var schemaV16 string

//go:embed schema_v17.sql
var schemaV17 string

//go:embed schema_v18.sql
var schemaV18 string

//go:embed schema_v19.sql
var schemaV19 string

//go:embed schema_v20.sql
var schemaV20 string

//go:embed schema_v21.sql
var schemaV21 string

//go:embed schema_v22.sql
var schemaV22 string

//go:embed schema_v23.sql
var schemaV23 string

//go:embed schema_v24.sql
var schemaV24 string

//go:embed schema_v25.sql
var schemaV25 string

// migrations[i] takes the schema from version i to i+1.
var migrations = []string{schemaV1, schemaV2, schemaV3, schemaV4, schemaV5, schemaV6, schemaV7, schemaV8, schemaV9, schemaV10, schemaV11, schemaV12, schemaV13, schemaV14, schemaV15, schemaV16, schemaV17, schemaV18, schemaV19, schemaV20, schemaV21, schemaV22, schemaV23, schemaV24, schemaV25}

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

// Store is the control plane database.
type Store struct{ db *sql.DB }

// Open opens (and if needed creates and migrates) the database at path.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite allows one writer; a single connection avoids SQLITE_BUSY churn.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Restore replaces the database at dbPath with the backup at from. The
// server must be stopped. The current database, with its -wal and -shm
// files, is renamed aside with the suffix it returns, never deleted.
func Restore(ctx context.Context, from, dbPath string) (aside string, err error) {
	v, err := checkCopy(ctx, from)
	if err != nil {
		return "", fmt.Errorf("%s: %w", from, err)
	}
	if v > len(migrations) {
		return "", fmt.Errorf("%s has schema version %d; this build knows up to %d: use the release it came from", from, v, len(migrations))
	}
	src, err := os.Open(from)
	if err != nil {
		return "", err
	}
	defer src.Close()
	tmp := dbPath + ".restoring"
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(dst, src)
	if err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	suffix := ".before-restore-" + time.Now().UTC().Format("20060102-150405")
	for _, ext := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(dbPath + ext); err == nil {
			if err := os.Rename(dbPath+ext, dbPath+ext+suffix); err != nil {
				os.Remove(tmp)
				return "", err
			}
			aside = dbPath + suffix
		}
	}
	if err := os.Rename(tmp, dbPath); err != nil {
		return "", err
	}
	return aside, nil
}

// checkCopy runs SQLite's integrity check on a database file, read-only,
// and returns its schema version.
func checkCopy(ctx context.Context, path string) (int, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var check string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); err != nil {
		return 0, fmt.Errorf("not a readable database: %w", err)
	}
	if check != "ok" {
		return 0, fmt.Errorf("failed its integrity check: %s", check)
	}
	var v int
	err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v)
	return v, err
}

// Ping checks that the database answers a query.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// Backup writes a consistent copy of the database at dbPath to out, which
// must not exist, while a server may be using it. The copy holds every
// secret the control plane has: the CA and signing keys, token hashes and
// identity provider secrets. It returns the copy's schema version.
func Backup(ctx context.Context, dbPath, out string) (int, error) {
	if _, err := os.Stat(dbPath); err != nil {
		return 0, err
	}
	// VACUUM INTO wants a new or empty file; create it owner-only first.
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	f.Close()
	ok := false
	defer func() {
		if !ok {
			os.Remove(out)
		}
	}()
	src, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return 0, err
	}
	defer src.Close()
	if _, err := src.ExecContext(ctx, "VACUUM INTO ?", out); err != nil {
		return 0, fmt.Errorf("copy: %w", err)
	}
	v, err := checkCopy(ctx, out)
	if err != nil {
		return 0, fmt.Errorf("the copy: %w", err)
	}
	ok = true
	return v, nil
}

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this binary (%d)", v, len(migrations))
	}
	for ; v < len(migrations); v++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migrate to v%d: %w", v+1, err)
		}
		if v == 0 {
			if _, err := tx.Exec("INSERT INTO meta (key, value) VALUES ('config_version', '1')"); err != nil {
				tx.Rollback()
				return err
			}
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// --- helpers ---

func newID(prefix string) string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return prefix + "_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

// NewSecret returns a random token with a readable prefix.
func NewSecret(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return prefix + "_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func now() int64 { return time.Now().Unix() }

func unix(v int64) time.Time { return time.Unix(v, 0).UTC() }

func nullTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := unix(v.Int64)
	return &t
}

func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case strings.Contains(err.Error(), "UNIQUE constraint failed"):
		return ErrConflict
	}
	return err
}

// --- meta and config version ---

func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	return v, mapErr(err)
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

// ConfigVersion is bumped by every change that affects edges or connectors.
func (s *Store) ConfigVersion(ctx context.Context) (int64, error) {
	v, err := s.GetMeta(ctx, "config_version")
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// BumpConfigVersion increments and returns the config version.
func (s *Store) BumpConfigVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx,
		"UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'config_version' RETURNING CAST(value AS INTEGER)").Scan(&v)
	return v, err
}

// --- organizations ---

func (s *Store) CreateOrg(ctx context.Context, slug, name string) (api.Organization, error) {
	o := api.Organization{ID: newID("org"), Slug: slug, Name: name, CreatedAt: unix(now())}
	_, err := s.db.ExecContext(ctx, "INSERT INTO organizations (id, slug, name, created_at) VALUES (?, ?, ?, ?)",
		o.ID, o.Slug, o.Name, o.CreatedAt.Unix())
	return o, mapErr(err)
}

func (s *Store) ListOrgs(ctx context.Context) ([]api.Organization, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, slug, name, created_at, staff_sign_in, office_ips,
		(SELECT COUNT(*) FROM alerts a WHERE a.org_id = organizations.id AND a.resolved_at IS NULL) FROM organizations ORDER BY slug`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Organization{}
	for rows.Next() {
		var o api.Organization
		var c int64
		var ips string
		if err := rows.Scan(&o.ID, &o.Slug, &o.Name, &c, &o.StaffSignIn, &ips, &o.OpenAlerts); err != nil {
			return nil, err
		}
		o.CreatedAt, o.OfficeIPs = unix(c), parseList(ips)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) GetOrg(ctx context.Context, slug string) (api.Organization, error) {
	return s.getOrg(ctx, "slug = ?", slug)
}

func (s *Store) GetOrgByID(ctx context.Context, id string) (api.Organization, error) {
	return s.getOrg(ctx, "id = ?", id)
}

func (s *Store) getOrg(ctx context.Context, where, arg string) (api.Organization, error) {
	var o api.Organization
	var c int64
	var ips string
	err := s.db.QueryRowContext(ctx, "SELECT id, slug, name, created_at, staff_sign_in, office_ips FROM organizations WHERE "+where, arg).
		Scan(&o.ID, &o.Slug, &o.Name, &c, &o.StaffSignIn, &ips)
	o.CreatedAt, o.OfficeIPs = unix(c), parseList(ips)
	return o, mapErr(err)
}

// --- sites ---

func (s *Store) CreateSite(ctx context.Context, org api.Organization, name string) (api.Site, error) {
	st := api.Site{ID: newID("site"), Org: org.Slug, Name: name, CreatedAt: unix(now())}
	_, err := s.db.ExecContext(ctx, "INSERT INTO sites (id, org_id, name, created_at) VALUES (?, ?, ?, ?)",
		st.ID, org.ID, st.Name, st.CreatedAt.Unix())
	return st, mapErr(err)
}

func (s *Store) ListSites(ctx context.Context, org api.Organization) ([]api.Site, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, created_at FROM sites WHERE org_id = ? ORDER BY name", org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Site{}
	for rows.Next() {
		st := api.Site{Org: org.Slug}
		var c int64
		if err := rows.Scan(&st.ID, &st.Name, &c); err != nil {
			return nil, err
		}
		st.CreatedAt = unix(c)
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) GetSite(ctx context.Context, org api.Organization, name string) (api.Site, error) {
	st := api.Site{Org: org.Slug}
	var c int64
	err := s.db.QueryRowContext(ctx, "SELECT id, name, created_at FROM sites WHERE org_id = ? AND name = ?", org.ID, name).
		Scan(&st.ID, &st.Name, &c)
	st.CreatedAt = unix(c)
	return st, mapErr(err)
}

// --- enrollment tokens ---

// TokenGrant is what a consumed enrollment token entitles its holder to.
type TokenGrant struct {
	Kind    string
	OrgID   string
	OrgSlug string
	SiteID  string
	Site    string
	Name    string
	Address string // of an edge
}

// CreateEnrollmentToken stores a one-time token and returns it in clear.
// org and site are empty for edge tokens.
func (s *Store) CreateEnrollmentToken(ctx context.Context, kind string, org *api.Organization, site *api.Site, name, address string, ttl time.Duration) (api.EnrollmentToken, error) {
	prefix := "ste"
	if kind == "connector" {
		prefix = "stc"
	}
	tok := api.EnrollmentToken{Token: NewSecret(prefix), Kind: kind, Name: name, ExpiresAt: unix(now()).Add(ttl)}
	var orgID, siteID sql.NullString
	if org != nil {
		orgID = sql.NullString{String: org.ID, Valid: true}
		tok.Org = org.Slug
	}
	if site != nil {
		siteID = sql.NullString{String: site.ID, Valid: true}
		tok.Site = site.Name
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO enrollment_tokens (id, token_hash, kind, org_id, site_id, name, address, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		newID("tok"), hashSecret(tok.Token), kind, orgID, siteID, name, address, tok.ExpiresAt.Unix(), now())
	return tok, mapErr(err)
}

// ConsumeEnrollmentToken marks a valid, unused, unexpired token as used and
// returns its grant. A token works exactly once.
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, token string) (TokenGrant, error) {
	var g TokenGrant
	var orgID, siteID sql.NullString
	err := s.db.QueryRowContext(ctx, `
		UPDATE enrollment_tokens SET used_at = ?
		WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
		RETURNING kind, org_id, site_id, name, address`, now(), hashSecret(token), now()).
		Scan(&g.Kind, &orgID, &siteID, &g.Name, &g.Address)
	if err != nil {
		return g, mapErr(err)
	}
	g.OrgID, g.SiteID = orgID.String, siteID.String
	if g.Kind == "connector" {
		err = s.db.QueryRowContext(ctx, "SELECT o.slug, s.name FROM sites s JOIN organizations o ON o.id = s.org_id WHERE s.id = ?", g.SiteID).
			Scan(&g.OrgSlug, &g.Site)
	}
	return g, mapErr(err)
}

// --- connectors and edges ---

// UpsertConnector creates the connector, or reactivates one with the same
// name in the site, and returns its ID.
func (s *Store) UpsertConnector(ctx context.Context, orgID, siteID, name string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO connectors (id, org_id, site_id, name, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)
		ON CONFLICT (site_id, name) DO UPDATE SET status = 'active'
		RETURNING id`, newID("con"), orgID, siteID, name, now()).Scan(&id)
	return id, err
}

// ConnectorRef identifies an enrolled connector.
type ConnectorRef struct {
	ID, OrgID, SiteID, Status string
}

func (s *Store) GetConnector(ctx context.Context, orgSlug, site, name string) (ConnectorRef, error) {
	var r ConnectorRef
	err := s.db.QueryRowContext(ctx, `
		SELECT c.id, c.org_id, c.site_id, c.status FROM connectors c
		JOIN sites s ON s.id = c.site_id JOIN organizations o ON o.id = c.org_id
		WHERE o.slug = ? AND s.name = ? AND c.name = ?`, orgSlug, site, name).Scan(&r.ID, &r.OrgID, &r.SiteID, &r.Status)
	return r, mapErr(err)
}

func (s *Store) ListConnectors(ctx context.Context, org api.Organization, site api.Site) ([]api.Connector, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, status, cert_not_after, last_seen, created_at, config_version, config_error, software_version, tunnels, edge_tunnels FROM connectors
		WHERE org_id = ? AND site_id = ? ORDER BY name`, org.ID, site.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Connector{}
	for rows.Next() {
		c := api.Connector{Org: org.Slug, Site: site.Name}
		var notAfter, seen, cv, tunnels sql.NullInt64
		var created int64
		var edges string
		if err := rows.Scan(&c.ID, &c.Name, &c.Status, &notAfter, &seen, &created, &cv, &c.ConfigError, &c.Version, &tunnels, &edges); err != nil {
			return nil, err
		}
		c.Edges = tunnelCounts(parseEdgeTunnels(edges))
		if tunnels.Valid {
			n := int(tunnels.Int64)
			c.Tunnels = &n
		}
		if cv.Valid {
			c.ConfigVersion = &cv.Int64
		}
		if notAfter.Valid {
			c.CertNotAfter = unix(notAfter.Int64)
		}
		c.LastSeen, c.CreatedAt = nullTime(seen), unix(created)
		out = append(out, c)
	}
	return out, rows.Err()
}

// RevokeConnector marks a connector and all its certificates revoked. Edges
// drop its tunnels at the next config push; renewal and the machine API
// refuse its certificates at once.
func (s *Store) RevokeConnector(ctx context.Context, org api.Organization, site api.Site, name string) error {
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT id FROM connectors WHERE org_id = ? AND site_id = ? AND name = ?", org.ID, site.ID, name).Scan(&id)
	if err != nil {
		return mapErr(err)
	}
	return s.revoke(ctx, "UPDATE connectors SET status = 'revoked' WHERE id = ?", "connector", id)
}

func (s *Store) revoke(ctx context.Context, statusSQL, kind, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, statusSQL, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE certificates SET revoked = 1 WHERE subject_kind = ? AND subject_id = ?", kind, id); err != nil {
		return err
	}
	return tx.Commit()
}

// AgentReport is what an edge or connector says about itself when it polls
// for config. Agents older than the report send none.
type AgentReport struct {
	ConfigVersion int64          // applied; -1 for none yet
	ConfigError   string         // why the newest config was rejected, if it was
	Version       string         // software version
	Tunnels       *int           // open tunnels to edges; connectors that report them
	EdgeTunnels   map[string]int // the same by edge
	NoCerts       *[]string      // hostnames an edge has no certificate for
}

func (s *Store) TouchConnector(ctx context.Context, id string, rep *AgentReport) error {
	return s.touch(ctx, "connectors", id, rep)
}

func (s *Store) touch(ctx context.Context, table, id string, rep *AgentReport) error {
	if rep == nil {
		_, err := s.db.ExecContext(ctx, "UPDATE "+table+" SET last_seen = ? WHERE id = ?", now(), id)
		return err
	}
	var v sql.NullInt64
	if rep.ConfigVersion >= 0 {
		v = sql.NullInt64{Int64: rep.ConfigVersion, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, "UPDATE "+table+" SET last_seen = ?, config_version = ?, config_error = ?, software_version = ? WHERE id = ?",
		now(), v, rep.ConfigError, rep.Version, id)
	if err == nil && rep.NoCerts != nil && table == "edges" {
		_, err = s.db.ExecContext(ctx, "UPDATE edges SET no_certs = ? WHERE id = ?", strings.Join(*rep.NoCerts, ","), id)
	}
	if err == nil && rep.EdgeTunnels != nil && table == "connectors" {
		err = s.touchEdgeTunnels(ctx, id, rep.EdgeTunnels)
	}
	if err != nil || rep.Tunnels == nil || table != "connectors" {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE connectors SET tunnels = ?, tunnel_seen = CASE WHEN ? > 0 THEN ? ELSE tunnel_seen END WHERE id = ?",
		*rep.Tunnels, *rep.Tunnels, now(), id)
	return err
}

func (s *Store) UpsertEdge(ctx context.Context, name, address string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO edges (id, name, address, status, created_at) VALUES (?, ?, ?, 'active', ?)
		ON CONFLICT (name) DO UPDATE SET status = 'active', no_certs = NULL, address = CASE excluded.address WHEN '' THEN address ELSE excluded.address END
		RETURNING id`, newID("edge"), name, address, now()).Scan(&id)
	return id, err
}

func (s *Store) GetEdge(ctx context.Context, name string) (id, status string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT id, status FROM edges WHERE name = ?", name).Scan(&id, &status)
	return id, status, mapErr(err)
}

func (s *Store) ListEdges(ctx context.Context) ([]api.Edge, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, status, last_seen, created_at, config_version, config_error, software_version, address, no_certs FROM edges ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Edge{}
	for rows.Next() {
		var e api.Edge
		var seen, cv sql.NullInt64
		var created int64
		var noCerts sql.NullString
		if err := rows.Scan(&e.ID, &e.Name, &e.Status, &seen, &created, &cv, &e.ConfigError, &e.Version, &e.Address, &noCerts); err != nil {
			return nil, err
		}
		if cv.Valid {
			e.ConfigVersion = &cv.Int64
		}
		e.NoCertificates = splitHosts(noCerts)
		e.LastSeen, e.CreatedAt = nullTime(seen), unix(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) RevokeEdge(ctx context.Context, name string) error {
	id, _, err := s.GetEdge(ctx, name)
	if err != nil {
		return err
	}
	return s.revoke(ctx, "UPDATE edges SET status = 'revoked' WHERE id = ?", "edge", id)
}

func (s *Store) TouchEdge(ctx context.Context, id string, rep *AgentReport) error {
	return s.touch(ctx, "edges", id, rep)
}

// RecordCertificate remembers an issued client certificate.
func (s *Store) RecordCertificate(ctx context.Context, serial, kind, subjectID string, notAfter time.Time) error {
	if _, err := s.db.ExecContext(ctx, "INSERT INTO certificates (serial, subject_kind, subject_id, not_after) VALUES (?, ?, ?, ?)",
		serial, kind, subjectID, notAfter.Unix()); err != nil {
		return err
	}
	if kind == "connector" {
		_, err := s.db.ExecContext(ctx, "UPDATE connectors SET cert_not_after = ? WHERE id = ?", notAfter.Unix(), subjectID)
		return err
	}
	return nil
}

// RevokedSerials lists unexpired revoked certificates.
func (s *Store) RevokedSerials(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT serial FROM certificates WHERE revoked = 1 AND not_after > ? ORDER BY serial", now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// CertificateUsable reports whether serial was issued here to the given
// subject and is not revoked.
func (s *Store) CertificateUsable(ctx context.Context, serial, kind, subjectID string) (bool, error) {
	var revoked int
	err := s.db.QueryRowContext(ctx, "SELECT revoked FROM certificates WHERE serial = ? AND subject_kind = ? AND subject_id = ?",
		serial, kind, subjectID).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && revoked == 0, err
}

// --- resources ---

func (s *Store) CreateResource(ctx context.Context, org api.Organization, site api.Site, r api.Resource) (api.Resource, error) {
	r.ID, r.Org, r.Site, r.CreatedAt = newID("res"), org.Slug, site.Name, unix(now())
	r.PINID = ""
	pinHash := newPIN(&r)
	var host sql.NullString
	if r.Hostname != "" {
		host = sql.NullString{String: r.Hostname, Valid: true}
	}
	port, udpPort := ports(r)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO resources (id, org_id, site_id, name, type, hostname, listen_port, udp_port, target, scheme, server_name, insecure_skip_verify,
			access, allow_emails, allow_domains, allow_groups, allow_service_tokens, allow_ips, policy_only, rate_limit, allow_guests, pin_id, pin_hash, label, share_connections, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, org.ID, site.ID, r.Name, r.Type, host, port, udpPort, r.Target, r.Scheme, r.ServerName, r.InsecureSkipVerify,
		r.Access, jsonList(r.AllowEmails), jsonList(r.AllowDomains), jsonList(r.AllowGroups), jsonList(r.AllowServiceTokens), jsonList(r.AllowIPs), r.PolicyOnly, r.RateLimit, jsonList(r.AllowGuests), r.PINID, pinHash, r.Label, r.ShareConnections, r.CreatedAt.Unix())
	return r, mapErr(err)
}

// ports are a resource's listen_port and udp_port columns.
func ports(r api.Resource) (tcp, udp sql.NullInt64) {
	p := sql.NullInt64{Int64: int64(r.ListenPort), Valid: r.ListenPort != 0}
	if r.Type == "udp" {
		return tcp, p
	}
	return p, udp
}

func jsonList(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func parseList(s string) []string {
	var v []string
	_ = json.Unmarshal([]byte(s), &v)
	if len(v) == 0 {
		return nil
	}
	return v
}

const resourceCols = `r.id, o.slug, s.name, r.name, r.type, r.hostname, COALESCE(r.listen_port, r.udp_port), r.target, r.scheme, r.server_name, r.insecure_skip_verify,
	r.access, r.allow_emails, r.allow_domains, r.allow_groups, r.allow_service_tokens, r.allow_ips, r.policy_only, r.rate_limit, r.allow_guests, r.pin_id, r.label, r.share_connections, r.created_at`

const resourceFrom = `FROM resources r JOIN organizations o ON o.id = r.org_id JOIN sites s ON s.id = r.site_id`

func scanResources(rows *sql.Rows) ([]api.Resource, error) {
	defer rows.Close()
	out := []api.Resource{}
	for rows.Next() {
		var r api.Resource
		var host sql.NullString
		var port sql.NullInt64
		var created int64
		var emails, domains, groups, tokens, ips, guests string
		if err := rows.Scan(&r.ID, &r.Org, &r.Site, &r.Name, &r.Type, &host, &port, &r.Target, &r.Scheme, &r.ServerName, &r.InsecureSkipVerify,
			&r.Access, &emails, &domains, &groups, &tokens, &ips, &r.PolicyOnly, &r.RateLimit, &guests, &r.PINID, &r.Label, &r.ShareConnections, &created); err != nil {
			return nil, err
		}
		r.Hostname, r.ListenPort, r.CreatedAt = host.String, int(port.Int64), unix(created)
		r.AllowEmails, r.AllowDomains, r.AllowGroups = parseList(emails), parseList(domains), parseList(groups)
		r.AllowServiceTokens, r.AllowIPs, r.AllowGuests = parseList(tokens), parseList(ips), parseList(guests)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListResources(ctx context.Context, org api.Organization) ([]api.Resource, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+resourceCols+" "+resourceFrom+" WHERE r.org_id = ? ORDER BY CASE r.label WHEN '' THEN r.name ELSE r.label END COLLATE NOCASE, r.name", org.ID)
	if err != nil {
		return nil, err
	}
	return scanResources(rows)
}

// AllResources is every resource of every organization, for edge configs.
func (s *Store) AllResources(ctx context.Context) ([]api.Resource, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+resourceCols+" "+resourceFrom+" ORDER BY o.slug, r.name")
	if err != nil {
		return nil, err
	}
	return scanResources(rows)
}

// ResourceByHostname finds the HTTP resource served on host, in any org.
func (s *Store) ResourceByHostname(ctx context.Context, host string) (api.Resource, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+resourceCols+" "+resourceFrom+" WHERE r.hostname = ?", host)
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

func (s *Store) DeleteResource(ctx context.Context, org api.Organization, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM resources WHERE org_id = ? AND name = ?", org.ID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SiteTargets lists the distinct targets of a site's resources: the site's
// connector allowlist, with UDP targets marked as such.
func (s *Store) SiteTargets(ctx context.Context, orgID, siteID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT DISTINCT CASE type WHEN 'udp' THEN ? ELSE '' END || target AS t FROM resources WHERE org_id = ? AND site_id = ? ORDER BY t", tunnel.UDPTarget(""), orgID, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// --- API tokens ---

// --- audit ---

func (s *Store) Audit(ctx context.Context, actor, orgID, action, target, detail string) error {
	var org sql.NullString
	if orgID != "" {
		org = sql.NullString{String: orgID, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO audit_events (time, actor, org_id, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)",
		now(), actor, org, action, target, detail)
	return err
}

// ListAudit returns the newest events first; org nil means all organizations.
func (s *Store) ListAudit(ctx context.Context, org *api.Organization, limit int) ([]api.AuditEvent, error) {
	q := "SELECT a.id, a.time, a.actor, COALESCE(o.slug, ''), a.action, a.target, a.detail FROM audit_events a LEFT JOIN organizations o ON o.id = a.org_id"
	args := []any{}
	if org != nil {
		q += " WHERE a.org_id = ?"
		args = append(args, org.ID)
	}
	q += " ORDER BY a.id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.AuditEvent{}
	for rows.Next() {
		var e api.AuditEvent
		var t int64
		if err := rows.Scan(&e.ID, &t, &e.Actor, &e.Org, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		e.Time = unix(t)
		out = append(out, e)
	}
	return out, rows.Err()
}
