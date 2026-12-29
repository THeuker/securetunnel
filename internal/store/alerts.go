package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// --- what the alert rules look at ---

// ConnectorHealth is an active connector as the alert rules see it.
type ConnectorHealth struct {
	ID, OrgID, Org, Site, Name string
	LastSeen                   time.Time              // or when it was enrolled, if never
	Tunnels                    *int                   // nil until it reports them
	TunnelSeen                 time.Time              // last report with a tunnel, or when it was enrolled
	Edges                      map[string]EdgeTunnels // nil until it reports them
	CertNotAfter               time.Time
	ConfigError                string
}

func (s *Store) ConnectorHealth(ctx context.Context) ([]ConnectorHealth, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT c.id, c.org_id, o.slug, st.name, c.name, COALESCE(c.last_seen, c.created_at), c.tunnels,
			COALESCE(c.tunnel_seen, c.created_at), COALESCE(c.cert_not_after, 0), c.config_error, c.edge_tunnels
		FROM connectors c JOIN organizations o ON o.id = c.org_id JOIN sites st ON st.id = c.site_id
		WHERE c.status = 'active' ORDER BY o.slug, st.name, c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConnectorHealth
	for rows.Next() {
		var c ConnectorHealth
		var seen, tseen, notAfter int64
		var tunnels sql.NullInt64
		var edges string
		if err := rows.Scan(&c.ID, &c.OrgID, &c.Org, &c.Site, &c.Name, &seen, &tunnels, &tseen, &notAfter, &c.ConfigError, &edges); err != nil {
			return nil, err
		}
		c.Edges = parseEdgeTunnels(edges)
		c.LastSeen, c.TunnelSeen, c.CertNotAfter = unix(seen), unix(tseen), unix(notAfter)
		if tunnels.Valid {
			n := int(tunnels.Int64)
			c.Tunnels = &n
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// EdgeHealth is an active enrolled edge as the alert rules see it.
type EdgeHealth struct {
	ID, Name     string
	LastSeen     time.Time // or when it was enrolled, if never
	CertNotAfter time.Time // zero if none is left
	ConfigError  string
}

func (s *Store) EdgeHealth(ctx context.Context) ([]EdgeHealth, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.name, COALESCE(e.last_seen, e.created_at), e.config_error,
			COALESCE((SELECT MAX(not_after) FROM certificates WHERE subject_kind = 'edge' AND subject_id = e.id AND revoked = 0), 0)
		FROM edges e WHERE e.status = 'active' ORDER BY e.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EdgeHealth
	for rows.Next() {
		var e EdgeHealth
		var seen, notAfter int64
		if err := rows.Scan(&e.ID, &e.Name, &seen, &e.ConfigError, &notAfter); err != nil {
			return nil, err
		}
		e.LastSeen = unix(seen)
		if notAfter > 0 {
			e.CertNotAfter = unix(notAfter)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SecretExpiry is an identity provider whose secret has an expiry date.
// OrgID and Org are empty for the provider's own.
type SecretExpiry struct {
	OrgID, Org string
	Expires    string // YYYY-MM-DD
}

func (s *Store) SecretExpiries(ctx context.Context) ([]SecretExpiry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT i.org_id, o.slug, i.secret_expires FROM identity_providers i JOIN organizations o ON o.id = i.org_id WHERE i.secret_expires != ''
		UNION ALL SELECT '', '', secret_expires FROM provider_identity_provider WHERE secret_expires != ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretExpiry
	for rows.Next() {
		var e SecretExpiry
		if err := rows.Scan(&e.OrgID, &e.Org, &e.Expires); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- alerts ---

// Firing is an alert that a rule finds true now.
type Firing struct {
	OrgID, Kind, Subject, Label, Detail, Link string
}

// OpenAlert is an open alert's identity, for comparing with what fires.
type OpenAlert struct {
	ID            int64
	Kind, Subject string
	Detail        string
}

func (s *Store) OpenAlerts(ctx context.Context) ([]OpenAlert, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, kind, subject, detail FROM alerts WHERE resolved_at IS NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenAlert
	for rows.Next() {
		var a OpenAlert
		if err := rows.Scan(&a.ID, &a.Kind, &a.Subject, &a.Detail); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RaiseAlert opens an alert and queues it for every channel that wants it:
// the organization's and the provider's.
func (s *Store) RaiseAlert(ctx context.Context, f Firing) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var org sql.NullString
	if f.OrgID != "" {
		org = sql.NullString{String: f.OrgID, Valid: true}
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO alerts (org_id, kind, subject, label, detail, link, opened_at) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		org, f.Kind, f.Subject, f.Label, f.Detail, f.Link, now()).Scan(&id)
	if err != nil {
		return 0, mapErr(err)
	}
	if err := queue(ctx, tx, id, "opened", f.OrgID, f.Kind); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// UpdateAlertDetail changes what an open alert says, such as a secret
// that has now expired, without notifying again.
func (s *Store) UpdateAlertDetail(ctx context.Context, id int64, detail string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE alerts SET detail = ? WHERE id = ? AND resolved_at IS NULL", detail, id)
	return err
}

// ResolveAlert closes an open alert and queues the news.
func (s *Store) ResolveAlert(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var org sql.NullString
	var kind string
	err = tx.QueryRowContext(ctx, "UPDATE alerts SET resolved_at = ? WHERE id = ? AND resolved_at IS NULL RETURNING org_id, kind", now(), id).Scan(&org, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := queue(ctx, tx, id, "resolved", org.String, kind); err != nil {
		return err
	}
	return tx.Commit()
}

func queue(ctx context.Context, tx *sql.Tx, alertID int64, event, orgID, kind string) error {
	rows, err := tx.QueryContext(ctx, "SELECT id, kinds FROM channels WHERE org_id IS NULL OR org_id = ?", orgID)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id, kinds string
		if err := rows.Scan(&id, &kinds); err != nil {
			rows.Close()
			return err
		}
		if wants(kinds, kind) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, "INSERT INTO deliveries (channel_id, alert_id, event, next_at) VALUES (?, ?, ?, ?)", id, alertID, event, now()); err != nil {
			return err
		}
	}
	return rows.Err()
}

func wants(kinds, kind string) bool {
	list := parseList(kinds)
	if len(list) == 0 {
		return true
	}
	for _, k := range list {
		if k == kind {
			return true
		}
	}
	return false
}

const alertCols = `a.id, COALESCE(o.slug, ''), a.kind, a.subject, a.label, a.detail, a.link, a.opened_at, a.resolved_at`

func scanAlert(sc interface{ Scan(...any) error }) (api.Alert, error) {
	var a api.Alert
	var opened int64
	var resolved sql.NullInt64
	err := sc.Scan(&a.ID, &a.Org, &a.Kind, &a.Subject, &a.Label, &a.Detail, &a.Link, &opened, &resolved)
	a.OpenedAt, a.ResolvedAt = unix(opened), nullTime(resolved)
	return a, err
}

// ListAlerts returns open alerts first, then the newest resolved ones. org
// nil lists every organization's and the provider's own.
func (s *Store) ListAlerts(ctx context.Context, org *api.Organization, limit int) ([]api.Alert, error) {
	q := "SELECT " + alertCols + " FROM alerts a LEFT JOIN organizations o ON o.id = a.org_id"
	var args []any
	if org != nil {
		q += " WHERE a.org_id = ?"
		args = append(args, org.ID)
	}
	q += " ORDER BY a.resolved_at IS NOT NULL, COALESCE(a.resolved_at, a.opened_at) DESC, a.id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OpenAlertCounts counts open alerts per organization ID; "" is the
// provider's own.
func (s *Store) OpenAlertCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT COALESCE(org_id, ''), COUNT(*) FROM alerts WHERE resolved_at IS NULL GROUP BY 1")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// OpenAlertsByKind counts open alerts per kind, for metrics.
func (s *Store) OpenAlertsByKind(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT kind, COUNT(*) FROM alerts WHERE resolved_at IS NULL GROUP BY kind")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// PurgeAlerts removes alerts resolved before the cutoff.
func (s *Store) PurgeAlerts(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM alerts WHERE resolved_at IS NOT NULL AND resolved_at < ?", before.Unix())
	return err
}

// --- channels ---

const channelCols = "c.id, COALESCE(o.slug, ''), c.name, c.type, c.target, c.kinds, c.last_ok, c.last_error, c.last_error_at, c.created_at"

// Channel is a channel with its secrets, for sending.
type Channel struct {
	api.Channel
	Target, Secret string
}

func scanChannel(sc interface{ Scan(...any) error }) (Channel, error) {
	var c Channel
	var kinds string
	var ok, errAt sql.NullInt64
	var created int64
	err := sc.Scan(&c.ID, &c.Org, &c.Name, &c.Type, &c.Target, &kinds, &ok, &c.LastError, &errAt, &created)
	c.Kinds, c.LastOK, c.LastErrorAt, c.CreatedAt = parseList(kinds), nullTime(ok), nullTime(errAt), unix(created)
	return c, err
}

// CreateChannel adds a channel; org nil makes a provider channel.
func (s *Store) CreateChannel(ctx context.Context, org *api.Organization, c api.Channel, target, secret string) (api.Channel, error) {
	c.ID, c.CreatedAt = newID("ch"), unix(now())
	var orgID sql.NullString
	if org != nil {
		orgID, c.Org = sql.NullString{String: org.ID, Valid: true}, org.Slug
	}
	b, _ := json.Marshal(c.Kinds)
	if len(c.Kinds) == 0 {
		b = []byte("[]")
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO channels (id, org_id, name, type, target, secret, kinds, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		c.ID, orgID, c.Name, c.Type, target, secret, string(b), c.CreatedAt.Unix())
	return c, mapErr(err)
}

func channelScope(org *api.Organization) (string, []any) {
	if org == nil {
		return "c.org_id IS NULL", nil
	}
	return "c.org_id = ?", []any{org.ID}
}

// ListChannels lists an organization's channels, or with org nil the
// provider's.
func (s *Store) ListChannels(ctx context.Context, org *api.Organization) ([]Channel, error) {
	where, args := channelScope(org)
	rows, err := s.db.QueryContext(ctx, "SELECT "+channelCols+" FROM channels c LEFT JOIN organizations o ON o.id = c.org_id WHERE "+where+" ORDER BY c.name", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetChannel(ctx context.Context, org *api.Organization, id string) (Channel, error) {
	where, args := channelScope(org)
	c, err := scanChannel(s.db.QueryRowContext(ctx, "SELECT "+channelCols+" FROM channels c LEFT JOIN organizations o ON o.id = c.org_id WHERE "+where+" AND c.id = ?",
		append(args, id)...))
	if err == nil {
		err = s.db.QueryRowContext(ctx, "SELECT secret FROM channels WHERE id = ?", id).Scan(&c.Secret)
	}
	return c, mapErr(err)
}

func (s *Store) DeleteChannel(ctx context.Context, org *api.Organization, id string) error {
	q := "DELETE FROM channels WHERE id = ? AND org_id IS NULL"
	args := []any{id}
	if org != nil {
		q, args = "DELETE FROM channels WHERE id = ? AND org_id = ?", []any{id, org.ID}
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ChannelResult records how a send went.
func (s *Store) ChannelResult(ctx context.Context, id string, sendErr error) error {
	var err error
	if sendErr == nil {
		_, err = s.db.ExecContext(ctx, "UPDATE channels SET last_ok = ?, last_error = '', last_error_at = NULL WHERE id = ?", now(), id)
	} else {
		msg := sendErr.Error()
		if len(msg) > 300 {
			msg = msg[:300]
		}
		_, err = s.db.ExecContext(ctx, "UPDATE channels SET last_error = ?, last_error_at = ? WHERE id = ?", msg, now(), id)
	}
	return err
}

// --- deliveries ---

// Delivery is a notification to send now.
type Delivery struct {
	ID       int64
	Event    string
	Attempts int
	Channel  Channel
	Alert    api.Alert
}

// DueDeliveries returns notifications whose time has come, oldest first.
func (s *Store) DueDeliveries(ctx context.Context, limit int) ([]Delivery, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.event, d.attempts, d.channel_id, d.alert_id FROM deliveries d WHERE d.next_at <= ? ORDER BY d.next_at, d.id LIMIT ?`, now(), limit)
	if err != nil {
		return nil, err
	}
	type due struct {
		id, alert int64
		event     string
		attempts  int
		channel   string
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.event, &d.attempts, &d.channel, &d.alert); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []Delivery
	for _, d := range list {
		ch, err := scanChannel(s.db.QueryRowContext(ctx, "SELECT "+channelCols+" FROM channels c LEFT JOIN organizations o ON o.id = c.org_id WHERE c.id = ?", d.channel))
		if err != nil {
			continue // deleted since
		}
		if err := s.db.QueryRowContext(ctx, "SELECT secret FROM channels WHERE id = ?", d.channel).Scan(&ch.Secret); err != nil {
			continue
		}
		a, err := scanAlert(s.db.QueryRowContext(ctx, "SELECT "+alertCols+" FROM alerts a LEFT JOIN organizations o ON o.id = a.org_id WHERE a.id = ?", d.alert))
		if err != nil {
			continue
		}
		out = append(out, Delivery{ID: d.id, Event: d.event, Attempts: d.attempts, Channel: ch, Alert: a})
	}
	return out, nil
}

// DeliveryDone drops a sent notification.
func (s *Store) DeliveryDone(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM deliveries WHERE id = ?", id)
	return err
}

// DeliveryRetry counts a failed attempt and sets when to try again.
func (s *Store) DeliveryRetry(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE deliveries SET attempts = attempts + 1, next_at = ? WHERE id = ?", at.Unix(), id)
	return err
}
