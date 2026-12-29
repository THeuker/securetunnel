package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// maxAccessRows is how many rows of the access log an organization keeps,
// however recent they are.
const maxAccessRows = 200_000

// AddAccess records edges' access events. The same event reported again in
// its minute, also by another edge, adds to its count. Events of unknown
// organizations are skipped: they may just have been deleted.
func (s *Store) AddAccess(ctx context.Context, events []api.AccessEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	orgs := map[string]string{}
	for _, e := range events {
		org, known := orgs[e.Org]
		if !known {
			err := tx.QueryRowContext(ctx, "SELECT id FROM organizations WHERE slug = ?", e.Org).Scan(&org)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			orgs[e.Org] = org
		}
		if org == "" {
			continue
		}
		t := min(e.Time.Unix(), now())
		until := max(t, min(e.Until.Unix(), now()))
		// As on the edge: requests that went well are one row, whatever
		// their status and method.
		status, method := e.Status, e.Method
		if e.Outcome == api.AccessOpened && e.Status < 400 {
			status, method = 0, ""
		}
		k, _ := json.Marshal([]any{e.Resource, e.Who, e.Client, e.Outcome, e.Reason, status, method})
		h := sha256.Sum256(k)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO access_log (org_id, minute, hash, time, until, resource, who, client, outcome, reason, status, method, path, count, millis)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (org_id, minute, hash) DO UPDATE SET
				time = MIN(time, excluded.time), until = MAX(until, excluded.until),
				count = count + excluded.count, millis = MAX(millis, excluded.millis)`,
			org, t/60, hex.EncodeToString(h[:16]), t, until, e.Resource, e.Who, e.Client, e.Outcome, e.Reason, e.Status, e.Method, e.Path,
			max(e.Count, 1), max(e.Millis, 0)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AccessFilter narrows ListAccess; empty fields match everything.
type AccessFilter struct {
	Resource, Outcome string
	Text              string // in who, client, resource or its label, path or reason
	Limit             int
}

// ListAccess returns an organization's newest access events first.
func (s *Store) ListAccess(ctx context.Context, org api.Organization, f AccessFilter) ([]api.AccessEvent, error) {
	q := "SELECT id, time, until, resource, who, client, outcome, reason, status, method, path, count, millis FROM access_log WHERE org_id = ?"
	args := []any{org.ID}
	if f.Resource != "" {
		q += " AND resource = ?"
		args = append(args, f.Resource)
	}
	if f.Outcome != "" {
		q += " AND outcome = ?"
		args = append(args, f.Outcome)
	}
	if f.Text != "" {
		q += ` AND ((who || ' ' || client || ' ' || resource || ' ' || path || ' ' || reason) LIKE ? ESCAPE '\'
			OR resource IN (SELECT name FROM resources WHERE org_id = ? AND label LIKE ? ESCAPE '\'))`
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(f.Text) + "%"
		args = append(args, like, org.ID, like)
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.AccessEvent{}
	for rows.Next() {
		var e api.AccessEvent
		var t, until int64
		if err := rows.Scan(&e.ID, &t, &until, &e.Resource, &e.Who, &e.Client, &e.Outcome, &e.Reason, &e.Status, &e.Method, &e.Path, &e.Count, &e.Millis); err != nil {
			return nil, err
		}
		e.Time, e.Until = unix(t), unix(until)
		out = append(out, e)
	}
	return out, rows.Err()
}

// PurgeAccess removes access events from before the cutoff, and each
// organization's oldest ones past keep.
func (s *Store) PurgeAccess(ctx context.Context, before time.Time, keep int) error {
	if keep <= 0 {
		keep = maxAccessRows
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM access_log WHERE minute < ?", before.Unix()/60); err != nil {
		return err
	}
	orgs, err := s.ListOrgs(ctx)
	if err != nil {
		return err
	}
	for _, o := range orgs {
		// Nothing to delete when it has no more than keep: then the inner
		// query is NULL.
		if _, err := s.db.ExecContext(ctx, `DELETE FROM access_log WHERE org_id = ? AND id <=
			(SELECT id FROM access_log WHERE org_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`, o.ID, o.ID, keep); err != nil {
			return err
		}
	}
	return nil
}
