package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// EdgeTunnels is what a connector last said about its tunnels to one edge.
type EdgeTunnels struct {
	N    int   `json:"n"`
	Seen int64 `json:"seen"` // when it last had one, or first heard of the edge
}

func parseEdgeTunnels(s string) map[string]EdgeTunnels {
	if s == "" {
		return nil
	}
	var out map[string]EdgeTunnels
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

func tunnelCounts(m map[string]EdgeTunnels) map[string]int {
	if m == nil {
		return nil
	}
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v.N
	}
	return out
}

func (s *Store) touchEdgeTunnels(ctx context.Context, id string, counts map[string]int) error {
	var old string
	if err := s.db.QueryRowContext(ctx, "SELECT edge_tunnels FROM connectors WHERE id = ?", id).Scan(&old); err != nil {
		return err
	}
	was, next := parseEdgeTunnels(old), map[string]EdgeTunnels{}
	for name, n := range counts {
		t, known := was[name]
		if n > 0 || !known {
			t.Seen = now()
		}
		t.N = n
		next[name] = t
	}
	b, _ := json.Marshal(next)
	_, err := s.db.ExecContext(ctx, "UPDATE connectors SET edge_tunnels = ? WHERE id = ?", string(b), id)
	return err
}

// SeenAt is Seen as a time.
func (t EdgeTunnels) SeenAt() time.Time { return unix(t.Seen) }

// SetEdgeAddress changes where connectors reach an enrolled edge.
func (s *Store) SetEdgeAddress(ctx context.Context, name, address string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE edges SET address = ? WHERE name = ? AND status = 'active'", address, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func splitHosts(v sql.NullString) *[]string {
	if !v.Valid {
		return nil
	}
	out := []string{}
	if v.String != "" {
		out = strings.Split(v.String, ",")
	}
	return &out
}
