package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"
)

const (
	// GuestCodesPerHour is how many codes an address can ask an organization
	// for, and guestTries how often each can be tried. A code has 8 digits,
	// so guessing one takes years.
	GuestCodesPerHour = 10
	guestTries        = 5
)

var (
	ErrTooManyCodes = errors.New("too many codes asked for")
	ErrWrongCode    = errors.New("wrong code")
)

// GuestLogin is a request for a code.
type GuestLogin struct {
	OrgID, Email, Redirect string
}

// SaveGuestCode remembers a code for the browser that holds browser. An
// empty code is one that nobody can enter.
func (s *Store) SaveGuestCode(ctx context.Context, browser, code string, g GuestLogin, ttl time.Duration) error {
	hash := ""
	if code != "" {
		hash = hashSecret(browser + ":" + code)
	}
	t := now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO guest_codes (id_hash, code_hash, org_id, email, redirect, created_at, expires_at)
		SELECT ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM guest_codes WHERE org_id = ? AND email = ? AND created_at > ?) < ?`,
		hashSecret(browser), hash, g.OrgID, g.Email, g.Redirect, t, unix(t).Add(ttl).Unix(), g.OrgID, g.Email, unix(t).Add(-time.Hour).Unix(), GuestCodesPerHour)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTooManyCodes
	}
	return nil
}

// TryGuestCode checks a code and uses it up. With ErrWrongCode it can be
// tried again; ErrNotFound means there is nothing left to try.
func (s *Store) TryGuestCode(ctx context.Context, browser, code string) (GuestLogin, error) {
	var g GuestLogin
	var hash string
	id := hashSecret(browser)
	err := s.db.QueryRowContext(ctx, `UPDATE guest_codes SET tries = tries + 1 WHERE id_hash = ? AND expires_at > ? AND tries < ?
		RETURNING org_id, email, redirect, code_hash`, id, now(), guestTries).Scan(&g.OrgID, &g.Email, &g.Redirect, &hash)
	if err != nil {
		return g, mapErr(err)
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashSecret(browser+":"+code))) != 1 {
		return g, ErrWrongCode
	}
	// Whoever ends it first has used it.
	res, err := s.db.ExecContext(ctx, "UPDATE guest_codes SET expires_at = 0 WHERE id_hash = ? AND expires_at > 0", id)
	if err != nil {
		return g, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return g, ErrNotFound
	}
	return g, nil
}
