package store

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

const (
	// Wrong PINs per hour, from one address and for a resource from
	// everywhere. A PIN has 8 digits or more, so with the second one,
	// guessing takes a century. Past it, nobody can enter the PIN for a
	// while; whoever already did stays in.
	PINTriesPerClient   = 20
	PINTriesPerResource = 100

	pinIterations = 600_000
)

var (
	ErrWrongPIN    = errors.New("wrong PIN")
	ErrTooManyPINs = errors.New("too many wrong PINs")
)

func derivePIN(pin, salt string) string {
	k, err := pbkdf2.Key(sha256.New, pin, []byte(salt), pinIterations, 32)
	if err != nil {
		panic(err) // only for impossible lengths
	}
	return hex.EncodeToString(k)
}

// hashPIN returns "salt:key".
func hashPIN(pin string) string {
	salt := rand.Text()
	return salt + ":" + derivePIN(pin, salt)
}

// newPIN hashes the PIN to set in r, if any, and gives it a new ID. It never
// leaves the PIN itself in r.
func newPIN(r *api.Resource) (hash string) {
	if r.PIN == "" {
		return ""
	}
	hash = hashPIN(r.PIN)
	r.PIN, r.PINID = "", newID("pin")
	return hash
}

// TryPIN checks the PIN of a resource for a client. The try counts before
// the check, so that many at once cannot get past the limit.
func (s *Store) TryPIN(ctx context.Context, r api.Resource, pin, client string) error {
	var hash string
	if err := s.db.QueryRowContext(ctx, "SELECT pin_hash FROM resources WHERE id = ? AND pin_id = ? AND pin_id <> ''", r.ID, r.PINID).Scan(&hash); err != nil {
		return mapErr(err)
	}
	t := now()
	since := unix(t).Add(-time.Hour).Unix()
	res, err := s.db.ExecContext(ctx, `INSERT INTO pin_tries (resource_id, client, created_at) SELECT ?, ?, ?
		WHERE (SELECT COUNT(*) FROM pin_tries WHERE resource_id = ? AND created_at > ?) < ?
		AND (SELECT COUNT(*) FROM pin_tries WHERE resource_id = ? AND created_at > ? AND client = ?) < ?`,
		r.ID, client, t, r.ID, since, PINTriesPerResource, r.ID, since, client, PINTriesPerClient)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTooManyPINs
	}
	salt, key, _ := strings.Cut(hash, ":")
	if subtle.ConstantTimeCompare([]byte(derivePIN(pin, salt)), []byte(key)) != 1 {
		return ErrWrongPIN
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM pin_tries WHERE id = ?", id)
	return err
}

// ForgetPINUser removes the user that stands for everyone who used a PIN,
// with their sessions, once the PIN is no longer in use.
func (s *Store) ForgetPINUser(ctx context.Context, org api.Organization, resource, pinID string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM users WHERE org_id = ? AND subject = ?", org.ID, api.PINSubject(resource, pinID))
	return err
}
