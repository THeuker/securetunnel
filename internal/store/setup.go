package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// Setup in the browser starts with a one-time link. Only one link and one
// setup session exist at a time; both are rows in meta, holding a hash and
// an expiry. A new one replaces the old.
const (
	metaSetupToken   = "setup_token"
	metaSetupSession = "setup_session"
)

// NewSetupToken makes the token of a new setup link, replacing the last.
func (s *Store) NewSetupToken(ctx context.Context, ttl time.Duration) (string, error) {
	return s.putSetupSecret(ctx, metaSetupToken, "setup", ttl)
}

// RedeemSetupToken trades a link's token, once, for a setup session.
func (s *Store) RedeemSetupToken(ctx context.Context, token string, ttl time.Duration) (string, error) {
	v, err := s.setupSecret(ctx, metaSetupToken, token)
	if err != nil {
		return "", err
	}
	// Whoever deletes this very row has the link.
	res, err := s.db.ExecContext(ctx, "DELETE FROM meta WHERE key = ? AND value = ?", metaSetupToken, v)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", ErrNotFound
	}
	return s.putSetupSecret(ctx, metaSetupSession, "sts", ttl)
}

// CheckSetupSession returns ErrNotFound unless token is the live session.
func (s *Store) CheckSetupSession(ctx context.Context, token string) error {
	_, err := s.setupSecret(ctx, metaSetupSession, token)
	return err
}

// EndSetup drops the setup session and any unused link.
func (s *Store) EndSetup(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM meta WHERE key IN (?, ?)", metaSetupToken, metaSetupSession)
	return err
}

func (s *Store) putSetupSecret(ctx context.Context, key, prefix string, ttl time.Duration) (string, error) {
	tok, stored := newExpiring(prefix, ttl)
	return tok, s.SetMeta(ctx, key, stored)
}

// newExpiring returns a secret and what to store of it: a hash and when it
// expires.
func newExpiring(prefix string, ttl time.Duration) (secret, stored string) {
	secret = NewSecret(prefix)
	return secret, hashSecret(secret) + " " + strconv.FormatInt(unix(now()).Add(ttl).Unix(), 10)
}

// NewSetupSecret makes a setup link's token for a database that does not
// exist yet; PutSetupToken puts its stored form there.
func NewSetupSecret(ttl time.Duration) (token, stored string) { return newExpiring("setup", ttl) }

// PutSetupToken installs a token made with NewSetupSecret.
func (s *Store) PutSetupToken(ctx context.Context, stored string) error {
	return s.SetMeta(ctx, metaSetupToken, stored)
}

func (s *Store) setupSecret(ctx context.Context, key, token string) (string, error) {
	v, err := s.GetMeta(ctx, key)
	if err != nil {
		return "", err
	}
	hash, exp, _ := strings.Cut(v, " ")
	until, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || token == "" || hash != hashSecret(token) || until <= now() {
		return "", ErrNotFound
	}
	return v, nil
}

// SetupAdmin makes the person who signed in through setup a staff admin:
// the account they are bound to, else the one with their email, else a new
// one. It rebinds an account bound to another identity, because a new
// application at the identity provider can give people new subjects. Only
// someone with access to the server gets here.
func (s *Store) SetupAdmin(ctx context.Context, subject, email, name string) (api.Admin, error) {
	if email == "" {
		email = subject // some providers send none; the subject identifies them
	}
	email = strings.ToLower(email)
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM admins WHERE org_id IS NULL AND (subject = ? OR email = ?)
		ORDER BY subject = ? DESC LIMIT 1`, subject, email, subject).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		a, err := s.AddAdmin(ctx, nil, email, api.RoleAdmin)
		if err != nil {
			return a, err
		}
		id = a.ID
	case err != nil:
		return api.Admin{}, err
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE admins SET subject = ?, name = ?, role = ?, last_login = ? WHERE id = ?",
		subject, name, api.RoleAdmin, now(), id); err != nil {
		return api.Admin{}, err
	}
	return s.GetAdmin(ctx, id)
}

// HasStaffSignIn says whether staff can sign in to the console: there is an
// identity provider and at least one staff admin.
func (s *Store) HasStaffSignIn(ctx context.Context) (bool, error) {
	var ok bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM provider_identity_provider)
		AND EXISTS (SELECT 1 FROM admins WHERE org_id IS NULL)`).Scan(&ok)
	return ok, err
}

// DeleteBootstrapToken deletes the token made at the first start.
func (s *Store) DeleteBootstrapToken(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM api_tokens WHERE name = 'bootstrap-admin' AND org_id IS NULL AND admin_id IS NULL")
	return err
}

// SetStaffSignIn sets whether an organization without its own identity
// provider signs in with the provider's.
func (s *Store) SetStaffSignIn(ctx context.Context, orgID string, on bool) error {
	_, err := s.db.ExecContext(ctx, "UPDATE organizations SET staff_sign_in = ? WHERE id = ?", on, orgID)
	return err
}

// SetTourSeen notes that an admin has seen the tour.
func (s *Store) SetTourSeen(ctx context.Context, adminID string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE admins SET tour_seen = 1 WHERE id = ?", adminID)
	return err
}

// Checklist looks at what exists, for the getting-started checklist.
func (s *Store) Checklist(ctx context.Context) (api.Checklist, error) {
	var c api.Checklist
	var dismissed int
	err := s.db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM connectors WHERE status = 'active' AND (tunnel_seen IS NOT NULL OR tunnels > 0)),
		EXISTS (SELECT 1 FROM resources),
		EXISTS (SELECT 1 FROM users),
		EXISTS (SELECT 1 FROM channels),
		(SELECT COUNT(*) FROM admins WHERE org_id IS NULL) > 1,
		(SELECT COUNT(*) FROM organizations) > 1,
		(SELECT COUNT(*) FROM meta WHERE key = 'checklist_dismissed' AND value = '1')`).
		Scan(&c.Network, &c.App, &c.User, &c.Notifications, &c.Staff, &c.Customer, &dismissed)
	c.Dismissed = dismissed > 0
	return c, err
}
