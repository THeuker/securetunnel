package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// --- identity providers ---

// PutIdentityProvider creates or replaces an organization's provider. An
// empty secret keeps the stored one.
func (s *Store) PutIdentityProvider(ctx context.Context, org api.Organization, p api.IdentityProvider) error {
	scopes := strings.Join(p.Scopes, " ")
	if scopes == "" {
		scopes = "openid email profile"
	}
	if p.GroupsClaim == "" {
		p.GroupsClaim = "groups"
	}
	if p.ClientSecret == "" {
		res, err := s.db.ExecContext(ctx, "UPDATE identity_providers SET issuer = ?, client_id = ?, scopes = ?, groups_claim = ?, secret_expires = ? WHERE org_id = ?",
			p.Issuer, p.ClientID, scopes, p.GroupsClaim, p.SecretExpires, org.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errors.New("client_secret is required")
		}
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO identity_providers (org_id, issuer, client_id, client_secret, scopes, groups_claim, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id) DO UPDATE SET issuer = excluded.issuer, client_id = excluded.client_id,
			client_secret = excluded.client_secret, scopes = excluded.scopes, groups_claim = excluded.groups_claim`,
		org.ID, p.Issuer, p.ClientID, p.ClientSecret, scopes, p.GroupsClaim, now())
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE identity_providers SET secret_expires = ? WHERE org_id = ?", p.SecretExpires, org.ID)
	return err
}

// IdentityProvider returns the provider with its secret.
func (s *Store) IdentityProvider(ctx context.Context, orgID string) (api.IdentityProvider, error) {
	var p api.IdentityProvider
	var scopes string
	var created int64
	err := s.db.QueryRowContext(ctx, "SELECT issuer, client_id, client_secret, scopes, groups_claim, created_at, secret_expires FROM identity_providers WHERE org_id = ?", orgID).
		Scan(&p.Issuer, &p.ClientID, &p.ClientSecret, &scopes, &p.GroupsClaim, &created, &p.SecretExpires)
	p.Scopes, p.CreatedAt, p.SecretSet = strings.Fields(scopes), unix(created), p.ClientSecret != ""
	return p, mapErr(err)
}

func (s *Store) DeleteIdentityProvider(ctx context.Context, orgID string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM identity_providers WHERE org_id = ?", orgID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- users and sessions ---

// UpsertUser records a sign-in and returns the user.
func (s *Store) UpsertUser(ctx context.Context, orgID, orgSlug, subject, email, name string, groups []string) (api.User, error) {
	u := api.User{Org: orgSlug, Subject: subject, Email: email, Name: name, Groups: groups}
	var created, last int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO users (id, org_id, subject, email, name, groups, created_at, last_login) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (org_id, subject) DO UPDATE SET email = excluded.email, name = excluded.name, groups = excluded.groups, last_login = excluded.last_login
		RETURNING id, created_at, last_login`,
		newID("usr"), orgID, subject, email, name, jsonList(groups), now(), now()).Scan(&u.ID, &created, &last)
	u.CreatedAt, u.LastLogin, u.Guest, u.PINFor = unix(created), unix(last), strings.HasPrefix(u.Subject, api.GuestSubject), api.PINResource(u.Subject)
	return u, err
}

func (s *Store) ListUsers(ctx context.Context, org api.Organization) ([]api.User, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, subject, email, name, groups, created_at, last_login FROM users WHERE org_id = ? ORDER BY email, subject", org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.User{}
	for rows.Next() {
		u := api.User{Org: org.Slug}
		var groups string
		var created, last int64
		if err := rows.Scan(&u.ID, &u.Subject, &u.Email, &u.Name, &groups, &created, &last); err != nil {
			return nil, err
		}
		u.Groups, u.CreatedAt, u.LastLogin = parseList(groups), unix(created), unix(last)
		u.Guest, u.PINFor = strings.HasPrefix(u.Subject, api.GuestSubject), api.PINResource(u.Subject)
		if u.Groups == nil {
			u.Groups = []string{}
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Session is a signed-in user's session with the user's details.
type Session struct {
	ID      string
	OrgID   string
	OrgSlug string
	User    api.User
	Expires time.Time
}

func (s *Store) CreateSession(ctx context.Context, orgID, userID string, ttl time.Duration) (string, time.Time, error) {
	id := NewSecret("ses")[:30]
	exp := unix(now()).Add(ttl)
	_, err := s.db.ExecContext(ctx, "INSERT INTO sessions (id, org_id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		id, orgID, userID, now(), exp.Unix())
	return id, exp, err
}

// ActiveSession returns a session that exists, is not revoked and has not
// expired.
func (s *Store) ActiveSession(ctx context.Context, id string) (Session, error) {
	var ss Session
	var groups string
	var exp int64
	err := s.db.QueryRowContext(ctx, `
		SELECT s.id, s.org_id, o.slug, s.expires_at, u.id, u.subject, u.email, u.name, u.groups
		FROM sessions s JOIN users u ON u.id = s.user_id JOIN organizations o ON o.id = s.org_id
		WHERE s.id = ? AND s.revoked = 0 AND s.expires_at > ?`, id, now()).
		Scan(&ss.ID, &ss.OrgID, &ss.OrgSlug, &exp, &ss.User.ID, &ss.User.Subject, &ss.User.Email, &ss.User.Name, &groups)
	ss.User.Guest = strings.HasPrefix(ss.User.Subject, api.GuestSubject)
	ss.Expires, ss.User.Groups, ss.User.Org = unix(exp), parseList(groups), ss.OrgSlug
	return ss, mapErr(err)
}

func (s *Store) RevokeSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET revoked = 1 WHERE id = ?", id)
	return err
}

// RevokeUserSessions signs a user out everywhere; it returns how many
// sessions it ended.
func (s *Store) RevokeUserSessions(ctx context.Context, org api.Organization, userID string) (int64, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE id = ? AND org_id = ?", userID, org.ID).Scan(&n); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrNotFound
	}
	res, err := s.db.ExecContext(ctx, "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND org_id = ? AND revoked = 0 AND expires_at > ?", userID, org.ID, now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokedSessions lists unexpired revoked session IDs, for edges: signed
// out or revoked, or of a deleted organization.
func (s *Store) RevokedSessions(ctx context.Context) ([]string, error) {
	t := now()
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM sessions WHERE revoked = 1 AND expires_at > ?
		UNION SELECT id FROM ended_sessions WHERE expires_at > ? ORDER BY id`, t, t)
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

// --- login states and one-time codes ---

type LoginState struct {
	OrgID, Nonce, Verifier, Redirect string
}

func (s *Store) SaveLoginState(ctx context.Context, state, browser string, ls LoginState, ttl time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO login_states (state_hash, browser_hash, org_id, nonce, verifier, redirect, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, hashSecret(state), hashSecret(browser), ls.OrgID, ls.Nonce, ls.Verifier, ls.Redirect, unix(now()).Add(ttl).Unix())
	return err
}

// TakeLoginState consumes a login state. It must be unexpired and started
// by the same browser.
func (s *Store) TakeLoginState(ctx context.Context, state, browser string) (LoginState, error) {
	var ls LoginState
	var bh string
	err := s.db.QueryRowContext(ctx, `DELETE FROM login_states WHERE state_hash = ? AND expires_at > ?
		RETURNING browser_hash, org_id, nonce, verifier, redirect`, hashSecret(state), now()).
		Scan(&bh, &ls.OrgID, &ls.Nonce, &ls.Verifier, &ls.Redirect)
	if err != nil {
		return ls, mapErr(err)
	}
	if bh != hashSecret(browser) {
		return LoginState{}, ErrNotFound
	}
	return ls, nil
}

// CreateAuthCode issues a one-time code that carries a session to host.
// challenge is the PKCE challenge of "st access login", empty for browsers.
func (s *Store) CreateAuthCode(ctx context.Context, sessionID, host, challenge string, ttl time.Duration) (string, error) {
	code := NewSecret("stl")
	_, err := s.db.ExecContext(ctx, "INSERT INTO auth_codes (code_hash, session_id, host, challenge, expires_at) VALUES (?, ?, ?, ?, ?)",
		hashSecret(code), sessionID, host, challenge, unix(now()).Add(ttl).Unix())
	return code, err
}

// RedeemAuthCode consumes a code issued for host and returns its session ID
// and the PKCE challenge it was issued with, empty for a browser sign-in.
func (s *Store) RedeemAuthCode(ctx context.Context, code, host string) (sid, challenge string, err error) {
	var h string
	err = s.db.QueryRowContext(ctx, "DELETE FROM auth_codes WHERE code_hash = ? AND expires_at > ? RETURNING session_id, host, challenge",
		hashSecret(code), now()).Scan(&sid, &h, &challenge)
	if err != nil {
		return "", "", mapErr(err)
	}
	if h != host {
		return "", "", ErrNotFound
	}
	return sid, challenge, nil
}

// PurgeExpired deletes expired login states, codes and sessions.
func (s *Store) PurgeExpired(ctx context.Context) error {
	for _, q := range []string{
		"DELETE FROM login_states WHERE expires_at <= ?",
		"DELETE FROM auth_codes WHERE expires_at <= ?",
		"DELETE FROM sessions WHERE expires_at <= ?",
		"DELETE FROM certificates WHERE not_after <= ?",
	} {
		if _, err := s.db.ExecContext(ctx, q, now()); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM guest_codes WHERE created_at <= ?", unix(now()).Add(-time.Hour).Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM pin_tries WHERE created_at <= ?", unix(now()).Add(-time.Hour).Unix()); err != nil {
		return err
	}
	s.purgeConsole(ctx)
	return s.PurgeAlerts(ctx, time.Now().AddDate(0, 0, -90))
}

// --- identity keys ---

// IdentityKey returns the organization's token signing key, creating it on
// first use.
func (s *Store) IdentityKey(ctx context.Context, orgID string) (string, *ecdsa.PrivateKey, error) {
	var kid, keyPEM string
	err := s.db.QueryRowContext(ctx, "SELECT kid, private_key FROM identity_keys WHERE org_id = ? ORDER BY created_at DESC LIMIT 1", orgID).Scan(&kid, &keyPEM)
	if errors.Is(err, sql.ErrNoRows) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return "", nil, err
		}
		kid = newID("key")
		keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		if _, err := s.db.ExecContext(ctx, "INSERT INTO identity_keys (kid, org_id, private_key, created_at) VALUES (?, ?, ?, ?)", kid, orgID, keyPEM, now()); err != nil {
			return "", nil, err
		}
		return kid, key, nil
	}
	if err != nil {
		return "", nil, err
	}
	key, err := ParseECKey(keyPEM)
	return kid, key, err
}

// AllIdentityKeys returns every organization's keys, for edges.
func (s *Store) AllIdentityKeys(ctx context.Context) ([]api.IdentityKey, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT o.slug, k.kid, k.private_key FROM identity_keys k JOIN organizations o ON o.id = k.org_id ORDER BY o.slug, k.created_at")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.IdentityKey{}
	for rows.Next() {
		var k api.IdentityKey
		if err := rows.Scan(&k.Org, &k.Kid, &k.PrivateKey); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// ParseECKey decodes a PKCS#8 PEM P-256 key.
func ParseECKey(keyPEM string) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(keyPEM))
	if b == nil {
		return nil, errors.New("identity key: no PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("identity key: not ECDSA")
	}
	return ek, nil
}
