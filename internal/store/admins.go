package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/THeuker/securetunnel/internal/api"
)

// --- admins ---

func orgParam(org *api.Organization) sql.NullString {
	if org == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: org.ID, Valid: true}
}

// AddAdmin registers an admin by email; org nil means provider staff.
func (s *Store) AddAdmin(ctx context.Context, org *api.Organization, email, role string) (api.Admin, error) {
	a := api.Admin{ID: newID("adm"), Email: strings.ToLower(email), Role: role, CreatedAt: unix(now())}
	if org != nil {
		a.Org = org.Slug
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO admins (id, org_id, email, role, created_at) VALUES (?, ?, ?, ?, ?)",
		a.ID, orgParam(org), a.Email, role, a.CreatedAt.Unix())
	return a, mapErr(err)
}

const adminCols = `a.id, COALESCE(o.slug, ''), a.email, a.role, a.name, a.subject != '', a.created_at, a.last_login, a.tour_seen`

func (s *Store) scanAdmins(ctx context.Context, where string, args ...any) ([]api.Admin, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+adminCols+" FROM admins a LEFT JOIN organizations o ON o.id = a.org_id WHERE "+where+" ORDER BY a.email", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.Admin{}
	for rows.Next() {
		var a api.Admin
		var created int64
		var last sql.NullInt64
		if err := rows.Scan(&a.ID, &a.Org, &a.Email, &a.Role, &a.Name, &a.Bound, &created, &last, &a.TourSeen); err != nil {
			return nil, err
		}
		a.CreatedAt = unix(created)
		if last.Valid {
			a.LastLogin = unix(last.Int64)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListAdmins(ctx context.Context, org *api.Organization) ([]api.Admin, error) {
	if org == nil {
		return s.scanAdmins(ctx, "a.org_id IS NULL")
	}
	return s.scanAdmins(ctx, "a.org_id = ?", org.ID)
}

func (s *Store) GetAdmin(ctx context.Context, id string) (api.Admin, error) {
	list, err := s.scanAdmins(ctx, "a.id = ?", id)
	if err != nil {
		return api.Admin{}, err
	}
	if len(list) == 0 {
		return api.Admin{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Store) SetAdminRole(ctx context.Context, id, role string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE admins SET role = ? WHERE id = ?", role, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteAdmin removes an admin with their sessions and personal tokens.
func (s *Store) DeleteAdmin(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM admins WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ErrAdminMismatch means the account is bound to another identity.
var ErrAdminMismatch = errors.New("admin account belongs to another identity")

// AdminSignIn finds the admin for a verified sign-in in a scope. An account
// is matched by subject once bound; before that by verified email, and the
// first sign-in binds it.
func (s *Store) AdminSignIn(ctx context.Context, orgID, subject, email, name string) (api.Admin, error) {
	scope, arg := "a.org_id IS NULL", []any{}
	if orgID != "" {
		scope, arg = "a.org_id = ?", []any{orgID}
	}
	bound, err := s.scanAdmins(ctx, scope+" AND a.subject = ?", append(arg, subject)...)
	if err != nil {
		return api.Admin{}, err
	}
	var a api.Admin
	switch {
	case len(bound) == 1:
		a = bound[0]
		_, err = s.db.ExecContext(ctx, "UPDATE admins SET name = ?, last_login = ? WHERE id = ?", name, now(), a.ID)
	case email == "":
		return api.Admin{}, ErrNotFound
	default:
		var id, have string
		err = s.db.QueryRowContext(ctx, "SELECT a.id, a.subject FROM admins a WHERE "+scope+" AND a.email = ?",
			append(arg, strings.ToLower(email))...).Scan(&id, &have)
		if err != nil {
			return api.Admin{}, mapErr(err)
		}
		if have != "" {
			return api.Admin{}, ErrAdminMismatch
		}
		_, err = s.db.ExecContext(ctx, "UPDATE admins SET subject = ?, name = ?, last_login = ? WHERE id = ? AND subject = ''", subject, name, now(), id)
		a.ID = id
	}
	if err != nil {
		return api.Admin{}, err
	}
	return s.GetAdmin(ctx, a.ID)
}

// --- admin sessions ---

// SignIn is how an admin signed in, as the identity provider said.
type SignIn struct {
	Methods []string
	MFA     bool
}

func (s *Store) CreateAdminSession(ctx context.Context, adminID string, how SignIn, ttl time.Duration) (string, time.Time, error) {
	tok := NewSecret("stc")
	exp := unix(now()).Add(ttl)
	_, err := s.db.ExecContext(ctx, "INSERT INTO admin_sessions (id_hash, admin_id, created_at, expires_at, amr, mfa) VALUES (?, ?, ?, ?, ?, ?)",
		hashSecret(tok), adminID, now(), exp.Unix(), strings.Join(how.Methods, " "), how.MFA)
	return tok, exp, err
}

// AdminSession returns the admin of a live session and how they signed in.
func (s *Store) AdminSession(ctx context.Context, token string) (api.Admin, SignIn, error) {
	var id, amr string
	var how SignIn
	err := s.db.QueryRowContext(ctx, "SELECT admin_id, amr, mfa FROM admin_sessions WHERE id_hash = ? AND expires_at > ?", hashSecret(token), now()).Scan(&id, &amr, &how.MFA)
	if err != nil {
		return api.Admin{}, how, mapErr(err)
	}
	how.Methods = strings.Fields(amr)
	a, err := s.GetAdmin(ctx, id)
	return a, how, err
}

// adminsSigningIn selects the admins who sign in with an organization's
// identity provider, or with org nil the provider's: staff, and the admins
// of organizations that use staff sign-in.
func adminsSigningIn(org *api.Organization) (query string, args []any) {
	if org != nil {
		return "SELECT id FROM admins WHERE org_id = ?", []any{org.ID}
	}
	return `SELECT id FROM admins WHERE org_id IS NULL OR org_id IN (
		SELECT id FROM organizations WHERE staff_sign_in != 0 AND id NOT IN (SELECT org_id FROM identity_providers))`, nil
}

// RequireMFA sets whether admins must sign in with MFA at an organization's
// identity provider, or with org nil the provider's. Turning it on ends what
// admins signed in to without it: sessions, and all personal tokens, which do
// not say how their admin signed in.
func (s *Store) RequireMFA(ctx context.Context, org *api.Organization, on bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	set, args := "UPDATE provider_identity_provider SET require_mfa = ? WHERE id = 1", []any{on}
	if org != nil {
		set, args = "UPDATE identity_providers SET require_mfa = ? WHERE org_id = ?", []any{on, org.ID}
	}
	res, err := tx.ExecContext(ctx, set, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if on {
		admins, args := adminsSigningIn(org)
		for _, q := range []string{
			"DELETE FROM admin_sessions WHERE mfa = 0 AND admin_id IN (" + admins + ")",
			"DELETE FROM api_tokens WHERE admin_id IN (" + admins + ")",
			"DELETE FROM cli_codes WHERE admin_id IN (" + admins + ")",
		} {
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// ForgetMFA drops what sessions say about MFA, after another identity
// provider took over: what the last one said is no sign that this one can.
func (s *Store) ForgetMFA(ctx context.Context, org *api.Organization) error {
	admins, args := adminsSigningIn(org)
	_, err := s.db.ExecContext(ctx, "UPDATE admin_sessions SET amr = '', mfa = 0 WHERE admin_id IN ("+admins+")", args...)
	return err
}

func (s *Store) EndAdminSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE id_hash = ?", hashSecret(token))
	return err
}

// --- API tokens ---

// CreateAPIToken makes a provider-wide admin token (the bootstrap token).
func (s *Store) CreateAPIToken(ctx context.Context, name string) (string, error) {
	t, err := s.NewAPIToken(ctx, api.APIToken{Name: name, Role: api.RoleAdmin}, nil, "", 0)
	return t.Token, err
}

// NewAPIToken creates a token in org (nil: provider-wide). With adminID it
// is that admin's personal token. ttl 0 means no expiry.
func (s *Store) NewAPIToken(ctx context.Context, t api.APIToken, org *api.Organization, adminID string, ttl time.Duration) (api.APIToken, error) {
	t.ID, t.Token, t.CreatedAt = newID("apitok"), NewSecret("sta"), unix(now())
	var exp sql.NullInt64
	if ttl > 0 {
		t.ExpiresAt = t.CreatedAt.Add(ttl)
		exp = sql.NullInt64{Int64: t.ExpiresAt.Unix(), Valid: true}
	}
	admin := sql.NullString{String: adminID, Valid: adminID != ""}
	if org != nil {
		t.Org = org.Slug
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO api_tokens (id, token_hash, name, created_at, org_id, role, admin_id, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, t.ID, hashSecret(t.Token), t.Name, now(), orgParam(org), t.Role, admin, exp)
	return t, mapErr(err)
}

// APITokenGrant is what a valid API token may do.
type APITokenGrant struct {
	Token   api.APIToken
	OrgID   string // "" for provider scope
	AdminID string
}

// CheckAPIToken validates a token and records its use.
func (s *Store) CheckAPIToken(ctx context.Context, token string) (APITokenGrant, error) {
	var g APITokenGrant
	var org, admin sql.NullString
	var exp sql.NullInt64
	err := s.db.QueryRowContext(ctx, `UPDATE api_tokens SET last_used = ? WHERE token_hash = ? AND (expires_at IS NULL OR expires_at > ?)
		RETURNING id, name, org_id, role, admin_id, expires_at`, now(), hashSecret(token), now()).
		Scan(&g.Token.ID, &g.Token.Name, &org, &g.Token.Role, &admin, &exp)
	if err != nil {
		return g, mapErr(err)
	}
	g.OrgID, g.AdminID = org.String, admin.String
	if exp.Valid {
		g.Token.ExpiresAt = unix(exp.Int64)
	}
	return g, nil
}

// ListAPITokens lists tokens of a scope (org nil: provider-wide), including
// personal tokens of that scope's admins.
func (s *Store) ListAPITokens(ctx context.Context, org *api.Organization) ([]api.APIToken, error) {
	q := `SELECT t.id, t.name, COALESCE(o.slug, ''), t.role, COALESCE(a.email, ''), t.expires_at, t.created_at, t.last_used
		FROM api_tokens t LEFT JOIN admins a ON a.id = t.admin_id LEFT JOIN organizations o ON o.id = COALESCE(t.org_id, a.org_id) WHERE `
	args := []any{}
	if org == nil {
		q += "COALESCE(t.org_id, a.org_id) IS NULL"
	} else {
		q += "COALESCE(t.org_id, a.org_id) = ?"
		args = append(args, org.ID)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY t.created_at", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []api.APIToken{}
	for rows.Next() {
		var t api.APIToken
		var exp, used sql.NullInt64
		var created int64
		if err := rows.Scan(&t.ID, &t.Name, &t.Org, &t.Role, &t.Admin, &exp, &created, &used); err != nil {
			return nil, err
		}
		if t.Admin != "" {
			t.Role = "" // acts with the admin's current role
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

// DeleteAPIToken deletes a token of a scope.
func (s *Store) DeleteAPIToken(ctx context.Context, org *api.Organization, id string) error {
	q := `DELETE FROM api_tokens WHERE id = ? AND id IN (SELECT t.id FROM api_tokens t LEFT JOIN admins a ON a.id = t.admin_id WHERE `
	args := []any{id}
	if org == nil {
		q += "COALESCE(t.org_id, a.org_id) IS NULL)"
	} else {
		q += "COALESCE(t.org_id, a.org_id) = ?)"
		args = append(args, org.ID)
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

// --- the provider's identity provider ---

func (s *Store) PutProviderIdentityProvider(ctx context.Context, p api.IdentityProvider) error {
	scopes := strings.Join(p.Scopes, " ")
	if scopes == "" {
		scopes = "openid email profile"
	}
	if p.GroupsClaim == "" {
		p.GroupsClaim = "groups"
	}
	if p.ClientSecret == "" {
		res, err := s.db.ExecContext(ctx, "UPDATE provider_identity_provider SET issuer = ?, client_id = ?, scopes = ?, groups_claim = ?, secret_expires = ? WHERE id = 1",
			p.Issuer, p.ClientID, scopes, p.GroupsClaim, p.SecretExpires)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errors.New("client_secret is required")
		}
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO provider_identity_provider (id, issuer, client_id, client_secret, scopes, groups_claim, created_at) VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET issuer = excluded.issuer, client_id = excluded.client_id,
			client_secret = excluded.client_secret, scopes = excluded.scopes, groups_claim = excluded.groups_claim`,
		p.Issuer, p.ClientID, p.ClientSecret, scopes, p.GroupsClaim, now())
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE provider_identity_provider SET secret_expires = ? WHERE id = 1", p.SecretExpires)
	return err
}

func (s *Store) ProviderIdentityProvider(ctx context.Context) (api.IdentityProvider, error) {
	var p api.IdentityProvider
	var scopes string
	var created int64
	err := s.db.QueryRowContext(ctx, "SELECT issuer, client_id, client_secret, scopes, groups_claim, created_at, secret_expires, require_mfa FROM provider_identity_provider WHERE id = 1").
		Scan(&p.Issuer, &p.ClientID, &p.ClientSecret, &scopes, &p.GroupsClaim, &created, &p.SecretExpires, &p.RequireMFA)
	p.Scopes, p.CreatedAt, p.SecretSet = strings.Fields(scopes), unix(created), p.ClientSecret != ""
	return p, mapErr(err)
}

func (s *Store) DeleteProviderIdentityProvider(ctx context.Context) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM provider_identity_provider WHERE id = 1")
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- console sign-in state ---

// CLILoginToken is the name of the tokens of "st admin login", which are
// sessions.
const CLILoginToken = "st admin login"

type ConsoleLogin struct {
	OrgID, Nonce, Verifier string
	CLIPort                int
	CLIState, CLIChallenge string
	// Setup finishes setup: whoever signs in becomes a staff admin.
	Setup bool
	Again time.Time // when the provider was told to ask for a new sign-in
}

func (s *Store) SaveConsoleLogin(ctx context.Context, state, browser string, l ConsoleLogin, ttl time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO console_logins (state_hash, browser_hash, org_id, nonce, verifier, cli_port, cli_state, cli_challenge, setup, again_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, hashSecret(state), hashSecret(browser), sql.NullString{String: l.OrgID, Valid: l.OrgID != ""},
		l.Nonce, l.Verifier, l.CLIPort, l.CLIState, l.CLIChallenge, l.Setup, stamp(l.Again), unix(now()).Add(ttl).Unix())
	return err
}

// TakeConsoleLogin consumes a sign-in started by the same browser.
func (s *Store) TakeConsoleLogin(ctx context.Context, state, browser string) (ConsoleLogin, error) {
	var l ConsoleLogin
	var bh string
	var org sql.NullString
	var again int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM console_logins WHERE state_hash = ? AND expires_at > ?
		RETURNING browser_hash, org_id, nonce, verifier, cli_port, cli_state, cli_challenge, setup, again_at`, hashSecret(state), now()).
		Scan(&bh, &org, &l.Nonce, &l.Verifier, &l.CLIPort, &l.CLIState, &l.CLIChallenge, &l.Setup, &again)
	if err != nil {
		return l, mapErr(err)
	}
	if bh != hashSecret(browser) {
		return ConsoleLogin{}, ErrNotFound
	}
	l.OrgID = org.String
	if again > 0 {
		l.Again = time.UnixMilli(again)
	}
	return l, nil
}

func (s *Store) CreateCLICode(ctx context.Context, adminID, challenge string, ttl time.Duration) (string, error) {
	code := NewSecret("stk")
	_, err := s.db.ExecContext(ctx, "INSERT INTO cli_codes (code_hash, admin_id, challenge, expires_at) VALUES (?, ?, ?, ?)",
		hashSecret(code), adminID, challenge, unix(now()).Add(ttl).Unix())
	return code, err
}

// TakeCLICode consumes a code and returns its admin and PKCE challenge.
func (s *Store) TakeCLICode(ctx context.Context, code string) (adminID, challenge string, err error) {
	err = s.db.QueryRowContext(ctx, "DELETE FROM cli_codes WHERE code_hash = ? AND expires_at > ? RETURNING admin_id, challenge",
		hashSecret(code), now()).Scan(&adminID, &challenge)
	return adminID, challenge, mapErr(err)
}

// purgeConsole drops expired console state.
func (s *Store) purgeConsole(ctx context.Context) {
	t := now()
	_, _ = s.db.ExecContext(ctx, "DELETE FROM console_logins WHERE expires_at <= ?", t)
	_, _ = s.db.ExecContext(ctx, "DELETE FROM cli_codes WHERE expires_at <= ?", t)
	_, _ = s.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE expires_at <= ?", t)
	_, _ = s.db.ExecContext(ctx, "DELETE FROM api_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?", t)
}
