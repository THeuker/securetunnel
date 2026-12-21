-- Schema version 5: admin accounts, roles and scoped API tokens.

-- People who administer the instance. org_id NULL means provider staff
-- (the MSP), who act in every organization; otherwise a customer's admin.
CREATE TABLE admins (
    id         TEXT PRIMARY KEY,
    org_id     TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    email      TEXT NOT NULL,              -- lowercase; matched at first sign-in
    role       TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    subject    TEXT NOT NULL DEFAULT '',   -- identity provider subject, bound at first sign-in
    name       TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_login INTEGER
);
CREATE UNIQUE INDEX admins_scope_email ON admins (COALESCE(org_id, ''), email);

CREATE TABLE admin_sessions (
    id_hash    TEXT PRIMARY KEY,
    admin_id   TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

-- API tokens get a scope and role. Personal tokens (admin_id set) act as
-- their admin, with the admin's current role.
ALTER TABLE api_tokens ADD COLUMN org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE api_tokens ADD COLUMN role TEXT NOT NULL DEFAULT 'admin';
ALTER TABLE api_tokens ADD COLUMN admin_id TEXT REFERENCES admins(id) ON DELETE CASCADE;
ALTER TABLE api_tokens ADD COLUMN expires_at INTEGER;

-- The MSP's own identity provider, for staff sign-in.
CREATE TABLE provider_identity_provider (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    issuer        TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    scopes        TEXT NOT NULL DEFAULT 'openid email profile',
    groups_claim  TEXT NOT NULL DEFAULT 'groups',
    created_at    INTEGER NOT NULL
);

-- In-flight console sign-ins. org_id NULL signs in provider staff.
CREATE TABLE console_logins (
    state_hash    TEXT PRIMARY KEY,
    browser_hash  TEXT NOT NULL,
    org_id        TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    nonce         TEXT NOT NULL,
    verifier      TEXT NOT NULL,
    cli_port      INTEGER NOT NULL DEFAULT 0,
    cli_state     TEXT NOT NULL DEFAULT '',
    cli_challenge TEXT NOT NULL DEFAULT '',
    expires_at    INTEGER NOT NULL
);

-- One-time codes that hand a console sign-in to "st admin login".
CREATE TABLE cli_codes (
    code_hash  TEXT PRIMARY KEY,
    admin_id   TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    challenge  TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
