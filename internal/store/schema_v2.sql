-- Schema version 2: single sign-on.

-- One OIDC identity provider per organization in the MVP.
CREATE TABLE identity_providers (
    org_id        TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    issuer        TEXT NOT NULL,
    client_id     TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    scopes        TEXT NOT NULL DEFAULT 'openid email profile',
    groups_claim  TEXT NOT NULL DEFAULT 'groups',
    created_at    INTEGER NOT NULL
);

CREATE TABLE users (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    subject    TEXT NOT NULL,
    email      TEXT NOT NULL DEFAULT '',
    name       TEXT NOT NULL DEFAULT '',
    groups     TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    last_login INTEGER NOT NULL,
    UNIQUE (org_id, subject)
);

CREATE TABLE sessions (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX sessions_user ON sessions (user_id);

-- In-flight logins, bound to the browser that started them.
CREATE TABLE login_states (
    state_hash   TEXT PRIMARY KEY,
    browser_hash TEXT NOT NULL,
    org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    nonce        TEXT NOT NULL,
    verifier     TEXT NOT NULL,
    redirect     TEXT NOT NULL,
    expires_at   INTEGER NOT NULL
);

-- One-time codes that carry a session from the auth host to an app host.
CREATE TABLE auth_codes (
    code_hash  TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

-- Per-organization keys that sign X-ST-Identity tokens for apps.
CREATE TABLE identity_keys (
    kid         TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    private_key TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

-- Existing resources stay public; the API defaults new HTTP resources to sso.
ALTER TABLE resources ADD COLUMN access TEXT NOT NULL DEFAULT 'public';
ALTER TABLE resources ADD COLUMN allow_emails TEXT NOT NULL DEFAULT '[]';
ALTER TABLE resources ADD COLUMN allow_domains TEXT NOT NULL DEFAULT '[]';
ALTER TABLE resources ADD COLUMN allow_groups TEXT NOT NULL DEFAULT '[]';
