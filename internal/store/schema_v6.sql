-- Schema version 6: service tokens, for scripts and machines that use an
-- organization's SSO resources without signing in.
CREATE TABLE service_tokens (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,              -- the Cedar entity ID: ServiceToken::"<name>"
    token_hash TEXT NOT NULL UNIQUE,       -- hex SHA-256; the secret is shown once
    created_at INTEGER NOT NULL,
    expires_at INTEGER,                    -- NULL: never
    last_used  INTEGER,                    -- as reported by edges
    UNIQUE (org_id, name)
);

-- Service tokens a resource lets in, besides the users its other lists admit.
ALTER TABLE resources ADD COLUMN allow_service_tokens TEXT NOT NULL DEFAULT '[]';
