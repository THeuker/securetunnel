-- Schema version 1. Every tenant-owned table carries org_id; all queries for
-- tenant data in store.go filter on it.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE organizations (
    id         TEXT PRIMARY KEY,
    slug       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE sites (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE connectors (
    id             TEXT PRIMARY KEY,
    org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id        TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'active',
    cert_not_after INTEGER,
    last_seen      INTEGER,
    created_at     INTEGER NOT NULL,
    UNIQUE (site_id, name)
);

CREATE TABLE edges (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    status     TEXT NOT NULL DEFAULT 'active',
    last_seen  INTEGER,
    created_at INTEGER NOT NULL
);

-- Every client certificate issued, so revocation can name unexpired serials.
CREATE TABLE certificates (
    serial       TEXT PRIMARY KEY,
    subject_kind TEXT NOT NULL,
    subject_id   TEXT NOT NULL,
    not_after    INTEGER NOT NULL,
    -- Set when the subject is revoked. Re-enrolling the same name later
    -- issues new certificates; these stay revoked.
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX certificates_subject ON certificates (subject_kind, subject_id);

CREATE TABLE enrollment_tokens (
    id         TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL,
    org_id     TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    site_id    TEXT REFERENCES sites(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE resources (
    id                   TEXT PRIMARY KEY,
    org_id               TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id              TEXT NOT NULL REFERENCES sites(id) ON DELETE RESTRICT,
    name                 TEXT NOT NULL,
    type                 TEXT NOT NULL,
    hostname             TEXT UNIQUE,
    listen_port          INTEGER UNIQUE,
    target               TEXT NOT NULL,
    scheme               TEXT NOT NULL DEFAULT 'http',
    server_name          TEXT NOT NULL DEFAULT '',
    insecure_skip_verify INTEGER NOT NULL DEFAULT 0,
    created_at           INTEGER NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE api_tokens (
    id         TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used  INTEGER
);

CREATE TABLE audit_events (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    time   INTEGER NOT NULL,
    actor  TEXT NOT NULL,
    org_id TEXT,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_events_org ON audit_events (org_id, id);
