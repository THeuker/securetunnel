-- Schema version 4: organization domains, verified by DNS TXT record.

CREATE TABLE domains (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    token       TEXT NOT NULL,
    verified_at INTEGER,
    created_at  INTEGER NOT NULL,
    UNIQUE (org_id, name)
);
