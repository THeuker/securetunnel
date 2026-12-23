-- Schema version 10: alerts and notifications.

-- What connectors last said about their tunnels to the edges. NULL until a
-- connector that reports them polls; tunnel_seen is the last report with
-- at least one tunnel.
ALTER TABLE connectors ADD COLUMN tunnels INTEGER;
ALTER TABLE connectors ADD COLUMN tunnel_seen INTEGER;

-- When an identity provider's client secret expires, as the admin entered
-- it (YYYY-MM-DD): OIDC does not tell.
ALTER TABLE identity_providers ADD COLUMN secret_expires TEXT NOT NULL DEFAULT '';
ALTER TABLE provider_identity_provider ADD COLUMN secret_expires TEXT NOT NULL DEFAULT '';

-- An alert is open from opened_at until resolved_at. org_id NULL is the
-- provider's own: edges and staff sign-in.
CREATE TABLE alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    subject     TEXT NOT NULL,
    label       TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    link        TEXT NOT NULL DEFAULT '',
    opened_at   INTEGER NOT NULL,
    resolved_at INTEGER
);
CREATE UNIQUE INDEX alerts_one_open ON alerts (kind, subject) WHERE resolved_at IS NULL;
CREATE INDEX alerts_org ON alerts (org_id, opened_at);

-- Where alerts go. org_id NULL is a provider channel, for every
-- organization's alerts and the provider's own.
CREATE TABLE channels (
    id            TEXT PRIMARY KEY,
    org_id        TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    type          TEXT NOT NULL,
    target        TEXT NOT NULL,
    secret        TEXT NOT NULL DEFAULT '',
    kinds         TEXT NOT NULL DEFAULT '[]',
    last_ok       INTEGER,
    last_error    TEXT NOT NULL DEFAULT '',
    last_error_at INTEGER,
    created_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX channels_name ON channels (COALESCE(org_id, ''), name);

-- Notifications still to send, retried with a growing delay.
CREATE TABLE deliveries (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    alert_id   INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event      TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    next_at    INTEGER NOT NULL
);
CREATE INDEX deliveries_due ON deliveries (next_at);
