-- Schema version 12: the access log. One row is the same thing happening in
-- one minute, count times: a page is many requests.
CREATE TABLE access_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id   TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    minute   INTEGER NOT NULL,
    hash     TEXT NOT NULL,
    time     INTEGER NOT NULL,
    until    INTEGER NOT NULL,
    resource TEXT NOT NULL,
    who      TEXT NOT NULL,
    client   TEXT NOT NULL,
    outcome  TEXT NOT NULL,
    reason   TEXT NOT NULL,
    status   INTEGER NOT NULL,
    method   TEXT NOT NULL,
    path     TEXT NOT NULL,
    count    INTEGER NOT NULL,
    millis   INTEGER NOT NULL,
    UNIQUE (org_id, minute, hash)
);
CREATE INDEX access_log_org ON access_log (org_id, id);
CREATE INDEX access_log_minute ON access_log (minute);
