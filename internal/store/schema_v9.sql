-- Sessions of deleted organizations. Their rows go with the organization,
-- but session cookies carry the organization's short name and the host, so
-- edges must keep refusing them until they expire, in case the short name
-- and a hostname are used again.
CREATE TABLE ended_sessions (
    id         TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
