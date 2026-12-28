-- Schema version 16: a PIN per resource.
ALTER TABLE resources ADD COLUMN pin_id TEXT NOT NULL DEFAULT '';   -- new with each PIN; '' for none
ALTER TABLE resources ADD COLUMN pin_hash TEXT NOT NULL DEFAULT ''; -- see hashPIN

-- One row per wrong PIN, or one that is being checked, kept for an hour.
CREATE TABLE pin_tries (
    id          INTEGER PRIMARY KEY,
    resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    client      TEXT NOT NULL, -- address, or /64 for IPv6
    created_at  INTEGER NOT NULL
);
CREATE INDEX pin_tries_resource ON pin_tries (resource_id, created_at);
