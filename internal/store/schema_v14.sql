-- Schema version 14: guests, who sign in with a code sent to their email
-- address.
ALTER TABLE resources ADD COLUMN allow_guests TEXT NOT NULL DEFAULT '[]';

-- One row per request for a code, also for an address that gets none, so
-- that both look the same from outside. Rows stay an hour, to count them.
CREATE TABLE guest_codes (
    id_hash    TEXT PRIMARY KEY, -- of the secret in the browser that asked
    code_hash  TEXT NOT NULL,    -- of that secret and the code; '' for none
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email      TEXT NOT NULL,
    redirect   TEXT NOT NULL,
    tries      INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX guest_codes_email ON guest_codes (org_id, email, created_at);
