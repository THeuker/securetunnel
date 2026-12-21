-- TCP resources behind sign-in: "st access login" gets a one-time code
-- bound to a PKCE challenge, and public resources can be limited to
-- client addresses.
ALTER TABLE auth_codes ADD COLUMN challenge TEXT NOT NULL DEFAULT '';
ALTER TABLE resources ADD COLUMN allow_ips TEXT NOT NULL DEFAULT '[]';
