-- Schema version 20: signing someone out everywhere asks for a new sign-in at
-- the identity provider, whose own session would let them back in at once.
-- Times are in milliseconds here: who was first matters.
ALTER TABLE users ADD COLUMN signed_out_at INTEGER NOT NULL DEFAULT 0;
-- When the provider was told to ask for it, or 0.
ALTER TABLE login_states ADD COLUMN again_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE console_logins ADD COLUMN again_at INTEGER NOT NULL DEFAULT 0;
-- The session began that way, so what apps left in the browser goes.
ALTER TABLE sessions ADD COLUMN clean INTEGER NOT NULL DEFAULT 0;
