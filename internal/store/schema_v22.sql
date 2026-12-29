-- Schema version 22: require multi-factor authentication of admins.

-- Admins who sign in to the console with this provider must have used MFA.
ALTER TABLE identity_providers ADD COLUMN require_mfa INTEGER NOT NULL DEFAULT 0;
ALTER TABLE provider_identity_provider ADD COLUMN require_mfa INTEGER NOT NULL DEFAULT 0;

-- How the admin signed in, as the identity provider said: the values of its
-- amr claim, separated by spaces, and whether they mean MFA.
ALTER TABLE admin_sessions ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE admin_sessions ADD COLUMN mfa INTEGER NOT NULL DEFAULT 0;
