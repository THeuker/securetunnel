-- Schema version 23: MFA is left to the identity provider. This drops what
-- version 22, only in release 0.1.21, added to check for it.

ALTER TABLE identity_providers DROP COLUMN require_mfa;
ALTER TABLE provider_identity_provider DROP COLUMN require_mfa;
ALTER TABLE admin_sessions DROP COLUMN amr;
ALTER TABLE admin_sessions DROP COLUMN mfa;
