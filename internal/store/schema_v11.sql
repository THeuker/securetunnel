-- Schema version 11: setup and onboarding in the browser.

-- An organization that signs in with the provider's own identity provider:
-- the MSP's (or company's) own organization. An identity provider of its
-- own takes precedence.
ALTER TABLE organizations ADD COLUMN staff_sign_in INTEGER NOT NULL DEFAULT 0;

-- The tour of how SecureTunnel works is shown at an admin's first sign-in.
-- People who already work with it do not need it.
ALTER TABLE admins ADD COLUMN tour_seen INTEGER NOT NULL DEFAULT 0;
UPDATE admins SET tour_seen = 1;

-- A console sign-in that finishes setup.
ALTER TABLE console_logins ADD COLUMN setup INTEGER NOT NULL DEFAULT 0;

-- Instances in use already do not need the getting-started checklist.
INSERT OR IGNORE INTO meta (key, value)
    SELECT 'checklist_dismissed', '1' WHERE EXISTS (SELECT 1 FROM organizations);
