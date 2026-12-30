-- Schema version 25: office addresses of an organization, which the provider
-- keeps, and policy templates that use them.

ALTER TABLE organizations ADD COLUMN office_ips TEXT NOT NULL DEFAULT '[]';
ALTER TABLE policy_templates ADD COLUMN office_ips INTEGER NOT NULL DEFAULT 0;
