-- Schema version 19: when a domain that was verified lost its TXT record.
ALTER TABLE domains ADD COLUMN lapsed_at INTEGER;
