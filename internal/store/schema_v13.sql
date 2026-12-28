-- Schema version 13: requests a minute for each visitor of a resource; 0 is
-- the default and -1 no limit.
ALTER TABLE resources ADD COLUMN rate_limit INTEGER NOT NULL DEFAULT 0;
