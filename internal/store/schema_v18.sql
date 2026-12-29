-- Schema version 18: whether visitors of a web service share its connections.
ALTER TABLE resources ADD COLUMN share_connections INTEGER NOT NULL DEFAULT 0;
