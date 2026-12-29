-- Schema version 17: what people call a resource. Its name stays as it is.
ALTER TABLE resources ADD COLUMN label TEXT NOT NULL DEFAULT ''; -- '' shows the name
