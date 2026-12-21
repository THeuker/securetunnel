-- What each edge and connector reports on its config long-poll: the config
-- version it applied, why it rejected a newer one, and its software version.
ALTER TABLE edges ADD COLUMN config_version INTEGER;
ALTER TABLE edges ADD COLUMN config_error TEXT NOT NULL DEFAULT '';
ALTER TABLE edges ADD COLUMN software_version TEXT NOT NULL DEFAULT '';
ALTER TABLE connectors ADD COLUMN config_version INTEGER;
ALTER TABLE connectors ADD COLUMN config_error TEXT NOT NULL DEFAULT '';
ALTER TABLE connectors ADD COLUMN software_version TEXT NOT NULL DEFAULT '';
