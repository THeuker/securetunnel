-- Schema version 21: several edges that each serve everything. Connectors
-- keep a tunnel to every edge with an address.
ALTER TABLE edges ADD COLUMN address TEXT NOT NULL DEFAULT '';
-- Hostnames it has no certificate for, by comma, or NULL until it says.
ALTER TABLE edges ADD COLUMN no_certs TEXT;
ALTER TABLE enrollment_tokens ADD COLUMN address TEXT NOT NULL DEFAULT '';
-- What a connector last said about each edge: {"ams-1":{"n":1,"seen":...}}.
ALTER TABLE connectors ADD COLUMN edge_tunnels TEXT NOT NULL DEFAULT '';
