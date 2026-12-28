-- Schema version 15: UDP resources. Their port has a column of its own, as
-- UDP and TCP can use the same number.
ALTER TABLE resources ADD COLUMN udp_port INTEGER;
CREATE UNIQUE INDEX resources_udp_port ON resources (udp_port);
