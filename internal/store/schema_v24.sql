-- Schema version 24: policy templates, which the provider writes once and
-- applies to all organizations or to those it chooses.

CREATE TABLE policy_templates (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    label       TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    allow_ips   TEXT NOT NULL DEFAULT '[]',
    text        TEXT NOT NULL,
    disabled    INTEGER NOT NULL DEFAULT 0,
    all_orgs    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE policy_template_orgs (
    template_id TEXT NOT NULL REFERENCES policy_templates(id) ON DELETE CASCADE,
    org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    PRIMARY KEY (template_id, org_id)
) WITHOUT ROWID;
