-- +goose Up
-- Локальные группы CMS: платформенные (org_id IS NULL) и организации.
CREATE TABLE local_groups (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid REFERENCES organizations(id) ON DELETE CASCADE,
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    created_by  uuid REFERENCES users(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX local_groups_org_name_uniq
    ON local_groups (org_id, lower(name)) WHERE org_id IS NOT NULL;
CREATE UNIQUE INDEX local_groups_platform_name_uniq
    ON local_groups (lower(name)) WHERE org_id IS NULL;
CREATE INDEX local_groups_org_idx ON local_groups (org_id);

CREATE TRIGGER local_groups_set_updated_at
    BEFORE UPDATE ON local_groups
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Гранты локальной группы: платформа, организация или команда.
CREATE TABLE local_group_grants (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    local_group_id uuid NOT NULL REFERENCES local_groups(id) ON DELETE CASCADE,
    scope          text NOT NULL CHECK (scope IN ('platform', 'org', 'team')),
    org_id         uuid REFERENCES organizations(id) ON DELETE CASCADE,
    team_id        uuid REFERENCES teams(id) ON DELETE CASCADE,
    role           text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX local_group_grants_group_idx ON local_group_grants (local_group_id);
CREATE INDEX local_group_grants_org_idx ON local_group_grants (org_id);
CREATE INDEX local_group_grants_team_idx ON local_group_grants (team_id);

-- Явные связи доменных групп ADFS с локальными группами CMS.
CREATE TABLE domain_group_links (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    domain_group_id uuid NOT NULL REFERENCES domain_groups(id) ON DELETE CASCADE,
    local_group_id  uuid NOT NULL REFERENCES local_groups(id) ON DELETE CASCADE,
    created_by      uuid REFERENCES users(id),
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (domain_group_id, local_group_id)
);

CREATE INDEX domain_group_links_local_idx ON domain_group_links (local_group_id);
CREATE INDEX domain_group_links_domain_idx ON domain_group_links (domain_group_id);

-- +goose Down
DROP TABLE IF EXISTS domain_group_links;
DROP TABLE IF EXISTS local_group_grants;
DROP TABLE IF EXISTS local_groups;
