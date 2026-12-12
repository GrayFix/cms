-- +goose Up
-- Доменные группы ADFS хранятся как есть: формат имени произвольный.
CREATE TABLE domain_groups (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL UNIQUE,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_domain_groups (
    user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_group_id uuid NOT NULL REFERENCES domain_groups(id) ON DELETE CASCADE,
    last_seen_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, domain_group_id)
);

CREATE INDEX user_domain_groups_group_idx ON user_domain_groups (domain_group_id);

-- +goose Down
DROP TABLE IF EXISTS user_domain_groups;
DROP TABLE IF EXISTS domain_groups;
