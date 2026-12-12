-- +goose Up
-- Источник членства: manual (UI/API/приглашение) или oidc (группы ADFS).
ALTER TABLE organization_members ADD COLUMN source text NOT NULL DEFAULT 'manual'
    CHECK (source IN ('manual', 'oidc'));
ALTER TABLE team_members ADD COLUMN source text NOT NULL DEFAULT 'manual'
    CHECK (source IN ('manual', 'oidc'));
-- Источник platform_admin: local (назначен вручную) или oidc (группа ADFS).
ALTER TABLE users ADD COLUMN platform_admin_source text NOT NULL DEFAULT 'local'
    CHECK (platform_admin_source IN ('local', 'oidc'));

CREATE TABLE invitations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id     uuid REFERENCES teams(id) ON DELETE CASCADE,
    email       text NOT NULL,
    role        text NOT NULL,
    token_hash  bytea NOT NULL UNIQUE,
    invited_by  uuid REFERENCES users(id),
    expires_at  timestamptz NOT NULL,
    accepted_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (team_id IS NULL OR role IN ('team_owner', 'issuer', 'reader', 'deployer'))
);

CREATE INDEX invitations_org_idx ON invitations (org_id, created_at DESC);
CREATE INDEX invitations_email_idx ON invitations (lower(email));

-- +goose Down
DROP TABLE IF EXISTS invitations;
ALTER TABLE users DROP COLUMN IF EXISTS platform_admin_source;
ALTER TABLE team_members DROP COLUMN IF EXISTS source;
ALTER TABLE organization_members DROP COLUMN IF EXISTS source;
