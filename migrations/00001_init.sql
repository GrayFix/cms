-- +goose Up
-- Единственный источник DDL. schema/schema.sql — копия для sqlc, держать в синхронизации.

CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE organizations (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL UNIQUE,
    slug       text NOT NULL UNIQUE,
    settings   jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE teams (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name       text NOT NULL,
    slug       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug),
    UNIQUE (org_id, name)
);

CREATE TABLE users (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email        citext NOT NULL UNIQUE,
    display_name text NOT NULL,
    oidc_subject text UNIQUE,
    is_active    boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE organization_members (
    org_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role    text NOT NULL CHECK (role IN ('org_admin', 'org_auditor')),
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE team_members (
    team_id uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role    text NOT NULL CHECK (role IN ('team_owner', 'issuer', 'reader', 'deployer')),
    PRIMARY KEY (team_id, user_id)
);

CREATE TABLE domains (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id    uuid REFERENCES teams(id) ON DELETE SET NULL,
    pattern    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, pattern)
);

CREATE TABLE issuers (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    type       text NOT NULL CHECK (type IN ('letsencrypt', 'letsencrypt_staging', 'stepca', 'custom_acme')),
    name       text NOT NULL,
    config     jsonb NOT NULL DEFAULT '{}',
    is_default boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

CREATE TABLE acme_accounts (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer_id        uuid NOT NULL REFERENCES issuers(id) ON DELETE CASCADE,
    email            text NOT NULL,
    account_key_enc  bytea NOT NULL,
    registration_url text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer_id, email)
);

CREATE TABLE private_keys (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    algorithm  text NOT NULL,
    key_enc    bytea NOT NULL,
    dek_enc    bytea NOT NULL,
    kek_id     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE certificates (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id             uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id            uuid NOT NULL REFERENCES teams(id),
    primary_domain     text NOT NULL,
    sans               text[] NOT NULL,
    issuer_id          uuid REFERENCES issuers(id),
    source             text NOT NULL CHECK (source IN ('acme', 'import')),
    validation_type    text CHECK (validation_type IN ('DV', 'OV', 'EV', 'self-signed')),
    status             text NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'active', 'expiring', 'expired', 'revoked', 'error')),
    not_before         timestamptz,
    not_after          timestamptz,
    serial             text,
    fingerprint_sha256 text,
    key_algorithm      text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CHECK (not_before IS NULL OR not_after IS NULL OR not_after > not_before)
);

CREATE TABLE certificate_versions (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    cert_pem       text NOT NULL,
    chain_pem      text,
    key_id         uuid NOT NULL REFERENCES private_keys(id),
    order_url      text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    is_current     boolean NOT NULL DEFAULT false
);

CREATE UNIQUE INDEX one_current_version
    ON certificate_versions (certificate_id)
    WHERE is_current;

CREATE TABLE deployments (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    name           text NOT NULL,
    target_type    text NOT NULL CHECK (target_type IN ('pull', 'ssh', 's3', 'webhook')),
    config         jsonb NOT NULL DEFAULT '{}',
    enabled        boolean NOT NULL DEFAULT true,
    last_run_at    timestamptz,
    last_status    text,
    last_error     text
);

CREATE TABLE probes (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    deployment_id    uuid REFERENCES deployments(id) ON DELETE CASCADE,
    host             text NOT NULL,
    port             integer NOT NULL DEFAULT 443 CHECK (port BETWEEN 1 AND 65535),
    servername       text,
    interval_sec     integer NOT NULL DEFAULT 3600 CHECK (interval_sec >= 60),
    last_checked_at  timestamptz,
    last_not_after   timestamptz,
    last_fingerprint text,
    status           text
);

CREATE TABLE api_tokens (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name         text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    scopes       text[] NOT NULL,
    team_id      uuid REFERENCES teams(id),
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
    id            bigserial PRIMARY KEY,
    org_id        uuid REFERENCES organizations(id),
    actor_type    text NOT NULL,
    actor_id      text NOT NULL,
    action        text NOT NULL,
    resource_type text NOT NULL,
    resource_id   text,
    ip            inet,
    user_agent    text,
    details       jsonb NOT NULL DEFAULT '{}',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE notifications (
    id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    channel text NOT NULL CHECK (channel IN ('email', 'webhook', 'max', 'telegram')),
    config  jsonb NOT NULL,
    events  text[] NOT NULL,
    enabled boolean NOT NULL DEFAULT true
);

-- +goose StatementBegin
CREATE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER certificates_set_updated_at
    BEFORE UPDATE ON certificates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX teams_org_idx ON teams (org_id);
CREATE INDEX organization_members_user_idx ON organization_members (user_id);
CREATE INDEX team_members_user_idx ON team_members (user_id);
CREATE INDEX domains_org_idx ON domains (org_id);
CREATE INDEX domains_team_idx ON domains (team_id);
CREATE INDEX issuers_org_idx ON issuers (org_id);
CREATE INDEX acme_accounts_issuer_idx ON acme_accounts (issuer_id);
CREATE INDEX certificates_org_idx ON certificates (org_id);
CREATE INDEX certificates_team_idx ON certificates (team_id);
CREATE INDEX certificates_not_after_idx ON certificates (not_after) WHERE status IN ('active', 'expiring');
CREATE INDEX certificate_versions_cert_idx ON certificate_versions (certificate_id);
CREATE INDEX deployments_org_idx ON deployments (org_id);
CREATE INDEX deployments_cert_idx ON deployments (certificate_id);
CREATE INDEX probes_org_idx ON probes (org_id);
CREATE INDEX probes_deployment_idx ON probes (deployment_id);
CREATE INDEX api_tokens_org_idx ON api_tokens (org_id);
CREATE INDEX audit_events_org_created_idx ON audit_events (org_id, created_at DESC);
CREATE INDEX notifications_org_idx ON notifications (org_id);

-- +goose Down
DROP TABLE IF EXISTS notifications;
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS probes;
DROP TABLE IF EXISTS deployments;
DROP TABLE IF EXISTS certificate_versions;
DROP TABLE IF EXISTS certificates;
DROP TABLE IF EXISTS private_keys;
DROP TABLE IF EXISTS acme_accounts;
DROP TABLE IF EXISTS issuers;
DROP TABLE IF EXISTS domains;
DROP TABLE IF EXISTS team_members;
DROP TABLE IF EXISTS organization_members;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS teams;
DROP TABLE IF EXISTS organizations;
DROP FUNCTION IF EXISTS set_updated_at();
DROP EXTENSION IF EXISTS citext;
