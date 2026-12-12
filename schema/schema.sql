-- Каноническая схема для sqlc.
-- Синхронизируется с migrations/ (единственный источник DDL — миграции;
-- этот файл нужен sqlc, который не умеет goose-секции Down).
-- Функции и триггеры живут только в миграции: sqlc их не разбирает.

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
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email             citext NOT NULL UNIQUE,
    display_name      text NOT NULL,
    oidc_subject      text UNIQUE,
    is_active         boolean NOT NULL DEFAULT true,
    password_hash     text,
    is_platform_admin boolean NOT NULL DEFAULT false,
    platform_admin_source text NOT NULL DEFAULT 'local'
        CHECK (platform_admin_source IN ('local', 'oidc')),
    created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL UNIQUE,
    csrf_token   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           inet,
    user_agent   text
);

CREATE TABLE organization_members (
    org_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role    text NOT NULL CHECK (role IN ('org_admin', 'org_auditor')),
    source  text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'oidc')),
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE team_members (
    team_id uuid NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role    text NOT NULL CHECK (role IN ('team_owner', 'issuer', 'reader', 'deployer')),
    source  text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'oidc')),
    PRIMARY KEY (team_id, user_id)
);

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

CREATE TABLE system_settings (
    key        text PRIMARY KEY,
    value_enc  bytea NOT NULL,
    is_secret  boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE dns_accounts (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider_type text NOT NULL DEFAULT 'regru',
    name       text NOT NULL,
    username   text NOT NULL,
    secret_enc bytea NOT NULL,
    dek_enc    bytea NOT NULL,
    kek_id     text NOT NULL,
    is_default boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider_type, name)
);

CREATE UNIQUE INDEX dns_accounts_one_default
    ON dns_accounts (org_id, provider_type)
    WHERE is_default;

CREATE TABLE domains (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id       uuid REFERENCES teams(id) ON DELETE SET NULL,
    pattern       text NOT NULL,
    account_id uuid REFERENCES dns_accounts(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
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
    kek_id           text,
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
                       CHECK (status IN ('pending', 'active', 'expiring', 'renewing', 'expired', 'revoked', 'error')),
    not_before         timestamptz,
    not_after          timestamptz,
    serial             text,
    fingerprint_sha256 text,
    key_algorithm      text,
    last_error         text,
    renewal_attempts   integer NOT NULL DEFAULT 0,
    next_renewal_at    timestamptz,
    renewal_paused     boolean NOT NULL DEFAULT false,
    ari_checked_at     timestamptz,
    ari_window_start   timestamptz,
    ari_window_end     timestamptz,
    dns_account_id  uuid REFERENCES dns_accounts(id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    revoked_at         timestamptz,
    revoke_reason      text,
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
    last_error     text,
    format         text NOT NULL DEFAULT 'pem'
                   CHECK (format IN ('pem', 'pfx', 'jks')),
    secret_enc     bytea,
    dek_enc        bytea,
    kek_id         text,
    auto_deploy    boolean NOT NULL DEFAULT false
);

CREATE TABLE deployment_runs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    org_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    status        text NOT NULL CHECK (status IN ('success', 'failed')),
    fingerprint   text NOT NULL DEFAULT '',
    message       text NOT NULL DEFAULT '',
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE probes (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    deployment_id         uuid REFERENCES deployments(id) ON DELETE CASCADE,
    certificate_id        uuid REFERENCES certificates(id) ON DELETE SET NULL,
    host                  text NOT NULL,
    port                  integer NOT NULL DEFAULT 443 CHECK (port BETWEEN 1 AND 65535),
    servername            text,
    interval_sec          integer NOT NULL DEFAULT 3600 CHECK (interval_sec >= 60),
    last_checked_at       timestamptz,
    last_not_after        timestamptz,
    last_fingerprint      text,
    last_error            text,
    last_downtime_seconds integer NOT NULL DEFAULT 0,
    status                text
);

CREATE TABLE api_tokens (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name              text NOT NULL,
    token_hash        bytea NOT NULL UNIQUE,
    scopes            text[] NOT NULL,
    team_id           uuid REFERENCES teams(id),
    expires_at        timestamptz,
    last_used_at      timestamptz,
    revoked_at        timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    is_platform_admin boolean NOT NULL DEFAULT false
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

CREATE TABLE alert_events (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    certificate_id uuid REFERENCES certificates(id) ON DELETE CASCADE,
    probe_id       uuid REFERENCES probes(id) ON DELETE CASCADE,
    kind           text NOT NULL
                   CHECK (kind IN ('expiry', 'renewal_failed', 'mismatch',
                                   'probe_error', 'downtime', 'window_missed')),
    severity       text NOT NULL DEFAULT 'warning'
                   CHECK (severity IN ('info', 'warning', 'critical')),
    threshold_days integer,
    dedup_key      text NOT NULL,
    status         text NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'resolved')),
    message        text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    resolved_at    timestamptz,
    CHECK (certificate_id IS NOT NULL OR probe_id IS NOT NULL)
);

CREATE UNIQUE INDEX alert_events_open_uniq
    ON alert_events (dedup_key)
    WHERE status = 'open';

CREATE INDEX alert_events_org_status_idx
    ON alert_events (org_id, status, created_at DESC);

CREATE TABLE certificate_jobs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    type           text NOT NULL CHECK (type IN ('issue', 'renew', 'deploy')),
    payload        jsonb NOT NULL DEFAULT '{}',
    status         text NOT NULL DEFAULT 'queued'
                   CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
    run_after      timestamptz NOT NULL DEFAULT now(),
    attempts       integer NOT NULL DEFAULT 0,
    max_attempts   integer NOT NULL DEFAULT 5,
    last_error     text,
    locked_at      timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX certificate_jobs_claim_idx
    ON certificate_jobs (status, run_after)
    WHERE status = 'queued';

CREATE UNIQUE INDEX certificate_jobs_active_uniq
    ON certificate_jobs (certificate_id, type, COALESCE(payload ->> 'deployment_id', ''))
    WHERE status IN ('queued', 'running');

CREATE TABLE idempotency_keys (
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    key            text NOT NULL,
    request_hash   text NOT NULL,
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, key)
);

CREATE INDEX teams_org_idx ON teams (org_id);
CREATE INDEX organization_members_user_idx ON organization_members (user_id);
CREATE INDEX team_members_user_idx ON team_members (user_id);
CREATE INDEX domains_org_idx ON domains (org_id);
CREATE INDEX domains_team_idx ON domains (team_id);
CREATE INDEX domains_account_idx ON domains (account_id);
CREATE INDEX dns_accounts_org_idx ON dns_accounts (org_id);
CREATE INDEX issuers_org_idx ON issuers (org_id);
CREATE INDEX acme_accounts_issuer_idx ON acme_accounts (issuer_id);
CREATE INDEX certificates_org_idx ON certificates (org_id);
CREATE INDEX certificates_team_idx ON certificates (team_id);
CREATE INDEX certificates_not_after_idx ON certificates (not_after) WHERE status IN ('active', 'expiring');
CREATE INDEX certificates_next_renewal_idx ON certificates (next_renewal_at) WHERE status IN ('active', 'expiring');
CREATE INDEX certificates_ari_idx ON certificates (ari_window_start) WHERE ari_window_start IS NOT NULL;
CREATE INDEX certificates_dns_account_idx ON certificates (dns_account_id);
CREATE INDEX certificates_revoked_idx ON certificates (revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX certificate_versions_cert_idx ON certificate_versions (certificate_id);
CREATE INDEX deployments_org_idx ON deployments (org_id);
CREATE INDEX deployments_cert_idx ON deployments (certificate_id);
CREATE INDEX deployment_runs_deployment_idx ON deployment_runs (deployment_id, finished_at DESC);
CREATE INDEX probes_org_idx ON probes (org_id);
CREATE INDEX probes_deployment_idx ON probes (deployment_id);
CREATE INDEX probes_due_idx ON probes (last_checked_at);
CREATE INDEX probes_certificate_idx ON probes (certificate_id);
CREATE INDEX api_tokens_org_idx ON api_tokens (org_id);
CREATE INDEX audit_events_org_created_idx ON audit_events (org_id, created_at DESC);
CREATE INDEX notifications_org_idx ON notifications (org_id);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- Каталог доменных групп ADFS (миграция 00021).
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

-- Локальные группы CMS, гранты и связи с доменными группами (миграция 00022).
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
