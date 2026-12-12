-- +goose Up
CREATE TABLE dns_credentials (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider   text NOT NULL DEFAULT 'regru',
    name       text NOT NULL,
    username   text NOT NULL,
    secret_enc bytea NOT NULL,
    dek_enc    bytea NOT NULL,
    kek_id     text NOT NULL,
    is_default boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider, name)
);

CREATE UNIQUE INDEX dns_credentials_one_default
    ON dns_credentials (org_id, provider)
    WHERE is_default;

CREATE INDEX dns_credentials_org_idx ON dns_credentials (org_id);

ALTER TABLE domains
    ADD COLUMN credential_id uuid REFERENCES dns_credentials(id) ON DELETE SET NULL;

ALTER TABLE certificates
    ADD COLUMN dns_credential_id uuid REFERENCES dns_credentials(id) ON DELETE SET NULL;

CREATE INDEX domains_credential_idx ON domains (credential_id);
CREATE INDEX certificates_dns_credential_idx ON certificates (dns_credential_id);

CREATE TRIGGER dns_credentials_set_updated_at
    BEFORE UPDATE ON dns_credentials
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- +goose Down
ALTER TABLE certificates DROP COLUMN IF EXISTS dns_credential_id;
ALTER TABLE domains DROP COLUMN IF EXISTS credential_id;
DROP INDEX IF EXISTS certificates_dns_credential_idx;
DROP INDEX IF EXISTS domains_credential_idx;
DROP TABLE IF EXISTS dns_credentials;
