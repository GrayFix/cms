-- +goose Up
ALTER TABLE dns_credentials RENAME TO dns_accounts;
ALTER TABLE dns_accounts RENAME COLUMN provider TO provider_type;
ALTER TABLE domains RENAME COLUMN credential_id TO account_id;
ALTER TABLE certificates RENAME COLUMN dns_credential_id TO dns_account_id;

ALTER INDEX dns_credentials_org_idx RENAME TO dns_accounts_org_idx;
ALTER INDEX dns_credentials_one_default RENAME TO dns_accounts_one_default;
ALTER INDEX domains_credential_idx RENAME TO domains_account_idx;
ALTER INDEX certificates_dns_credential_idx RENAME TO certificates_dns_account_idx;

ALTER TRIGGER dns_credentials_set_updated_at ON dns_accounts
    RENAME TO dns_accounts_set_updated_at;

-- +goose Down
ALTER TRIGGER dns_accounts_set_updated_at ON dns_accounts
    RENAME TO dns_credentials_set_updated_at;

ALTER INDEX certificates_dns_account_idx RENAME TO certificates_dns_credential_idx;
ALTER INDEX domains_account_idx RENAME TO domains_credential_idx;
ALTER INDEX dns_accounts_one_default RENAME TO dns_credentials_one_default;
ALTER INDEX dns_accounts_org_idx RENAME TO dns_credentials_org_idx;

ALTER TABLE certificates RENAME COLUMN dns_account_id TO dns_credential_id;
ALTER TABLE domains RENAME COLUMN account_id TO credential_id;
ALTER TABLE dns_accounts RENAME COLUMN provider_type TO provider;
ALTER TABLE dns_accounts RENAME TO dns_credentials;
