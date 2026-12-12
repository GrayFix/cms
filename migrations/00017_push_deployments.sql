-- +goose Up
ALTER TABLE deployments ADD COLUMN secret_enc bytea;
ALTER TABLE deployments ADD COLUMN dek_enc bytea;
ALTER TABLE deployments ADD COLUMN kek_id text;
ALTER TABLE deployments ADD COLUMN auto_deploy boolean NOT NULL DEFAULT false;
ALTER TABLE certificate_jobs DROP CONSTRAINT IF EXISTS certificate_jobs_type_check;
ALTER TABLE certificate_jobs ADD CONSTRAINT certificate_jobs_type_check
    CHECK (type IN ('issue', 'renew', 'deploy'));

-- +goose Down
ALTER TABLE certificate_jobs DROP CONSTRAINT IF EXISTS certificate_jobs_type_check;
ALTER TABLE certificate_jobs ADD CONSTRAINT certificate_jobs_type_check
    CHECK (type IN ('issue', 'renew'));
ALTER TABLE deployments DROP COLUMN IF EXISTS auto_deploy;
ALTER TABLE deployments DROP COLUMN IF EXISTS kek_id;
ALTER TABLE deployments DROP COLUMN IF EXISTS dek_enc;
ALTER TABLE deployments DROP COLUMN IF EXISTS secret_enc;
