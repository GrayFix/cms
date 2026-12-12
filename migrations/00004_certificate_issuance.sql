-- +goose Up
ALTER TABLE acme_accounts ADD COLUMN kek_id text;

ALTER TABLE certificates ADD COLUMN last_error text;
ALTER TABLE certificates ADD COLUMN renewal_attempts integer NOT NULL DEFAULT 0;
ALTER TABLE certificates ADD COLUMN next_renewal_at timestamptz;

CREATE INDEX certificates_next_renewal_idx
    ON certificates (next_renewal_at)
    WHERE status IN ('active', 'expiring');

-- +goose Down
DROP INDEX IF EXISTS certificates_next_renewal_idx;
ALTER TABLE certificates DROP COLUMN IF EXISTS next_renewal_at;
ALTER TABLE certificates DROP COLUMN IF EXISTS renewal_attempts;
ALTER TABLE certificates DROP COLUMN IF EXISTS last_error;
ALTER TABLE acme_accounts DROP COLUMN IF EXISTS kek_id;
