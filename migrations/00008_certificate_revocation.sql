-- +goose Up
ALTER TABLE certificates ADD COLUMN revoked_at timestamptz;
ALTER TABLE certificates ADD COLUMN revoke_reason text;

CREATE INDEX certificates_revoked_idx
    ON certificates (revoked_at)
    WHERE revoked_at IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS certificates_revoked_idx;
ALTER TABLE certificates DROP COLUMN IF EXISTS revoke_reason;
ALTER TABLE certificates DROP COLUMN IF EXISTS revoked_at;
