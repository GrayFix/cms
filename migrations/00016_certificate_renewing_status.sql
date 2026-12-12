-- +goose Up
ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_status_check;
ALTER TABLE certificates ADD CONSTRAINT certificates_status_check
    CHECK (status IN ('pending', 'active', 'expiring', 'renewing', 'expired', 'revoked', 'error'));

-- +goose Down
UPDATE certificates SET status = 'active' WHERE status = 'renewing';
ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_status_check;
ALTER TABLE certificates ADD CONSTRAINT certificates_status_check
    CHECK (status IN ('pending', 'active', 'expiring', 'expired', 'revoked', 'error'));
