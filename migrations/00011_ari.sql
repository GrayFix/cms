-- +goose Up
ALTER TABLE certificates ADD COLUMN ari_checked_at timestamptz;
ALTER TABLE certificates ADD COLUMN ari_window_start timestamptz;
ALTER TABLE certificates ADD COLUMN ari_window_end timestamptz;
CREATE INDEX certificates_ari_idx
    ON certificates (ari_window_start)
    WHERE ari_window_start IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS certificates_ari_idx;
ALTER TABLE certificates DROP COLUMN IF EXISTS ari_window_end;
ALTER TABLE certificates DROP COLUMN IF EXISTS ari_window_start;
ALTER TABLE certificates DROP COLUMN IF EXISTS ari_checked_at;
