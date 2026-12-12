-- +goose Up
ALTER TABLE certificates ADD COLUMN renewal_paused boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE certificates DROP COLUMN IF EXISTS renewal_paused;
