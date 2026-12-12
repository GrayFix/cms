-- +goose Up
CREATE TABLE system_settings (
    key        text PRIMARY KEY,
    value_enc  bytea NOT NULL,
    is_secret  boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL
);

-- +goose Down
DROP TABLE IF EXISTS system_settings;
