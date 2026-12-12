-- +goose Up
ALTER TABLE ssh_keys ADD COLUMN public_key text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE ssh_keys DROP COLUMN IF EXISTS public_key;
