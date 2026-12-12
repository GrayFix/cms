-- +goose Up
CREATE TABLE ssh_keys (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL UNIQUE,
    secret_enc bytea NOT NULL,
    dek_enc    bytea NOT NULL,
    kek_id     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ssh_locations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text NOT NULL UNIQUE,
    remote_cert   text NOT NULL,
    remote_key    text NOT NULL,
    remote_chain  text NOT NULL DEFAULT '',
    pre_commands  jsonb NOT NULL DEFAULT '[]',
    post_commands jsonb NOT NULL DEFAULT '[]',
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS ssh_locations;
DROP TABLE IF EXISTS ssh_keys;
