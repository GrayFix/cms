-- +goose Up
ALTER TABLE deployments ADD COLUMN format text NOT NULL DEFAULT 'pem'
    CHECK (format IN ('pem', 'pfx', 'jks'));

CREATE TABLE deployment_runs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    org_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    status        text NOT NULL CHECK (status IN ('success', 'failed')),
    fingerprint   text NOT NULL DEFAULT '',
    message       text NOT NULL DEFAULT '',
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX deployment_runs_deployment_idx
    ON deployment_runs (deployment_id, finished_at DESC);

-- +goose Down
DROP TABLE IF EXISTS deployment_runs;
ALTER TABLE deployments DROP COLUMN IF EXISTS format;
