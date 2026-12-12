-- +goose Up
CREATE TABLE certificate_jobs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    type           text NOT NULL CHECK (type IN ('issue', 'renew')),
    payload        jsonb NOT NULL DEFAULT '{}',
    status         text NOT NULL DEFAULT 'queued'
                   CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
    run_after      timestamptz NOT NULL DEFAULT now(),
    attempts       integer NOT NULL DEFAULT 0,
    max_attempts   integer NOT NULL DEFAULT 5,
    last_error     text,
    locked_at      timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX certificate_jobs_claim_idx
    ON certificate_jobs (status, run_after)
    WHERE status = 'queued';

CREATE UNIQUE INDEX certificate_jobs_active_uniq
    ON certificate_jobs (certificate_id, type)
    WHERE status IN ('queued', 'running');

CREATE TABLE idempotency_keys (
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    key            text NOT NULL,
    request_hash   text NOT NULL,
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, key)
);

CREATE TRIGGER certificate_jobs_set_updated_at
    BEFORE UPDATE ON certificate_jobs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- +goose Down
DROP TABLE IF EXISTS idempotency_keys;
DROP TABLE IF EXISTS certificate_jobs;
