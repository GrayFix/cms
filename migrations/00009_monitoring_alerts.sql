-- +goose Up
ALTER TABLE probes ADD COLUMN certificate_id uuid
    REFERENCES certificates(id) ON DELETE SET NULL;
ALTER TABLE probes ADD COLUMN last_error text;
ALTER TABLE probes ADD COLUMN last_downtime_seconds integer NOT NULL DEFAULT 0;

CREATE INDEX probes_due_idx ON probes (last_checked_at);
CREATE INDEX probes_certificate_idx ON probes (certificate_id);

CREATE TABLE alert_events (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    certificate_id uuid REFERENCES certificates(id) ON DELETE CASCADE,
    probe_id       uuid REFERENCES probes(id) ON DELETE CASCADE,
    kind           text NOT NULL
                   CHECK (kind IN ('expiry', 'renewal_failed', 'mismatch',
                                   'probe_error', 'downtime', 'window_missed')),
    severity       text NOT NULL DEFAULT 'warning'
                   CHECK (severity IN ('info', 'warning', 'critical')),
    threshold_days integer,
    dedup_key      text NOT NULL,
    status         text NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'resolved')),
    message        text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    resolved_at    timestamptz,
    CHECK (certificate_id IS NOT NULL OR probe_id IS NOT NULL)
);

CREATE UNIQUE INDEX alert_events_open_uniq
    ON alert_events (dedup_key)
    WHERE status = 'open';

CREATE INDEX alert_events_org_status_idx
    ON alert_events (org_id, status, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS alert_events;
DROP INDEX IF EXISTS probes_certificate_idx;
DROP INDEX IF EXISTS probes_due_idx;
ALTER TABLE probes DROP COLUMN IF EXISTS last_downtime_seconds;
ALTER TABLE probes DROP COLUMN IF EXISTS last_error;
ALTER TABLE probes DROP COLUMN IF EXISTS certificate_id;
