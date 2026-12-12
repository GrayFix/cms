-- name: CreateAlert :execrows
INSERT INTO alert_events (
    org_id, certificate_id, probe_id, kind, severity, threshold_days, dedup_key, message
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
)
ON CONFLICT (dedup_key) WHERE status = 'open' DO NOTHING;

-- name: ResolveAlert :execrows
UPDATE alert_events
SET status = 'resolved',
    resolved_at = now()
WHERE dedup_key = $1 AND status = 'open';

-- name: ResolveAlertsByPrefix :execrows
UPDATE alert_events
SET status = 'resolved',
    resolved_at = now()
WHERE dedup_key LIKE sqlc.arg(prefix)::text || '%'
  AND status = 'open';

-- name: GetAlertByIDForOrg :one
SELECT *
FROM alert_events
WHERE id = $1 AND org_id = $2;

-- name: ResolveAlertByID :execrows
UPDATE alert_events
SET status = 'resolved',
    resolved_at = now()
WHERE id = $1 AND org_id = $2 AND status = 'open';

-- name: ListAlerts :many
SELECT *
FROM alert_events
WHERE org_id = $1
  AND (sqlc.narg(status)::text IS NULL OR status = sqlc.narg(status))
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(row_limit)::int;

-- name: ListAllAlerts :many
SELECT a.*, o.name AS org_name
FROM alert_events a
JOIN organizations o ON o.id = a.org_id
WHERE (sqlc.narg(status)::text IS NULL OR a.status = sqlc.narg(status))
  AND (sqlc.narg(kind)::text IS NULL OR a.kind = sqlc.narg(kind))
ORDER BY a.created_at DESC, a.id DESC
LIMIT sqlc.arg(row_limit)::int;

-- name: ListRecentAlerts :many
SELECT a.*, o.name AS org_name
FROM alert_events a
JOIN organizations o ON o.id = a.org_id
ORDER BY a.created_at DESC, a.id DESC
LIMIT sqlc.arg(row_limit)::int;

-- name: CountOpenAlertsByKind :many
SELECT kind, count(*) AS count
FROM alert_events
WHERE status = 'open'
GROUP BY kind;

-- name: CountOpenAlerts :one
SELECT count(*) AS count
FROM alert_events
WHERE status = 'open';
