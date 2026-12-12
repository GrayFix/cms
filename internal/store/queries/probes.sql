-- name: CreateProbe :one
INSERT INTO probes (org_id, certificate_id, host, port, servername, interval_sec)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: GetProbeByID :one
SELECT *
FROM probes
WHERE id = $1;

-- name: GetProbeByIDForOrg :one
SELECT *
FROM probes
WHERE id = $1 AND org_id = $2;

-- name: ListProbes :many
SELECT p.*, c.primary_domain AS certificate_domain
FROM probes p
LEFT JOIN certificates c ON c.id = p.certificate_id
WHERE p.org_id = $1
  AND (sqlc.narg(team_id)::uuid IS NULL OR c.team_id = sqlc.narg(team_id))
ORDER BY p.id;

-- name: ListAllProbes :many
SELECT p.*, o.name AS org_name, c.primary_domain AS certificate_domain
FROM probes p
JOIN organizations o ON o.id = p.org_id
LEFT JOIN certificates c ON c.id = p.certificate_id
ORDER BY p.id
LIMIT sqlc.arg(row_limit)::int;

-- name: DeleteProbe :execrows
DELETE FROM probes
WHERE id = $1 AND org_id = $2;

-- name: ClaimDueProbes :many
WITH due AS (
    SELECT *
    FROM probes
    WHERE last_checked_at IS NULL
       OR last_checked_at + make_interval(secs => interval_sec) <= now()
    ORDER BY last_checked_at ASC NULLS FIRST, id
    FOR UPDATE SKIP LOCKED
    LIMIT sqlc.arg(batch_size)::int
), claimed AS (
    UPDATE probes AS p
    SET last_checked_at = now()
    FROM due
    WHERE p.id = due.id
    RETURNING p.*
)
SELECT claimed.*,
       due.last_checked_at AS previous_checked_at,
       due.last_downtime_seconds AS previous_downtime_seconds,
       cert.primary_domain AS certificate_domain,
       cert.fingerprint_sha256 AS certificate_fingerprint
FROM claimed
JOIN due ON due.id = claimed.id
LEFT JOIN certificates cert ON cert.id = claimed.certificate_id;

-- name: UpdateProbeResult :exec
UPDATE probes
SET last_checked_at = $2,
    last_not_after = $3,
    last_fingerprint = $4,
    last_error = $5,
    last_downtime_seconds = $6,
    status = $7
WHERE id = $1;

-- name: CountProbeErrors :one
SELECT count(*) AS count
FROM probes
WHERE status = 'error';
