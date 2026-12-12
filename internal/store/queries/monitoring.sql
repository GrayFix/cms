-- name: ListExpiryCandidates :many
SELECT id, org_id, primary_domain, not_after, status
FROM certificates
WHERE status IN ('active', 'expiring')
  AND not_after IS NOT NULL
ORDER BY not_after, id
LIMIT sqlc.arg(row_limit)::int;

-- name: UpdateCertificateExpiryStatus :exec
UPDATE certificates
SET status = $2
WHERE id = $1 AND status IN ('active', 'expiring');

-- name: ListOverdueQueuedJobs :many
SELECT id, org_id, certificate_id, run_after
FROM certificate_jobs
WHERE status = 'queued'
  AND run_after <= sqlc.arg(before)::timestamptz
ORDER BY run_after, id
LIMIT sqlc.arg(row_limit)::int;

-- name: CountCertificatesExpiringWithin :one
SELECT count(*) AS count
FROM certificates
WHERE status IN ('active', 'expiring')
  AND not_after IS NOT NULL
  AND not_after <= now() + make_interval(days => sqlc.arg(days)::int);

-- name: ListNearestExpirations :many
SELECT c.id, c.org_id, o.name AS org_name, c.primary_domain, c.not_after
FROM certificates c
JOIN organizations o ON o.id = c.org_id
WHERE c.status IN ('active', 'expiring')
  AND c.not_after IS NOT NULL
ORDER BY c.not_after, c.id
LIMIT sqlc.arg(row_limit)::int;
