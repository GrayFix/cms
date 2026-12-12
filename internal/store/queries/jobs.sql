-- name: CreateJob :one
INSERT INTO certificate_jobs (org_id, certificate_id, type, payload, run_after)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (certificate_id, type, COALESCE(payload ->> 'deployment_id', ''))
    WHERE status IN ('queued', 'running') DO NOTHING
RETURNING *;

-- name: CreateDeployJob :one
INSERT INTO certificate_jobs (org_id, certificate_id, type, payload, run_after)
VALUES (sqlc.arg(org_id), sqlc.arg(certificate_id), 'deploy',
        sqlc.arg(payload)::jsonb, sqlc.arg(run_after))
ON CONFLICT (certificate_id, type, COALESCE(payload ->> 'deployment_id', ''))
    WHERE status IN ('queued', 'running') DO NOTHING
RETURNING *;

-- name: GetJobByID :one
SELECT *
FROM certificate_jobs
WHERE id = $1;

-- name: GetJobByIDForOrg :one
SELECT *
FROM certificate_jobs
WHERE id = $1 AND org_id = $2;

-- name: GetActiveJobByCertificate :one
SELECT *
FROM certificate_jobs
WHERE certificate_id = $1
  AND type = $2
  AND status IN ('queued', 'running')
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: GetLatestJobByCertificate :one
SELECT *
FROM certificate_jobs
WHERE certificate_id = $1
  AND type = $2
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: GetIdempotencyKey :one
SELECT *
FROM idempotency_keys
WHERE org_id = $1 AND key = $2;

-- name: CreateIdempotencyKey :exec
INSERT INTO idempotency_keys (org_id, key, request_hash, certificate_id)
VALUES ($1, $2, $3, $4);

-- name: ClaimJobs :many
WITH candidates AS (
    SELECT id
    FROM certificate_jobs
    WHERE status = 'queued'
      AND run_after <= now()
      AND type = ANY(sqlc.arg(types)::text[])
    ORDER BY run_after, created_at, id
    FOR UPDATE SKIP LOCKED
    LIMIT sqlc.arg(batch_size)::int
)
UPDATE certificate_jobs AS job
SET status = 'running',
    locked_at = now(),
    attempts = job.attempts + 1
FROM candidates
WHERE job.id = candidates.id
RETURNING job.id, job.org_id, job.certificate_id, job.type, job.payload,
          job.status, job.run_after, job.attempts, job.max_attempts,
          job.last_error, job.locked_at, job.created_at, job.updated_at;

-- name: MarkJobSucceeded :exec
UPDATE certificate_jobs
SET status = 'succeeded',
    locked_at = NULL,
    last_error = NULL
WHERE id = $1;

-- name: MarkJobFailed :exec
UPDATE certificate_jobs
SET status = 'failed',
    locked_at = NULL,
    last_error = $2
WHERE id = $1;

-- name: RescheduleJob :exec
UPDATE certificate_jobs
SET status = 'queued',
    run_after = $2,
    last_error = $3,
    locked_at = NULL
WHERE id = $1;

-- name: ReleaseJob :exec
UPDATE certificate_jobs
SET status = 'queued',
    attempts = GREATEST(attempts - 1, 0),
    locked_at = NULL
WHERE id = $1;

-- name: DeferJob :exec
UPDATE certificate_jobs
SET status = 'queued',
    run_after = $2,
    locked_at = NULL,
    attempts = GREATEST(attempts - 1, 0)
WHERE id = $1;

-- name: RequeueStaleJobs :many
-- Возвращает в очередь задачи, захваченные экземпляром, который упал: они
-- остались в running с locked_at старше cutoff. Попытка не расходуется
-- (захват её увеличил), last_error сохраняется как контекст предыдущей ошибки.
UPDATE certificate_jobs
SET status = 'queued',
    locked_at = NULL,
    attempts = GREATEST(attempts - 1, 0)
WHERE status = 'running'
  AND locked_at IS NOT NULL
  AND locked_at < sqlc.arg(cutoff)::timestamptz
  AND type = ANY(sqlc.arg(types)::text[])
RETURNING id;
