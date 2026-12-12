-- name: CreateDeployment :one
INSERT INTO deployments (org_id, certificate_id, name, target_type, config, format,
                         secret_enc, dek_enc, kek_id, auto_deploy)
VALUES (sqlc.arg(org_id), sqlc.arg(certificate_id), sqlc.arg(name), sqlc.arg(target_type),
        sqlc.arg(config)::jsonb, sqlc.arg(format), sqlc.arg(secret_enc),
        sqlc.arg(dek_enc), sqlc.narg(kek_id), sqlc.arg(auto_deploy))
RETURNING *;

-- name: GetDeploymentSecret :one
SELECT secret_enc, dek_enc, kek_id
FROM deployments
WHERE id = sqlc.arg(id) AND org_id = sqlc.arg(org_id);

-- name: UpdateDeployment :one
UPDATE deployments
SET name = sqlc.arg(name),
    target_type = sqlc.arg(target_type),
    format = sqlc.arg(format),
    config = sqlc.arg(config)::jsonb,
    auto_deploy = sqlc.arg(auto_deploy),
    enabled = sqlc.arg(enabled),
    secret_enc = CASE
        WHEN sqlc.arg(target_type)::text = 'pull' THEN NULL
        ELSE COALESCE(sqlc.narg(secret_enc)::bytea, secret_enc)
    END,
    dek_enc = CASE
        WHEN sqlc.arg(target_type)::text = 'pull' THEN NULL
        ELSE COALESCE(sqlc.narg(dek_enc)::bytea, dek_enc)
    END,
    kek_id = CASE
        WHEN sqlc.arg(target_type)::text = 'pull' THEN NULL
        ELSE COALESCE(sqlc.narg(kek_id)::text, kek_id)
    END
WHERE id = sqlc.arg(id) AND org_id = sqlc.arg(org_id)
RETURNING id;

-- name: ListAutoDeployDeployments :many
SELECT id, org_id, certificate_id, name, target_type, config, format
FROM deployments
WHERE certificate_id = sqlc.arg(certificate_id)
  AND auto_deploy
  AND enabled
  AND target_type <> 'pull'
ORDER BY name, id;

-- name: GetDeployment :one
SELECT d.*, c.primary_domain AS certificate_domain,
       c.fingerprint_sha256 AS certificate_fingerprint,
       c.team_id AS certificate_team_id
FROM deployments d
JOIN certificates c ON c.id = d.certificate_id
WHERE d.id = sqlc.arg(id) AND d.org_id = sqlc.arg(org_id);

-- name: GetDeploymentByID :one
SELECT d.*, c.primary_domain AS certificate_domain,
       c.fingerprint_sha256 AS certificate_fingerprint,
       c.team_id AS certificate_team_id
FROM deployments d
JOIN certificates c ON c.id = d.certificate_id
WHERE d.id = sqlc.arg(id);

-- name: ListDeployments :many
SELECT d.*, c.primary_domain AS certificate_domain,
       c.fingerprint_sha256 AS certificate_fingerprint,
       c.team_id AS certificate_team_id
FROM deployments d
JOIN certificates c ON c.id = d.certificate_id
WHERE d.org_id = sqlc.arg(org_id)
  AND (sqlc.narg(certificate_id)::uuid IS NULL
       OR d.certificate_id = sqlc.narg(certificate_id)::uuid)
ORDER BY d.name, d.id;

-- name: ListDeploymentsByCertificate :many
SELECT d.*, c.primary_domain AS certificate_domain,
       c.fingerprint_sha256 AS certificate_fingerprint,
       c.team_id AS certificate_team_id
FROM deployments d
JOIN certificates c ON c.id = d.certificate_id
WHERE d.certificate_id = sqlc.arg(certificate_id)
ORDER BY d.name, d.id;

-- name: ListAllDeployments :many
SELECT d.*, o.name AS org_name, c.primary_domain AS certificate_domain,
       c.fingerprint_sha256 AS certificate_fingerprint,
       c.team_id AS certificate_team_id
FROM deployments d
JOIN organizations o ON o.id = d.org_id
JOIN certificates c ON c.id = d.certificate_id
ORDER BY d.name, d.id
LIMIT sqlc.arg(row_limit)::int;

-- name: DeleteDeployment :execrows
DELETE FROM deployments
WHERE id = sqlc.arg(id) AND org_id = sqlc.arg(org_id);

-- name: RecordDeploymentRun :one
WITH updated AS (
    UPDATE deployments
    SET last_run_at = now(),
        last_status = sqlc.arg(status)::text,
        last_error = sqlc.narg(last_error)::text
    WHERE id = sqlc.arg(deployment_id)::uuid
      AND org_id = sqlc.arg(org_id)::uuid
    RETURNING id, org_id
)
INSERT INTO deployment_runs (deployment_id, org_id, status, fingerprint, message)
SELECT id, org_id, sqlc.arg(status)::text, sqlc.arg(fingerprint)::text,
       sqlc.arg(message)::text
FROM updated
RETURNING *;

-- name: ListDeploymentRuns :many
SELECT *
FROM deployment_runs
WHERE deployment_id = sqlc.arg(deployment_id)
ORDER BY finished_at DESC, id
LIMIT sqlc.arg(row_limit)::int;
