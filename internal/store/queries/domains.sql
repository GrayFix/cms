-- name: GetDomainByIDForOrg :one
SELECT *
FROM domains
WHERE id = $1 AND org_id = $2;

-- name: GetDomainByPattern :one
SELECT *
FROM domains
WHERE org_id = $1 AND pattern = $2;

-- name: SetDomainAccount :one
UPDATE domains
SET account_id = $3
WHERE id = $1 AND org_id = $2
RETURNING *;

-- name: CreateDomain :one
INSERT INTO domains (org_id, team_id, pattern, account_id)
SELECT $1, t.id, $3, $4
FROM teams t
WHERE t.id = $2 AND t.org_id = $1
RETURNING *;
