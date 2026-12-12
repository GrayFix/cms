-- name: CreateTeam :one
INSERT INTO teams (org_id, name, slug)
VALUES ($1, $2, $3)
RETURNING *;

-- name: GetTeam :one
SELECT *
FROM teams
WHERE id = $1 AND org_id = $2;

-- name: GetTeamByOrgAndSlug :one
SELECT *
FROM teams
WHERE org_id = $1 AND slug = $2;

-- name: ListTeams :many
SELECT *
FROM teams
WHERE org_id = $1
ORDER BY created_at, id
LIMIT $2 OFFSET $3;

-- name: CountTeams :one
SELECT count(*)
FROM teams;
