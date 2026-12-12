-- name: CreateOrganization :one
INSERT INTO organizations (name, slug)
VALUES ($1, $2)
RETURNING *;

-- name: GetOrganization :one
SELECT *
FROM organizations
WHERE id = $1;

-- name: GetOrganizationBySlug :one
SELECT *
FROM organizations
WHERE slug = $1;

-- name: ListOrganizations :many
SELECT *
FROM organizations
ORDER BY created_at, id
LIMIT $1 OFFSET $2;

-- name: CountOrganizations :one
SELECT count(*)
FROM organizations;
