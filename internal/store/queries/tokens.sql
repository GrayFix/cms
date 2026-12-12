-- name: CreateToken :one
INSERT INTO api_tokens (org_id, team_id, name, token_hash, scopes, expires_at, is_platform_admin)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: GetTokenByHash :one
SELECT *
FROM api_tokens
WHERE token_hash = $1;

-- name: ListTokensByOrg :many
SELECT id, org_id, team_id, name, scopes, expires_at, last_used_at,
       revoked_at, created_at
FROM api_tokens
WHERE org_id = $1
ORDER BY created_at DESC, id DESC;

-- name: RevokeToken :execrows
UPDATE api_tokens
SET revoked_at = COALESCE(revoked_at, now())
WHERE id = $1 AND org_id = $2;

-- name: TouchToken :exec
UPDATE api_tokens
SET last_used_at = now()
WHERE id = $1;
