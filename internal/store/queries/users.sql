-- name: CreateUser :one
INSERT INTO users (email, display_name, password_hash, is_platform_admin)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: GetUserByEmail :one
SELECT *
FROM users
WHERE email = $1;

-- name: GetUserByID :one
SELECT *
FROM users
WHERE id = $1;

-- name: GetUserByOIDCSubject :one
SELECT *
FROM users
WHERE oidc_subject = $1;

-- name: ListPlatformAdmins :many
SELECT *
FROM users
WHERE is_platform_admin = true
  AND is_active = true
ORDER BY email;

-- name: CreateOIDCUser :one
INSERT INTO users (email, display_name, oidc_subject)
VALUES ($1, $2, $3)
RETURNING *;

-- name: UpdateUserOIDCProfile :one
UPDATE users
SET oidc_subject = $2,
    email        = $3,
    display_name = $4
WHERE id = $1
RETURNING *;
