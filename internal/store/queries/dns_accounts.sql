-- name: CreateDNSAccount :one
INSERT INTO dns_accounts (
    org_id, provider_type, name, username, secret_enc, dek_enc, kek_id, is_default
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
)
RETURNING *;

-- name: ListDNSAccounts :many
SELECT *
FROM dns_accounts
WHERE org_id = $1
ORDER BY name, id;

-- name: GetDNSAccount :one
SELECT *
FROM dns_accounts
WHERE org_id = $1 AND id = $2;

-- name: UpdateDNSAccount :one
UPDATE dns_accounts
SET provider_type = $3,
    name = $4,
    username = $5,
    secret_enc = $6,
    dek_enc = $7,
    kek_id = $8,
    is_default = $9
WHERE org_id = $1 AND id = $2
RETURNING *;

-- name: DeleteDNSAccount :execrows
DELETE FROM dns_accounts
WHERE org_id = $1 AND id = $2;

-- name: ClearDefaultDNSAccounts :exec
UPDATE dns_accounts
SET is_default = false
WHERE org_id = $1
  AND provider_type = $2
  AND is_default
  AND id <> $3;

-- name: MarkDNSAccountDefault :execrows
UPDATE dns_accounts
SET is_default = true
WHERE org_id = $1 AND id = $2;

-- name: GetDefaultDNSAccount :one
SELECT *
FROM dns_accounts
WHERE org_id = $1 AND is_default
ORDER BY provider_type, name
LIMIT 1;
