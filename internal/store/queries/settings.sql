-- name: ListSystemSettings :many
SELECT *
FROM system_settings
ORDER BY key;

-- name: UpsertSystemSetting :exec
INSERT INTO system_settings (key, value_enc, is_secret, updated_at, updated_by)
VALUES ($1, $2, $3, now(), $4)
ON CONFLICT (key) DO UPDATE
SET value_enc = EXCLUDED.value_enc,
    is_secret = EXCLUDED.is_secret,
    updated_at = now(),
    updated_by = EXCLUDED.updated_by;
