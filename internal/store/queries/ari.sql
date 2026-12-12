-- ARI (ACME Renewal Information, RFC 9773): проверка окна продления,
-- предложенного CA, и сохранение результата в certificates.

-- name: ListCertificatesForARICheck :many
SELECT c.id,
       c.org_id,
       c.not_before,
       c.not_after,
       c.next_renewal_at,
       v.cert_pem
FROM certificates c
JOIN certificate_versions v
  ON v.certificate_id = c.id AND v.is_current
WHERE c.status IN ('active', 'expiring')
  AND c.source = 'acme'
  AND c.issuer_id IS NOT NULL
  AND c.not_after > sqlc.arg(now)::timestamptz
  AND (c.ari_checked_at IS NULL
       OR c.ari_checked_at <= sqlc.arg(stale_before)::timestamptz)
ORDER BY c.ari_checked_at NULLS FIRST, c.id
LIMIT sqlc.arg(row_limit)::int;

-- name: UpdateCertificateARI :one
UPDATE certificates
SET ari_checked_at = $2,
    ari_window_start = $3,
    ari_window_end = $4,
    next_renewal_at = $5
WHERE id = $1
RETURNING *;

-- name: ClearCertificateARI :one
UPDATE certificates
SET ari_checked_at = $2,
    ari_window_start = NULL,
    ari_window_end = NULL,
    next_renewal_at = $3
WHERE id = $1
RETURNING *;
