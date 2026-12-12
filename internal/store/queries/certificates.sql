-- name: CreateIssuer :one
INSERT INTO issuers (org_id, type, name, config, is_default)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetIssuerByOrgAndName :one
SELECT *
FROM issuers
WHERE org_id = $1 AND name = $2;

-- name: ListIssuersByOrg :many
SELECT *
FROM issuers
WHERE org_id = $1
ORDER BY created_at, id;

-- name: GetAcmeAccountByIssuer :one
SELECT *
FROM acme_accounts
WHERE issuer_id = $1
ORDER BY created_at, id
LIMIT 1;

-- name: CreateAcmeAccount :one
INSERT INTO acme_accounts (issuer_id, email, account_key_enc, registration_url, kek_id)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: UpdateAcmeAccountRegistration :one
UPDATE acme_accounts
SET registration_url = $2
WHERE id = $1
RETURNING *;

-- name: ListDomainsByOrg :many
SELECT *
FROM domains
WHERE org_id = $1
ORDER BY created_at, id;

-- name: CreatePrivateKey :one
INSERT INTO private_keys (algorithm, key_enc, dek_enc, kek_id)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: FindCertificateBySans :one
SELECT *
FROM certificates
WHERE org_id = $1
  AND team_id = $2
  AND issuer_id = $3
  AND sans = sqlc.arg(sans)::text[]
  AND dns_account_id IS NOT DISTINCT FROM sqlc.narg(dns_account_id)::uuid
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: CreateCertificate :one
INSERT INTO certificates (
    org_id, team_id, primary_domain, sans, issuer_id, source,
    validation_type, status, not_before, not_after, serial,
    fingerprint_sha256, key_algorithm, next_renewal_at
) VALUES (
    $1, $2, $3, $4, $5, 'acme',
    'DV', 'active', $6, $7, $8,
    $9, $10, $11
)
RETURNING *;

-- name: UpdateCertificateIssued :one
UPDATE certificates
SET sans = $2,
    primary_domain = $3,
    status = 'active',
    not_before = $4,
    not_after = $5,
    serial = $6,
    fingerprint_sha256 = $7,
    key_algorithm = $8,
    next_renewal_at = $9,
    ari_checked_at = NULL,
    ari_window_start = NULL,
    ari_window_end = NULL,
    last_error = NULL,
    renewal_attempts = 0
WHERE id = $1
RETURNING *;

-- name: ClearCurrentCertificateVersions :exec
UPDATE certificate_versions
SET is_current = false
WHERE certificate_id = $1 AND is_current;

-- name: CreateCertificateVersion :one
INSERT INTO certificate_versions (
    certificate_id, cert_pem, chain_pem, key_id, order_url, is_current
) VALUES (
    $1, $2, $3, $4, $5, true
)
RETURNING *;

-- name: GetCertificateByID :one
SELECT *
FROM certificates
WHERE id = $1;

-- name: GetCertificateByIDForOrg :one
SELECT *
FROM certificates
WHERE id = $1 AND org_id = $2;

-- name: ListCertificates :many
SELECT *
FROM certificates
WHERE org_id = $1
  AND (sqlc.narg(team_id)::uuid IS NULL OR team_id = sqlc.narg(team_id))
  AND (sqlc.narg(status)::text IS NULL OR status = sqlc.narg(status))
  AND (sqlc.narg(source)::text IS NULL OR source = sqlc.narg(source))
  AND (sqlc.narg(domain)::text IS NULL
       OR primary_domain = sqlc.narg(domain)
       OR sqlc.narg(domain)::text = ANY(sans))
  AND (sqlc.narg(cursor_created_at)::timestamptz IS NULL
       OR (created_at, id) < (sqlc.narg(cursor_created_at)::timestamptz, sqlc.narg(cursor_id)::uuid))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(row_limit)::int;

-- name: CreatePendingCertificate :one
INSERT INTO certificates (
    org_id, team_id, primary_domain, sans, issuer_id, source, validation_type, status,
    dns_account_id
) VALUES (
    $1, $2, $3, $4, $5, 'acme', 'DV', 'pending',
    $6
)
RETURNING *;

-- name: FindPendingCertificateBySans :one
SELECT *
FROM certificates
WHERE org_id = $1
  AND team_id = $2
  AND issuer_id = $3
  AND sans = sqlc.arg(sans)::text[]
  AND status = 'pending'
  AND dns_account_id IS NOT DISTINCT FROM sqlc.narg(dns_account_id)::uuid
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: GetIssuerByID :one
SELECT *
FROM issuers
WHERE id = $1;

-- name: GetPrivateKeyByID :one
SELECT *
FROM private_keys
WHERE id = $1;

-- name: ListCertificateCards :many
SELECT c.id, c.org_id, c.primary_domain, c.sans, c.status, c.source, c.not_after,
       c.next_renewal_at, c.created_at, o.name AS org_name, t.name AS team_name
FROM certificates c
JOIN organizations o ON o.id = c.org_id
JOIN teams t ON t.id = c.team_id
ORDER BY c.created_at DESC, c.id DESC
LIMIT sqlc.arg(row_limit)::int;

-- name: ListCertificateVersions :many
SELECT *
FROM certificate_versions
WHERE certificate_id = $1
ORDER BY created_at DESC, id DESC;

-- name: CountCertificatesByStatus :many
SELECT status, count(*) AS count
FROM certificates
GROUP BY status;

-- name: ListCertificatesDueForRenewal :many
SELECT c.*
FROM certificates c
WHERE c.status IN ('active', 'expiring')
  AND c.source = 'acme'
  AND c.issuer_id IS NOT NULL
  AND (
      (c.next_renewal_at IS NOT NULL
       AND c.next_renewal_at <= sqlc.arg(due_at)::timestamptz)
      OR (c.ari_window_start IS NOT NULL
          AND c.ari_window_start <= sqlc.arg(ari_now)::timestamptz)
  )
  AND NOT EXISTS (
      SELECT 1
      FROM certificate_jobs j
      WHERE j.certificate_id = c.id
        AND j.type = 'renew'
        AND j.status IN ('queued', 'running')
  )
ORDER BY c.next_renewal_at NULLS LAST, c.id
LIMIT sqlc.arg(row_limit)::int;

-- name: GetCurrentCertificateVersion :one
SELECT *
FROM certificate_versions
WHERE certificate_id = $1 AND is_current;

-- name: GetActiveCertificateByFingerprint :one
SELECT *
FROM certificates
WHERE org_id = $1
  AND fingerprint_sha256 = $2
  AND status IN ('active', 'expiring')
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: CreateImportedCertificate :one
INSERT INTO certificates (
    org_id, team_id, primary_domain, sans, issuer_id, source, validation_type,
    status, not_before, not_after, serial, fingerprint_sha256, key_algorithm,
    next_renewal_at
) VALUES (
    $1, $2, $3, $4, NULL, 'import', $5,
    'active', $6, $7, $8, $9, $10,
    $11
)
RETURNING *;

-- name: UpdateCertificateRevoked :one
UPDATE certificates
SET status = 'revoked',
    revoked_at = $2,
    revoke_reason = sqlc.narg(reason)
WHERE id = $1 AND status <> 'revoked'
RETURNING *;
