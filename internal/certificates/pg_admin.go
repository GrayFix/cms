package certificates

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"cms/internal/domain"
	"cms/internal/store"
)

// RenewalPaused сообщает, приостановлено ли автоматическое продление.
func (r *PGRepository) RenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID) (bool, error) {
	var paused bool
	err := r.pool.QueryRow(ctx,
		`SELECT renewal_paused FROM certificates WHERE id = $1 AND org_id = $2`,
		certificateID, orgID).Scan(&paused)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, domain.NotFound("certificate_not_found", "certificate not found")
		}
		return false, fmt.Errorf("get renewal paused: %w", err)
	}
	return paused, nil
}

// SetRenewalPaused включает или выключает автоматическое продление.
func (r *PGRepository) SetRenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID, paused bool) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE certificates SET renewal_paused = $3 WHERE id = $1 AND org_id = $2`,
		certificateID, orgID, paused)
	if err != nil {
		return fmt.Errorf("set renewal paused: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("certificate_not_found", "certificate not found")
	}
	return nil
}

// MoveCertificateTeam переносит сертификат в другую команду организации.
func (r *PGRepository) MoveCertificateTeam(ctx context.Context, orgID, certificateID, teamID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE certificates SET team_id = $3 WHERE id = $1 AND org_id = $2`,
		certificateID, orgID, teamID)
	if err != nil {
		return fmt.Errorf("move certificate team: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("certificate_not_found", "certificate not found")
	}
	return nil
}

// GetVersionDownload возвращает выбранную версию сертификата с ключом.
func (r *PGRepository) GetVersionDownload(ctx context.Context, orgID, certificateID, versionID uuid.UUID) (DownloadRecord, error) {
	certificate, err := r.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return DownloadRecord{}, err
	}
	var version store.CertificateVersion
	err = r.pool.QueryRow(ctx, `
		SELECT id, certificate_id, cert_pem, chain_pem, key_id, order_url, created_at, is_current
		FROM certificate_versions
		WHERE id = $1 AND certificate_id = $2`, versionID, certificateID).
		Scan(&version.ID, &version.CertificateID, &version.CertPem, &version.ChainPem,
			&version.KeyID, &version.OrderUrl, &version.CreatedAt, &version.IsCurrent)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DownloadRecord{}, domain.NotFound("certificate_version_not_found", "certificate version not found")
		}
		return DownloadRecord{}, fmt.Errorf("get certificate version: %w", err)
	}
	privateKey, err := r.queries.GetPrivateKeyByID(ctx, version.KeyID)
	if err != nil {
		return DownloadRecord{}, fmt.Errorf("get certificate version key: %w", err)
	}
	return DownloadRecord{Certificate: certificate, Version: version, PrivateKey: privateKey}, nil
}

// ResetRenewalStatus возвращает сертификат из renewing в актуальный статус
// после исчерпания попыток продления.
func (r *PGRepository) ResetRenewalStatus(ctx context.Context, certificateID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE certificates
		SET status = CASE
			WHEN not_after IS NULL THEN 'active'
			WHEN not_after < now() THEN 'expired'
			WHEN not_after < now() + interval '30 days' THEN 'expiring'
			ELSE 'active'
		END
		WHERE id = $1 AND status = 'renewing'`, certificateID)
	if err != nil {
		return fmt.Errorf("reset renewal status: %w", err)
	}
	return nil
}

// DeleteCertificate удаляет сертификат и связанные версии/ключи.
func (r *PGRepository) DeleteCertificate(ctx context.Context, orgID, certificateID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx,
		`DELETE FROM certificates WHERE id = $1 AND org_id = $2`,
		certificateID, orgID)
	if err != nil {
		return fmt.Errorf("delete certificate: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("certificate_not_found", "certificate not found")
	}
	return nil
}
