package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/domain"
	"cms/internal/store"
)

// ImportCertificate записывает ключ, импортированный сертификат, текущую
// версию и аудит в одной транзакции. Дубликат по fingerprint среди активных
// сертификатов организации даёт certificate_exists.
func (r *PGRepository) ImportCertificate(ctx context.Context, req ImportCertificateRequest) (store.Certificate, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return store.Certificate{}, fmt.Errorf("begin import transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := store.New(tx)
	existing, err := q.GetActiveCertificateByFingerprint(ctx, store.GetActiveCertificateByFingerprintParams{
		OrgID:             req.OrgID,
		FingerprintSha256: stringPtr(req.Fingerprint),
	})
	switch {
	case err == nil:
		return store.Certificate{}, domain.Conflict("certificate_exists",
			fmt.Sprintf("certificate %s is already imported", existing.ID))
	case !errors.Is(err, pgx.ErrNoRows):
		return store.Certificate{}, fmt.Errorf("find certificate by fingerprint: %w", err)
	}

	privateKey, err := q.CreatePrivateKey(ctx, store.CreatePrivateKeyParams{
		Algorithm: req.KeyAlgorithm,
		KeyEnc:    req.KeyEnc,
		DekEnc:    req.DEKEnc,
		KekID:     req.KEKID,
	})
	if err != nil {
		return store.Certificate{}, fmt.Errorf("create private key: %w", err)
	}

	certificate, err := q.CreateImportedCertificate(ctx, store.CreateImportedCertificateParams{
		OrgID:             req.OrgID,
		TeamID:            req.TeamID,
		PrimaryDomain:     req.PrimaryDomain,
		Sans:              req.Domains,
		ValidationType:    stringPtr(req.ValidationType),
		NotBefore:         timestamptz(req.NotBefore),
		NotAfter:          timestamptz(req.NotAfter),
		Serial:            stringPtr(req.Serial),
		FingerprintSha256: stringPtr(req.Fingerprint),
		KeyAlgorithm:      stringPtr(req.KeyAlgorithm),
		NextRenewalAt:     timestamptz(req.NextRenewalAt),
	})
	if err != nil {
		return store.Certificate{}, fmt.Errorf("create imported certificate: %w", err)
	}

	if _, err := q.CreateCertificateVersion(ctx, store.CreateCertificateVersionParams{
		CertificateID: certificate.ID,
		CertPem:       req.CertPEM,
		ChainPem:      stringPtr(req.ChainPEM),
		KeyID:         privateKey.ID,
	}); err != nil {
		return store.Certificate{}, fmt.Errorf("create certificate version: %w", err)
	}

	if err := q.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		OrgID:        pgtype.UUID{Bytes: req.OrgID, Valid: true},
		ActorType:    actorType(req.ActorType),
		ActorID:      actorID(req.ActorID),
		Action:       "certificate.imported",
		ResourceType: "certificate",
		ResourceID:   stringPtr(certificate.ID.String()),
		Details:      importedDetails(certificate, req),
	}); err != nil {
		return store.Certificate{}, fmt.Errorf("create audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return store.Certificate{}, fmt.Errorf("commit import transaction: %w", err)
	}
	return certificate, nil
}

// RevokeCertificate фиксирует отзыв и аудит. Повторный отзыв даёт конфликт.
func (r *PGRepository) RevokeCertificate(ctx context.Context, req RevokeCertificateRequest) (store.Certificate, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return store.Certificate{}, fmt.Errorf("begin revoke transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := store.New(tx)
	reason := req.Reason
	if reason == "" {
		reason = localRevokeReason
	}
	certificate, err := q.UpdateCertificateRevoked(ctx, store.UpdateCertificateRevokedParams{
		ID:        req.CertificateID,
		RevokedAt: timestamptz(req.RevokedAt),
		Reason:    &reason,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if _, getErr := q.GetCertificateByIDForOrg(ctx, store.GetCertificateByIDForOrgParams{
				ID:    req.CertificateID,
				OrgID: req.OrgID,
			}); getErr == nil {
				return store.Certificate{}, domain.Conflict("certificate_already_revoked",
					"certificate is already revoked")
			}
			return store.Certificate{}, domain.NotFound("certificate_not_found", "certificate not found")
		}
		return store.Certificate{}, fmt.Errorf("update certificate revoked: %w", err)
	}
	if certificate.OrgID != req.OrgID {
		return store.Certificate{}, domain.NotFound("certificate_not_found", "certificate not found")
	}

	if err := q.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		OrgID:        pgtype.UUID{Bytes: req.OrgID, Valid: true},
		ActorType:    actorType(req.ActorType),
		ActorID:      actorID(req.ActorID),
		Action:       "certificate.revoked",
		ResourceType: "certificate",
		ResourceID:   stringPtr(certificate.ID.String()),
		Details:      revokedDetails(certificate, req),
	}); err != nil {
		return store.Certificate{}, fmt.Errorf("create audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return store.Certificate{}, fmt.Errorf("commit revoke transaction: %w", err)
	}
	return certificate, nil
}

// importedDetails сериализует детали события certificate.imported.
func importedDetails(certificate store.Certificate, req ImportCertificateRequest) string {
	details, err := json.Marshal(map[string]any{
		"certificate_id":  certificate.ID.String(),
		"domains":         req.Domains,
		"validation_type": req.ValidationType,
		"serial":          req.Serial,
		"fingerprint":     req.Fingerprint,
		"key_algorithm":   req.KeyAlgorithm,
		"source":          "import",
	})
	if err != nil {
		return "{}"
	}
	return string(details)
}

// revokedDetails сериализует детали события certificate.revoked.
func revokedDetails(certificate store.Certificate, req RevokeCertificateRequest) string {
	details, err := json.Marshal(map[string]any{
		"certificate_id": certificate.ID.String(),
		"reason":         req.Reason,
		"acme_revoked":   req.ACMERevoked,
		"source":         certificate.Source,
		"serial":         stringValue(certificate.Serial),
	})
	if err != nil {
		return "{}"
	}
	return string(details)
}
