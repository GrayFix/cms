package certificates

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/acme"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

const (
	// maxRevokeReasonLen ограничивает причину отзыва.
	maxRevokeReasonLen = 512
	// localRevokeReason — причина по умолчанию для локальной отметки.
	localRevokeReason = "unspecified"
)

// RevokeCertificateRequest — транзакционная фиксация отзыва.
type RevokeCertificateRequest struct {
	OrgID         uuid.UUID
	CertificateID uuid.UUID
	Reason        string
	// ACMERevoked показывает, что сертификат отозван в ACME, а не только
	// отмечен локально (импортированный сертификат).
	ACMERevoked bool
	ActorType   string
	ActorID     string
	RevokedAt   time.Time
}

// Revoke отзывает сертификат. Для ACME-сертификата вызывается ACME-сервер,
// для импортированного или сертификата без issuer — только локальная отметка.
func (s *Service) Revoke(ctx context.Context, orgID, certificateID uuid.UUID, reason string) (Card, error) {
	return s.RevokeWithActor(ctx, orgID, certificateID, reason, "", "")
}

// RevokeWithActor — Revoke с явным автором события аудита.
func (s *Service) RevokeWithActor(ctx context.Context, orgID, certificateID uuid.UUID, reason, actorType, actorID string) (Card, error) {
	if s.deps.Repo == nil {
		return Card{}, errors.New("certificates: incomplete service dependencies")
	}

	certificate, err := s.deps.Repo.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return Card{}, err
	}
	if err := auth.AuthorizeAny(ctx,
		[]rbac.Permission{rbac.PermCertRevoke, rbac.PermCertIssue},
		orgID, &certificate.TeamID); err != nil {
		return Card{}, err
	}
	if certificate.Status == statusRevoked {
		return Card{}, domain.Conflict("certificate_already_revoked",
			"certificate is already revoked")
	}

	reason = strings.TrimSpace(reason)
	if len(reason) > maxRevokeReasonLen {
		return Card{}, domain.Validation(domain.FieldError{
			Field:   "reason",
			Message: "reason must not exceed 512 characters",
		})
	}

	acmeRevoked := false
	if certificate.Source == "acme" && certificate.IssuerID.Valid {
		if err := s.revokeACME(ctx, certificate, reason); err != nil {
			return Card{}, err
		}
		acmeRevoked = true
	}

	updated, err := s.deps.Repo.RevokeCertificate(ctx, RevokeCertificateRequest{
		OrgID:         orgID,
		CertificateID: certificateID,
		Reason:        reason,
		ACMERevoked:   acmeRevoked,
		ActorType:     actorType,
		ActorID:       actorID,
		RevokedAt:     s.now().UTC(),
	})
	if err != nil {
		return Card{}, err
	}

	return Card{Certificate: updated, IssuerName: s.issuerName(ctx, updated)}, nil
}

// revokeACME отзывает сертификат через ACME, используя issuer и аккаунт.
func (s *Service) revokeACME(ctx context.Context, certificate store.Certificate, reason string) error {
	if s.deps.ACME == nil {
		return domain.New(domain.KindBadGateway, "acme_failed",
			"ACME client is not configured")
	}
	revoker, ok := s.deps.ACME.(acme.Revoker)
	if !ok {
		return domain.New(domain.KindBadGateway, "acme_failed",
			"ACME client does not support revocation")
	}

	issuer, err := s.deps.Repo.GetIssuerByID(ctx, uuid.UUID(certificate.IssuerID.Bytes))
	if err != nil {
		return err
	}
	record, err := s.deps.Repo.GetDownload(ctx, certificate.OrgID, certificate.ID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(record.Version.CertPem) == "" {
		return domain.Conflict("certificate_not_revocable",
			"certificate has no issued version to revoke")
	}

	account, err := s.deps.Repo.GetAccount(ctx, issuer.ID)
	if err != nil {
		return err
	}
	accountKey, registrationURL, err := s.loadAccountKey(ctx, account)
	if err != nil {
		return err
	}

	if err := revoker.Revoke(ctx, acme.RevokeRequest{
		CertPEM: record.Version.CertPem,
		Account: acme.Account{
			Email:           account.Email,
			KeyPEM:          accountKey,
			RegistrationURL: registrationURL,
		},
		DirectoryURL: issuerDirectoryURL(issuer.Config),
		Reason:       reason,
	}); err != nil {
		if acme.IsAlreadyRevoked(err) {
			s.log.Info("certificate already revoked at ACME",
				"certificate_id", certificate.ID.String())
			return nil
		}
		return fmt.Errorf("acme revoke: %w", err)
	}
	return nil
}

// issuerName возвращает имя issuer для карточки, если он задан.
func (s *Service) issuerName(ctx context.Context, certificate store.Certificate) string {
	if !certificate.IssuerID.Valid {
		return ""
	}
	issuer, err := s.deps.Repo.GetIssuerByID(ctx, uuid.UUID(certificate.IssuerID.Bytes))
	if err != nil {
		return ""
	}
	return issuer.Name
}
