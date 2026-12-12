package certificates

import (
	"context"
	"time"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/rbac"
)

// VersionPEM — PEM-материалы выбранной версии для просмотра.
type VersionPEM struct {
	ID        uuid.UUID
	CertPEM   string
	ChainPEM  string
	CreatedAt time.Time
	Current   bool
	Serial    string
	NotAfter  *time.Time
}

// GetVersionPEM возвращает PEM выбранной версии без приватного ключа.
func (s *Service) GetVersionPEM(ctx context.Context, orgID, certificateID, versionID uuid.UUID) (VersionPEM, error) {
	record, err := s.deps.Repo.GetVersionDownload(ctx, orgID, certificateID, versionID)
	if err != nil {
		return VersionPEM{}, err
	}
	if err := auth.AuthorizeAny(ctx,
		[]rbac.Permission{rbac.PermCertDownload, rbac.PermDeployRun},
		orgID, &record.Certificate.TeamID); err != nil {
		return VersionPEM{}, err
	}
	result := VersionPEM{
		ID:        record.Version.ID,
		CertPEM:   record.Version.CertPem,
		ChainPEM:  stringValue(record.Version.ChainPem),
		CreatedAt: record.Version.CreatedAt.Time.UTC(),
		Current:   record.Version.IsCurrent,
	}
	if certificate, parseErr := parseCertificate(record.Version.CertPem); parseErr == nil {
		result.Serial = certificate.SerialNumber.String()
		notAfter := certificate.NotAfter.UTC()
		result.NotAfter = &notAfter
	}
	return result, nil
}
