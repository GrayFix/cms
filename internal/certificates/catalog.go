package certificates

import (
	"context"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/store"
)

// IssuerInfo — безопасное представление issuer без ключей и секретов.
type IssuerInfo struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	Name         string
	Type         string
	DirectoryURL string
	CreatedAt    time.Time
}

// ListSummaries возвращает сертификаты всех организаций для UI платформенного
// администратора.
func (s *Service) ListSummaries(ctx context.Context, limit int32) ([]CertificateSummary, error) {
	if limit <= 0 || limit > maxListLimit {
		limit = maxListLimit
	}
	return s.deps.Repo.ListCertificateCards(ctx, limit)
}

// GetByID возвращает карточку сертификата без привязки к организации: доступ
// проверяет вызывающий слой (UI платформенного администратора).
func (s *Service) GetByID(ctx context.Context, certificateID uuid.UUID) (Card, error) {
	certificate, err := s.deps.Repo.GetCertificateByID(ctx, certificateID)
	if err != nil {
		return Card{}, err
	}

	card := Card{Certificate: certificate}
	if paused, pausedErr := s.deps.Repo.RenewalPaused(ctx, certificate.OrgID, certificateID); pausedErr == nil {
		card.RenewalPaused = paused
	}
	if org, orgErr := s.deps.Repo.GetOrganization(ctx, certificate.OrgID); orgErr == nil {
		if team, teamErr := s.deps.Repo.GetTeam(ctx, certificate.OrgID, certificate.TeamID); teamErr == nil {
			card.TeamPath = org.Name + " / " + team.Name
		}
	}
	if certificate.IssuerID.Valid {
		if issuer, issuerErr := s.deps.Repo.GetIssuerByID(ctx, uuid.UUID(certificate.IssuerID.Bytes)); issuerErr == nil {
			card.IssuerName = issuer.Name
		}
	}
	return card, nil
}

// ListVersions возвращает версии сертификата, новые первыми.
func (s *Service) ListVersions(ctx context.Context, certificateID uuid.UUID) ([]store.CertificateVersion, error) {
	return s.deps.Repo.ListVersions(ctx, certificateID)
}

// ListIssuers возвращает issuer'ы организации для формы выпуска.
func (s *Service) ListIssuers(ctx context.Context, orgID uuid.UUID) ([]store.Issuer, error) {
	return s.deps.Repo.ListIssuers(ctx, orgID)
}

// ListIssuerInfos возвращает issuer'ы организации без секретов.
func (s *Service) ListIssuerInfos(ctx context.Context, orgID uuid.UUID) ([]IssuerInfo, error) {
	issuers, err := s.deps.Repo.ListIssuers(ctx, orgID)
	if err != nil {
		return nil, err
	}
	infos := make([]IssuerInfo, 0, len(issuers))
	for _, issuer := range issuers {
		infos = append(infos, issuerInfo(issuer))
	}
	return infos, nil
}

// GetIssuerInfo возвращает issuer организации без секретов.
func (s *Service) GetIssuerInfo(ctx context.Context, orgID, issuerID uuid.UUID) (IssuerInfo, error) {
	issuer, err := s.deps.Repo.GetIssuerByID(ctx, issuerID)
	if err != nil {
		return IssuerInfo{}, err
	}
	if issuer.OrgID != orgID {
		return IssuerInfo{}, domain.NotFound("issuer_not_found", "issuer not found")
	}
	return issuerInfo(issuer), nil
}

// issuerInfo конвертирует store.Issuer в безопасное представление.
func issuerInfo(issuer store.Issuer) IssuerInfo {
	directoryURL := issuerDirectoryURL(issuer.Config)
	if directoryURL == "" {
		directoryURL = defaultDirectoryURL(issuer.Type)
	}
	createdAt := time.Time{}
	if issuer.CreatedAt.Valid {
		createdAt = issuer.CreatedAt.Time.UTC()
	}
	return IssuerInfo{
		ID:           issuer.ID,
		OrgID:        issuer.OrgID,
		Name:         issuer.Name,
		Type:         issuer.Type,
		DirectoryURL: directoryURL,
		CreatedAt:    createdAt,
	}
}

// CountByStatus возвращает распределение сертификатов по статусам.
func (s *Service) CountByStatus(ctx context.Context) (map[string]int64, error) {
	return s.deps.Repo.CountByStatus(ctx)
}
