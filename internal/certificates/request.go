package certificates

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// Ограничения списка и идемпотентности.
const (
	defaultListLimit     int32 = 50
	maxListLimit         int32 = 200
	maxIdempotencyKeyLen       = 128
	cursorSeparator            = "|"
)

// Request — заявка на асинхронный выпуск сертификата.
type Request struct {
	OrgID          uuid.UUID
	TeamID         uuid.UUID
	Issuer         string
	Domains        []string
	KeyType        certcrypto.KeyType
	DNSAccountID   *uuid.UUID
	IdempotencyKey string
	ActorType      string
	ActorID        string
}

// RequestResult — идентификаторы созданных заявки и задачи.
type RequestResult struct {
	CertificateID uuid.UUID
	JobID         uuid.UUID
}

// ListFilter — фильтры списка сертификатов организации.
type ListFilter struct {
	OrgID  uuid.UUID
	TeamID *uuid.UUID
	Status string
	Source string
	Domain string
	Limit  int32
	Cursor string
}

// Card — сертификат с именем issuer для карточки.
type Card struct {
	Certificate   store.Certificate
	IssuerName    string
	TeamPath      string
	RenewalPaused bool
}

// ListResult — страница сертификатов и курсор следующей страницы.
type ListResult struct {
	Items      []Card
	NextCursor string
}

// Download — расшифрованные материалы текущей версии сертификата.
type Download struct {
	CertificateID uuid.UUID
	CertPEM       string
	ChainPEM      string
	KeyPEM        string
	Serial        string
	Domains       []string
	NotAfter      time.Time
}

// CreateRequestedRequest — данные транзакционного создания заявки.
type CreateRequestedRequest struct {
	OrgID          uuid.UUID
	TeamID         uuid.UUID
	IssuerID       uuid.UUID
	PrimaryDomain  string
	Domains        []string
	KeyType        string
	DNSAccountID   *uuid.UUID
	IdempotencyKey string
	RequestHash    string
	ActorType      string
	ActorID        string
}

// EnsureCertificateRequest — поиск или создание pending-сертификата для CLI.
type EnsureCertificateRequest struct {
	OrgID         uuid.UUID
	TeamID        uuid.UUID
	IssuerID      uuid.UUID
	PrimaryDomain string
	Domains       []string
	DNSAccountID  *uuid.UUID
}

// SaveVersionRequest — данные для транзакционной записи версии сертификата.
type SaveVersionRequest struct {
	CertificateID uuid.UUID
	PrimaryDomain string
	Domains       []string
	CertPEM       string
	ChainPEM      string
	KeyEnc        []byte
	DEKEnc        []byte
	KEKID         string
	Algorithm     string
	NotBefore     time.Time
	NotAfter      time.Time
	Serial        string
	Fingerprint   string
	NextRenewalAt time.Time
	OrderURL      string
	Action        string
	ActorType     string
	ActorID       string
}

// ListQuery — параметры запроса списка сертификатов.
type ListQuery struct {
	OrgID           uuid.UUID
	TeamID          *uuid.UUID
	Status          string
	Source          string
	Domain          string
	CursorCreatedAt *time.Time
	CursorID        *uuid.UUID
	Limit           int32
}

// CreateRenewJobRequest — постановка задачи продления.
type CreateRenewJobRequest struct {
	OrgID         uuid.UUID
	CertificateID uuid.UUID
	KeyType       string
	RunAfter      time.Time
	// Manual — ручное продление: окно обслуживания не применяется.
	Manual bool
	// MarkRenewing — переводит сертификат в статус renewing на время задачи.
	MarkRenewing bool
}

// CertificateSummary — строка списка сертификатов в UI.
type CertificateSummary struct {
	ID            uuid.UUID
	OrgID         uuid.UUID
	TeamID        uuid.UUID
	PrimaryDomain string
	Sans          []string
	Status        string
	Source        string
	NotAfter      *time.Time
	NextRenewalAt *time.Time
	RenewalPaused bool
	CreatedAt     time.Time
	OrgName       string
	TeamName      string
}

// DownloadRecord — текущая версия, сертификат и зашифрованный ключ.
type DownloadRecord struct {
	Certificate store.Certificate
	Version     store.CertificateVersion
	PrivateKey  store.PrivateKey
}

// Request создаёт pending-сертификат и issue-задачу идемпотентно по ключу из
// заголовка Idempotency-Key. Тот же ключ с другим запросом даёт
// idempotency_conflict.
func (s *Service) Request(ctx context.Context, req Request) (RequestResult, error) {
	teamID := req.TeamID
	if err := auth.Authorize(ctx, rbac.PermCertIssue, req.OrgID, &teamID); err != nil {
		return RequestResult{}, err
	}
	prepared, err := s.prepareIssue(ctx, req.OrgID, req.TeamID, req.Issuer, req.Domains, req.KeyType, req.DNSAccountID)
	if err != nil {
		return RequestResult{}, err
	}

	key := strings.TrimSpace(req.IdempotencyKey)
	if key == "" {
		return RequestResult{}, domain.ValidationCode("idempotency_key_required", "Idempotency-Key header is required")
	}
	if len(key) > maxIdempotencyKeyLen {
		return RequestResult{}, domain.Validation(domain.FieldError{
			Field:   "Idempotency-Key",
			Message: "idempotency key must not exceed 128 characters",
		})
	}

	return s.deps.Repo.CreateRequested(ctx, CreateRequestedRequest{
		OrgID:          prepared.OrgID,
		TeamID:         prepared.TeamID,
		IssuerID:       prepared.IssuerID,
		PrimaryDomain:  prepared.Domains[0],
		Domains:        prepared.Domains,
		KeyType:        prepared.KeyType.String(),
		DNSAccountID:   prepared.DNSAccountID,
		IdempotencyKey: key,
		RequestHash:    requestHash(prepared),
		ActorType:      req.ActorType,
		ActorID:        req.ActorID,
	})
}

// List возвращает страницу сертификатов организации.
func (s *Service) List(ctx context.Context, filter ListFilter) (ListResult, error) {
	if filter.OrgID == uuid.Nil {
		return ListResult{}, domain.Validation(domain.FieldError{Field: "org_id", Message: "organization is required"})
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}

	query := ListQuery{
		OrgID:  filter.OrgID,
		TeamID: filter.TeamID,
		Status: strings.TrimSpace(filter.Status),
		Source: strings.TrimSpace(filter.Source),
		Domain: strings.TrimSpace(filter.Domain),
		Limit:  limit + 1,
	}
	if filter.Cursor != "" {
		createdAt, id, err := decodeCursor(filter.Cursor)
		if err != nil {
			return ListResult{}, err
		}
		query.CursorCreatedAt = &createdAt
		query.CursorID = &id
	}

	records, err := s.deps.Repo.ListCertificates(ctx, query)
	if err != nil {
		return ListResult{}, err
	}

	result := ListResult{Items: make([]Card, 0, len(records))}
	if len(records) > int(limit) {
		records = records[:limit]
		last := records[len(records)-1]
		if last.CreatedAt.Valid {
			result.NextCursor = encodeCursor(last.CreatedAt.Time, last.ID)
		}
	}
	for _, record := range records {
		result.Items = append(result.Items, Card{Certificate: record})
	}
	return result, nil
}

// Get возвращает карточку сертификата организации.
func (s *Service) Get(ctx context.Context, orgID, certificateID uuid.UUID) (Card, error) {
	certificate, err := s.deps.Repo.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return Card{}, err
	}
	if err := auth.Authorize(ctx, rbac.PermCertRead, orgID, &certificate.TeamID); err != nil {
		return Card{}, err
	}

	card := Card{Certificate: certificate}
	if certificate.IssuerID.Valid {
		if issuer, issuerErr := s.deps.Repo.GetIssuerByID(ctx, uuid.UUID(certificate.IssuerID.Bytes)); issuerErr == nil {
			card.IssuerName = issuer.Name
		}
	}
	return card, nil
}

// Reissue ставит задачу перевыпуска отозванного сертификата. Новый сертификат
// создаётся как новая версия существующей записи.
func (s *Service) Reissue(ctx context.Context, orgID, certificateID uuid.UUID, keyTypeRaw string) (uuid.UUID, error) {
	certificate, err := s.deps.Repo.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return uuid.Nil, err
	}
	if err := auth.Authorize(ctx, rbac.PermCertIssue, orgID, &certificate.TeamID); err != nil {
		return uuid.Nil, err
	}
	if certificate.Status != statusRevoked {
		return uuid.Nil, domain.Conflict("certificate_not_reissuable",
			fmt.Sprintf("certificate cannot be reissued in status %s", certificate.Status))
	}
	if certificate.Source == "import" || !certificate.IssuerID.Valid {
		return uuid.Nil, domain.Conflict("certificate_not_reissuable",
			"imported certificates cannot be reissued")
	}

	keyType, err := resolveKeyType(keyTypeRaw, certificate.KeyAlgorithm)
	if err != nil {
		return uuid.Nil, err
	}

	return s.deps.Repo.CreateRenewJob(ctx, CreateRenewJobRequest{
		OrgID:         orgID,
		CertificateID: certificateID,
		KeyType:       keyType.String(),
		RunAfter:      time.Now().UTC(),
		Manual:        true,
		MarkRenewing:  false,
	})
}

// Renew ставит задачу ручного продления. Окно обслуживания на ручной запуск не
// распространяется.
func (s *Service) Renew(ctx context.Context, orgID, certificateID uuid.UUID, keyTypeRaw string) (uuid.UUID, error) {
	certificate, err := s.deps.Repo.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return uuid.Nil, err
	}
	if err := auth.Authorize(ctx, rbac.PermCertIssue, orgID, &certificate.TeamID); err != nil {
		return uuid.Nil, err
	}
	if certificate.Status != statusActive && certificate.Status != statusExpiring {
		return uuid.Nil, domain.Conflict("certificate_not_renewable",
			fmt.Sprintf("certificate cannot be renewed in status %s", certificate.Status))
	}
	if certificate.Source == "import" || !certificate.IssuerID.Valid {
		return uuid.Nil, domain.Conflict("certificate_not_renewable",
			"imported certificates are renewed outside CMS")
	}

	keyType, err := resolveKeyType(keyTypeRaw, certificate.KeyAlgorithm)
	if err != nil {
		return uuid.Nil, err
	}

	return s.deps.Repo.CreateRenewJob(ctx, CreateRenewJobRequest{
		OrgID:         orgID,
		CertificateID: certificateID,
		KeyType:       keyType.String(),
		RunAfter:      time.Now().UTC(),
		Manual:        true,
		MarkRenewing:  true,
	})
}

// Download возвращает zip-материалы: сертификат, цепочку и расшифрованный ключ.
// Ключ живёт только в памяти ответа.
func (s *Service) Download(ctx context.Context, orgID, certificateID uuid.UUID) (Download, error) {
	if err := s.validateDeps(); err != nil {
		return Download{}, err
	}

	record, err := s.deps.Repo.GetDownload(ctx, orgID, certificateID)
	if err != nil {
		return Download{}, err
	}
	if record.Certificate.Status == statusRevoked {
		return Download{}, domain.NotFound("certificate_version_not_found", "no actual certificate version")
	}
	if err := auth.AuthorizeAny(ctx,
		[]rbac.Permission{rbac.PermCertDownload, rbac.PermDeployRun},
		orgID, &record.Certificate.TeamID); err != nil {
		return Download{}, err
	}

	keyPEM, err := s.deps.KeyStore.Decrypt(ctx, record.PrivateKey.KeyEnc, record.PrivateKey.DekEnc, record.PrivateKey.KekID)
	if err != nil {
		return Download{}, fmt.Errorf("decrypt private key: %w", err)
	}

	return Download{
		CertificateID: certificateID,
		CertPEM:       record.Version.CertPem,
		ChainPEM:      stringValue(record.Version.ChainPem),
		KeyPEM:        string(keyPEM),
		Serial:        stringValue(record.Certificate.Serial),
		Domains:       record.Certificate.Sans,
		NotAfter:      timeOrZero(record.Certificate.NotAfter),
	}, nil
}

// GetJob возвращает задачу организации.
func (s *Service) GetJob(ctx context.Context, orgID, jobID uuid.UUID) (store.CertificateJob, error) {
	return s.deps.Repo.GetJob(ctx, orgID, jobID)
}

// requestHash строит канонический хеш заявки: команда, issuer, набор SAN, тип
// ключа и DNS-кред. Порядок доменов не влияет на результат.
func requestHash(prepared preparedIssue) string {
	domains := append([]string(nil), prepared.Domains...)
	sort.Strings(domains)

	accountID := "-"
	if prepared.DNSAccountID != nil {
		accountID = prepared.DNSAccountID.String()
	}

	payload := strings.Join([]string{
		prepared.TeamID.String(),
		prepared.IssuerID.String(),
		strings.Join(domains, ","),
		prepared.KeyType.String(),
		accountID,
	}, "\x00")

	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// encodeCursor кодирует позицию (created_at, id) в непрозрачную строку.
func encodeCursor(createdAt time.Time, id uuid.UUID) string {
	raw := createdAt.UTC().Format(time.RFC3339Nano) + cursorSeparator + id.String()
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// decodeCursor разбирает курсор списка.
func decodeCursor(raw string) (time.Time, uuid.UUID, error) {
	invalid := domain.Validation(domain.FieldError{
		Field:   "cursor",
		Message: "cursor is invalid",
	})

	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return time.Time{}, uuid.Nil, invalid
	}
	parts := strings.SplitN(string(decoded), cursorSeparator, 2)
	if len(parts) != 2 {
		return time.Time{}, uuid.Nil, invalid
	}
	createdAt, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, uuid.Nil, invalid
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return time.Time{}, uuid.Nil, invalid
	}
	return createdAt.UTC(), id, nil
}
