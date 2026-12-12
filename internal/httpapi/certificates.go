package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/certificates"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

const (
	// idempotencyHeader — заголовок идемпотентной заявки на выпуск.
	idempotencyHeader = "Idempotency-Key"
	// maxImportBytes ограничивает размер multipart-загрузки импорта.
	maxImportBytes = 5 << 20
)

// certificateStatuses — допустимые значения фильтра status.
var certificateStatuses = map[string]struct{}{
	"pending":  {},
	"active":   {},
	"expiring": {},
	"expired":  {},
	"revoked":  {},
	"error":    {},
}

// CertificateService — операции с сертификатами, необходимые HTTP-слою.
type CertificateService interface {
	Request(ctx context.Context, req certificates.Request) (certificates.RequestResult, error)
	List(ctx context.Context, filter certificates.ListFilter) (certificates.ListResult, error)
	Get(ctx context.Context, orgID, certificateID uuid.UUID) (certificates.Card, error)
	Renew(ctx context.Context, orgID, certificateID uuid.UUID, keyType string) (uuid.UUID, error)
	Download(ctx context.Context, orgID, certificateID uuid.UUID) (certificates.Download, error)
	Import(ctx context.Context, req certificates.ImportRequest) (certificates.ImportResult, error)
	RevokeWithActor(ctx context.Context, orgID, certificateID uuid.UUID, reason, actorType, actorID string) (certificates.Card, error)
	Export(ctx context.Context, orgID, certificateID uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error)
	ListIssuerInfos(ctx context.Context, orgID uuid.UUID) ([]certificates.IssuerInfo, error)
	GetIssuerInfo(ctx context.Context, orgID, issuerID uuid.UUID) (certificates.IssuerInfo, error)
	InitIssuer(ctx context.Context, req certificates.InitIssuerRequest) (certificates.InitIssuerResult, error)
	GetJob(ctx context.Context, orgID, jobID uuid.UUID) (store.CertificateJob, error)
}

// certificateRequest — тело POST /certificates.
type certificateRequest struct {
	TeamID       uuid.UUID  `json:"team_id"`
	Domains      []string   `json:"domains"`
	Issuer       string     `json:"issuer"`
	KeyAlgorithm string     `json:"key_algorithm"`
	DNSAccountID *uuid.UUID `json:"dns_account_id,omitempty"`
}

// renewRequest — необязательное тело POST /certificates/{id}/renew.
type renewRequest struct {
	KeyAlgorithm string `json:"key_algorithm"`
}

// revokeRequest — тело POST /certificates/{id}/revoke.
type revokeRequest struct {
	Reason string `json:"reason"`
}

// exportRequest — тело POST /certificates/{id}/export.
type exportRequest struct {
	Format   string `json:"format"`
	Password string `json:"password"`
	Alias    string `json:"alias"`
}

// acceptedCertificate — ответ на асинхронную заявку.
type acceptedCertificate struct {
	CertificateID uuid.UUID `json:"certificate_id"`
	JobID         uuid.UUID `json:"job_id"`
}

// acceptedRenew — ответ на постановку продления.
type acceptedRenew struct {
	JobID uuid.UUID `json:"job_id"`
}

// certificateResponse — представление сертификата в API.
type certificateResponse struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	TeamID            uuid.UUID  `json:"team_id"`
	PrimaryDomain     string     `json:"primary_domain"`
	Sans              []string   `json:"sans"`
	IssuerID          *uuid.UUID `json:"issuer_id,omitempty"`
	IssuerName        string     `json:"issuer_name,omitempty"`
	Source            string     `json:"source"`
	ValidationType    *string    `json:"validation_type,omitempty"`
	Status            string     `json:"status"`
	NotBefore         *time.Time `json:"not_before,omitempty"`
	NotAfter          *time.Time `json:"not_after,omitempty"`
	Serial            *string    `json:"serial,omitempty"`
	FingerprintSHA256 *string    `json:"fingerprint_sha256,omitempty"`
	KeyAlgorithm      *string    `json:"key_algorithm,omitempty"`
	LastError         *string    `json:"last_error,omitempty"`
	NextRenewalAt     *time.Time `json:"next_renewal_at,omitempty"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokeReason      *string    `json:"revoke_reason,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// certificateListResponse — страница сертификатов.
type certificateListResponse struct {
	Items      []certificateResponse `json:"items"`
	NextCursor string                `json:"next_cursor,omitempty"`
}

// jobResponse — представление задачи.
type jobResponse struct {
	ID            uuid.UUID `json:"id"`
	CertificateID uuid.UUID `json:"certificate_id"`
	Type          string    `json:"type"`
	Status        string    `json:"status"`
	Attempts      int32     `json:"attempts"`
	MaxAttempts   int32     `json:"max_attempts"`
	RunAfter      time.Time `json:"run_after"`
	LastError     *string   `json:"last_error,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// createCertificate ставит асинхронную заявку на выпуск.
func (h *apiHandlers) createCertificate(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	idempotencyKey := strings.TrimSpace(r.Header.Get(idempotencyHeader))
	if idempotencyKey == "" {
		WriteError(w, r, domain.ValidationCode("idempotency_key_required",
			"Idempotency-Key header is required"))
		return
	}

	var req certificateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	if len(req.Domains) == 0 {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field:   "domains",
			Message: "at least one domain is required",
		}))
		return
	}
	keyType, err := parseKeyAlgorithm(req.KeyAlgorithm)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	result, err := h.certs.Request(r.Context(), certificates.Request{
		OrgID:          principal.OrgID,
		TeamID:         req.TeamID,
		Issuer:         req.Issuer,
		Domains:        req.Domains,
		KeyType:        keyType,
		DNSAccountID:   req.DNSAccountID,
		IdempotencyKey: idempotencyKey,
		ActorType:      auditActorToken,
		ActorID:        principal.TokenID.String(),
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	// Событие certificate.requested записано сервисом в его транзакции.
	_ = audit.WithAction(r.Context(), "certificate.requested", "certificate", result.CertificateID.String())
	audit.MarkRecorded(r.Context())

	writeJSON(w, r, http.StatusAccepted, acceptedCertificate{
		CertificateID: result.CertificateID,
		JobID:         result.JobID,
	})
}

// listCertificates возвращает сертификаты организации.
func (h *apiHandlers) listCertificates(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	limit, err := parseLimit(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	filter := certificates.ListFilter{
		OrgID:  principal.OrgID,
		Status: r.URL.Query().Get("status"),
		Source: r.URL.Query().Get("source"),
		Domain: r.URL.Query().Get("domain"),
		Limit:  limit,
		Cursor: r.URL.Query().Get("cursor"),
	}
	if filter.Source != "" && filter.Source != "acme" && filter.Source != "import" {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field:   "source",
			Message: "source is invalid",
		}))
		return
	}
	if filter.Status != "" {
		if _, ok := certificateStatuses[filter.Status]; !ok {
			WriteError(w, r, domain.Validation(domain.FieldError{
				Field:   "status",
				Message: "status is invalid",
			}))
			return
		}
	}
	if rawTeam := r.URL.Query().Get("team_id"); rawTeam != "" {
		teamID, parseErr := uuid.Parse(rawTeam)
		if parseErr != nil {
			WriteError(w, r, domain.Validation(domain.FieldError{
				Field:   "team_id",
				Message: "team_id must be a valid UUID",
			}))
			return
		}
		filter.TeamID = &teamID
	}

	result, err := h.certs.List(r.Context(), filter)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	items := make([]certificateResponse, 0, len(result.Items))
	actor, _ := rbacPrincipalFromRequest(r)
	for _, card := range result.Items {
		if !canReadCertificate(actor, card) {
			continue
		}
		items = append(items, certificateToResponse(card))
	}
	writeJSON(w, r, http.StatusOK, certificateListResponse{Items: items, NextCursor: result.NextCursor})
}

// getCertificate возвращает карточку сертификата.
func (h *apiHandlers) getCertificate(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	card, err := h.certs.Get(r.Context(), principal.OrgID, certificateID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, certificateToResponse(card))
}

// renewCertificate ставит задачу ручного продления.
func (h *apiHandlers) renewCertificate(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var req renewRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	if _, err := parseKeyAlgorithm(req.KeyAlgorithm); err != nil {
		WriteError(w, r, err)
		return
	}

	jobID, err := h.certs.Renew(r.Context(), principal.OrgID, certificateID, req.KeyAlgorithm)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusAccepted, acceptedRenew{JobID: jobID})
}

// downloadCertificate отдаёт zip с сертификатом, цепочкой и ключом.
func (h *apiHandlers) downloadCertificate(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	material, err := h.certs.Download(r.Context(), principal.OrgID, certificateID)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	archive, err := material.ArchiveWithPassword("")
	if err != nil {
		WriteError(w, r, fmt.Errorf("build certificate archive: %w", err))
		return
	}

	h.record(r, principal.OrgID, "certificate.downloaded", "certificate", certificateID.String(), map[string]any{
		"serial":     material.Serial,
		"not_after":  material.NotAfter.UTC().Format(time.RFC3339),
		"domains":    material.Domains,
		"archive":    "pem",
		"file_count": 3,
	})

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "certificate-"+certificateID.String()+".zip"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

// importCertificate принимает multipart с cert/key/chain или PFX.
func (h *apiHandlers) importCertificate(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxImportBytes)
	if err := r.ParseMultipartForm(maxImportBytes); err != nil {
		WriteError(w, r, domain.ValidationCode("invalid_certificate",
			"upload must be a multipart form no larger than 5 MiB"))
		return
	}

	teamID, err := uuid.Parse(strings.TrimSpace(r.FormValue("team_id")))
	if err != nil {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field:   "team_id",
			Message: "team_id must be a valid UUID",
		}))
		return
	}

	certPEM, err := readUpload(r, "cert")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	keyPEM, err := readUpload(r, "key")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	chainPEM, err := readUpload(r, "chain")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	result, err := h.certs.Import(r.Context(), certificates.ImportRequest{
		OrgID:     principal.OrgID,
		TeamID:    teamID,
		CertPEM:   certPEM,
		KeyPEM:    keyPEM,
		ChainPEM:  chainPEM,
		Password:  r.FormValue("password"),
		ActorType: auditActorToken,
		ActorID:   principal.TokenID.String(),
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	// Событие certificate.imported записано сервисом в его транзакции.
	_ = audit.WithAction(r.Context(), "certificate.imported", "certificate",
		result.Certificate.ID.String())
	audit.MarkRecorded(r.Context())
	writeJSON(w, r, http.StatusCreated, certificateToResponse(certificates.Card{
		Certificate: result.Certificate,
	}))
}

// revokeCertificate отзывает сертификат в ACME или локально.
func (h *apiHandlers) revokeCertificate(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var req revokeRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}

	card, err := h.certs.RevokeWithActor(r.Context(), principal.OrgID, certificateID,
		req.Reason, auditActorToken, principal.TokenID.String())
	if err != nil {
		WriteError(w, r, err)
		return
	}

	// Событие certificate.revoked записано сервисом в его транзакции.
	_ = audit.WithAction(r.Context(), "certificate.revoked", "certificate", certificateID.String())
	audit.MarkRecorded(r.Context())
	writeJSON(w, r, http.StatusOK, certificateToResponse(card))
}

// exportCertificate отдаёт PEM-zip, PFX или JKS.
func (h *apiHandlers) exportCertificate(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var req exportRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}

	result, err := h.certs.Export(r.Context(), principal.OrgID, certificateID, certificates.ExportRequest{
		Format:   req.Format,
		Password: req.Password,
		Alias:    req.Alias,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "certificate.downloaded", "certificate", certificateID.String(),
		map[string]any{"format": result.Format, "filename": result.Filename})
	writeExport(w, result)
}

// writeExport отдаёт бинарный файл с запретом кэширования.
func writeExport(w http.ResponseWriter, result certificates.ExportResult) {
	w.Header().Set("Content-Type", result.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", result.Filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result.Data)
}

// readUpload читает необязательный файл multipart-формы.
func readUpload(r *http.Request, field string) ([]byte, error) {
	file, _, err := r.FormFile(field)
	if err != nil {
		if errors.Is(err, http.ErrMissingFile) {
			return nil, nil
		}
		return nil, domain.ValidationCode("invalid_certificate", field+" file is invalid")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxImportBytes+1))
	if err != nil {
		return nil, domain.ValidationCode("invalid_certificate", field+" file is invalid")
	}
	if len(data) > maxImportBytes {
		return nil, domain.ValidationCode("invalid_certificate", field+" file is too large")
	}
	return data, nil
}

// getJob возвращает статус задачи.
func (h *apiHandlers) getJob(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	jobID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	job, err := h.certs.GetJob(r.Context(), principal.OrgID, jobID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	// Команда задачи проверяется через карточку сертификата: GetJob не знает
	// team_id, а Get выполняет проверку cert.read по команде.
	if _, err := h.certs.Get(r.Context(), principal.OrgID, job.CertificateID); err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, jobToResponse(job))
}

// parseKeyAlgorithm переводит строку из API в тип ключа lego.
func parseKeyAlgorithm(raw string) (certcrypto.KeyType, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return certcrypto.EC256, nil
	}
	keyType, err := certcrypto.ToKeyType(value)
	if err != nil {
		return "", domain.Validation(domain.FieldError{
			Field:   "key_algorithm",
			Message: "key_algorithm must be one of rsa2048, rsa3072, rsa4096, ec256, ec384",
		})
	}
	return keyType, nil
}

// decodeOptionalJSON разбирает тело, если оно непустое.
func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	return decodeJSONBody(w, r, dst)
}

// certificateIDFromPath разбирает id сертификата из пути.
func certificateIDFromPath(r *http.Request) (uuid.UUID, error) {
	return uuidFromParam(r, "id", "id")
}

// uuidFromParam разбирает UUID из параметра пути.
func uuidFromParam(r *http.Request, param, field string) (uuid.UUID, error) {
	id, err := uuid.Parse(chi.URLParam(r, param))
	if err != nil {
		return uuid.Nil, domain.Validation(domain.FieldError{
			Field:   field,
			Message: field + " must be a valid UUID",
		})
	}
	return id, nil
}

// canReadCertificate проверяет доступ к карточке с учётом команды.
func canReadCertificate(p rbac.Principal, card certificates.Card) bool {
	teamID := card.Certificate.TeamID
	return rbac.Allowed(p, rbac.PermCertRead, rbac.Resource{
		OrgID: card.Certificate.OrgID, TeamID: &teamID,
	})
}

// certificateToResponse конвертирует карточку в ответ API.
func certificateToResponse(card certificates.Card) certificateResponse {
	certificate := card.Certificate

	response := certificateResponse{
		ID:                certificate.ID,
		OrgID:             certificate.OrgID,
		TeamID:            certificate.TeamID,
		PrimaryDomain:     certificate.PrimaryDomain,
		Sans:              certificate.Sans,
		IssuerName:        card.IssuerName,
		Source:            certificate.Source,
		ValidationType:    certificate.ValidationType,
		Status:            certificate.Status,
		Serial:            certificate.Serial,
		FingerprintSHA256: certificate.FingerprintSha256,
		KeyAlgorithm:      certificate.KeyAlgorithm,
		LastError:         certificate.LastError,
		CreatedAt:         certificate.CreatedAt.Time.UTC(),
		UpdatedAt:         certificate.UpdatedAt.Time.UTC(),
	}
	if certificate.IssuerID.Valid {
		issuerID := uuid.UUID(certificate.IssuerID.Bytes)
		response.IssuerID = &issuerID
	}
	if certificate.NotBefore.Valid {
		notBefore := certificate.NotBefore.Time.UTC()
		response.NotBefore = &notBefore
	}
	if certificate.NotAfter.Valid {
		notAfter := certificate.NotAfter.Time.UTC()
		response.NotAfter = &notAfter
	}
	if certificate.NextRenewalAt.Valid {
		nextRenewal := certificate.NextRenewalAt.Time.UTC()
		response.NextRenewalAt = &nextRenewal
	}
	if certificate.RevokedAt.Valid {
		revokedAt := certificate.RevokedAt.Time.UTC()
		response.RevokedAt = &revokedAt
	}
	response.RevokeReason = certificate.RevokeReason
	return response
}

// jobToResponse конвертирует задачу в ответ API.
func jobToResponse(job store.CertificateJob) jobResponse {
	return jobResponse{
		ID:            job.ID,
		CertificateID: job.CertificateID,
		Type:          job.Type,
		Status:        job.Status,
		Attempts:      job.Attempts,
		MaxAttempts:   job.MaxAttempts,
		RunAfter:      job.RunAfter.Time.UTC(),
		LastError:     job.LastError,
		CreatedAt:     job.CreatedAt.Time.UTC(),
		UpdatedAt:     job.UpdatedAt.Time.UTC(),
	}
}
