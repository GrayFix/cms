package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/probe"
	"cms/internal/store"
)

// ProbeService — операции с пробами, необходимые HTTP-слою.
type ProbeService interface {
	Create(ctx context.Context, req probe.CreateRequest) (store.Probe, error)
	List(ctx context.Context, orgID uuid.UUID, teamID *uuid.UUID) ([]store.ListProbesRow, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (store.Probe, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
}

// probeCreateRequest — тело POST /probes.
type probeCreateRequest struct {
	CertificateID *uuid.UUID `json:"certificate_id,omitempty"`
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	ServerName    string     `json:"servername"`
	IntervalSec   int        `json:"interval_sec"`
}

// probeResponse — представление пробы в API.
type probeResponse struct {
	ID                  uuid.UUID  `json:"id"`
	OrgID               uuid.UUID  `json:"org_id"`
	CertificateID       *uuid.UUID `json:"certificate_id,omitempty"`
	CertificateDomain   *string    `json:"certificate_domain,omitempty"`
	Host                string     `json:"host"`
	Port                int32      `json:"port"`
	ServerName          *string    `json:"servername,omitempty"`
	IntervalSec         int32      `json:"interval_sec"`
	Status              *string    `json:"status,omitempty"`
	LastCheckedAt       *time.Time `json:"last_checked_at,omitempty"`
	LastNotAfter        *time.Time `json:"last_not_after,omitempty"`
	LastFingerprint     *string    `json:"last_fingerprint,omitempty"`
	LastError           *string    `json:"last_error,omitempty"`
	LastDowntimeSeconds int32      `json:"last_downtime_seconds"`
}

// probeListResponse — страница проб.
type probeListResponse struct {
	Items []probeResponse `json:"items"`
}

// listProbes возвращает пробы организации.
func (h *apiHandlers) listProbes(w http.ResponseWriter, r *http.Request) {
	orgID, ok := h.orgForRead(w, r)
	if !ok {
		return
	}
	teamID, err := optionalUUIDQuery(r, "team_id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	probes, err := h.probes.List(r.Context(), orgID, teamID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	items := make([]probeResponse, 0, len(probes))
	for _, item := range probes {
		items = append(items, probeRowToResponse(item))
	}
	writeJSON(w, r, http.StatusOK, probeListResponse{Items: items})
}

// createProbe создаёт пробу TLS-эндпоинта.
func (h *apiHandlers) createProbe(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	var req probeCreateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	created, err := h.probes.Create(r.Context(), probe.CreateRequest{
		OrgID:         principal.OrgID,
		CertificateID: req.CertificateID,
		Host:          req.Host,
		Port:          req.Port,
		ServerName:    req.ServerName,
		IntervalSec:   req.IntervalSec,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, probeToResponse(created))
}

// getProbe возвращает пробу организации.
func (h *apiHandlers) getProbe(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	probeID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	found, err := h.probes.Get(r.Context(), principal.OrgID, probeID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, probeToResponse(found))
}

// deleteProbe удаляет пробу и отвечает 204.
func (h *apiHandlers) deleteProbe(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	probeID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.probes.Delete(r.Context(), principal.OrgID, probeID); err != nil {
		WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// orgForRead возвращает организацию из principal; platform_admin может выбрать
// org_id в query. Чужая организация для обычного токена недоступна.
func (h *apiHandlers) orgForRead(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return uuid.Nil, false
	}
	raw := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if raw == "" {
		return principal.OrgID, true
	}
	orgID, err := uuid.Parse(raw)
	if err != nil {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field: "org_id", Message: "org_id must be a valid UUID",
		}))
		return uuid.Nil, false
	}
	if !principal.RBACPrincipal().IsPlatformAdmin() && orgID != principal.OrgID {
		WriteError(w, r, domain.NotFound("organization_not_found", "organization not found"))
		return uuid.Nil, false
	}
	return orgID, true
}

// optionalUUIDQuery разбирает необязательный UUID из query.
func optionalUUIDQuery(r *http.Request, field string) (*uuid.UUID, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(field))
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, domain.Validation(domain.FieldError{
			Field: field, Message: field + " must be a valid UUID",
		})
	}
	return &id, nil
}

// probeToResponse конвертирует запись пробы в ответ API.
func probeToResponse(item store.Probe) probeResponse {
	response := probeResponse{
		ID:                  item.ID,
		OrgID:               item.OrgID,
		CertificateID:       uuidPtr(item.CertificateID),
		Host:                item.Host,
		Port:                item.Port,
		ServerName:          item.Servername,
		IntervalSec:         item.IntervalSec,
		Status:              item.Status,
		LastCheckedAt:       timePtr(item.LastCheckedAt),
		LastNotAfter:        timePtr(item.LastNotAfter),
		LastFingerprint:     item.LastFingerprint,
		LastError:           item.LastError,
		LastDowntimeSeconds: item.LastDowntimeSeconds,
	}
	return response
}

// probeRowToResponse конвертирует строку списка с доменом сертификата.
func probeRowToResponse(item store.ListProbesRow) probeResponse {
	response := probeResponse{
		ID:                  item.ID,
		OrgID:               item.OrgID,
		CertificateID:       uuidPtr(item.CertificateID),
		CertificateDomain:   item.CertificateDomain,
		Host:                item.Host,
		Port:                item.Port,
		ServerName:          item.Servername,
		IntervalSec:         item.IntervalSec,
		Status:              item.Status,
		LastCheckedAt:       timePtr(item.LastCheckedAt),
		LastNotAfter:        timePtr(item.LastNotAfter),
		LastFingerprint:     item.LastFingerprint,
		LastError:           item.LastError,
		LastDowntimeSeconds: item.LastDowntimeSeconds,
	}
	return response
}

// uuidPtr конвертирует pgtype.UUID в необязательный uuid.UUID.
func uuidPtr(value pgtype.UUID) *uuid.UUID {
	if !value.Valid {
		return nil
	}
	id := uuid.UUID(value.Bytes)
	return &id
}

// timePtr конвертирует pgtype.Timestamptz в необязательное время UTC.
func timePtr(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	utc := value.Time.UTC()
	return &utc
}
