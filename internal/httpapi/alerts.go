package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/alerts"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/store"
)

// AlertService — операции с алертами, необходимые HTTP-слою.
type AlertService interface {
	List(ctx context.Context, filter alerts.ListFilter) ([]store.AlertEvent, error)
	ResolveByID(ctx context.Context, orgID, alertID uuid.UUID) (store.AlertEvent, error)
}

// alertResponse — представление алерта в API.
type alertResponse struct {
	ID            uuid.UUID  `json:"id"`
	OrgID         uuid.UUID  `json:"org_id"`
	CertificateID *uuid.UUID `json:"certificate_id,omitempty"`
	ProbeID       *uuid.UUID `json:"probe_id,omitempty"`
	Kind          string     `json:"kind"`
	Severity      string     `json:"severity"`
	ThresholdDays *int32     `json:"threshold_days,omitempty"`
	DedupKey      string     `json:"dedup_key"`
	Status        string     `json:"status"`
	Message       string     `json:"message"`
	CreatedAt     time.Time  `json:"created_at"`
	ResolvedAt    *time.Time `json:"resolved_at,omitempty"`
}

// alertListResponse — список алертов.
type alertListResponse struct {
	Items []alertResponse `json:"items"`
}

// listAlerts возвращает алерты организации с фильтрами status и kind.
func (h *apiHandlers) listAlerts(w http.ResponseWriter, r *http.Request) {
	orgID, ok := h.orgForRead(w, r)
	if !ok {
		return
	}
	limit, err := parseLimit(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	items, err := h.alerts.List(r.Context(), alerts.ListFilter{
		OrgID:  orgID,
		Status: strings.TrimSpace(r.URL.Query().Get("status")),
		Kind:   strings.TrimSpace(r.URL.Query().Get("kind")),
		Limit:  limit,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}
	response := make([]alertResponse, 0, len(items))
	for _, item := range items {
		response = append(response, alertToResponse(item))
	}
	writeJSON(w, r, http.StatusOK, alertListResponse{Items: response})
}

// resolveAlert закрывает алерт организации и возвращает его состояние.
func (h *apiHandlers) resolveAlert(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	alertID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	resolved, err := h.alerts.ResolveByID(r.Context(), principal.OrgID, alertID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, alertToResponse(resolved))
}

// alertToResponse конвертирует запись алерта в ответ API.
func alertToResponse(item store.AlertEvent) alertResponse {
	return alertResponse{
		ID:            item.ID,
		OrgID:         item.OrgID,
		CertificateID: uuidPtr(item.CertificateID),
		ProbeID:       uuidPtr(item.ProbeID),
		Kind:          item.Kind,
		Severity:      item.Severity,
		ThresholdDays: item.ThresholdDays,
		DedupKey:      item.DedupKey,
		Status:        item.Status,
		Message:       item.Message,
		CreatedAt:     item.CreatedAt.Time.UTC(),
		ResolvedAt:    timePtr(item.ResolvedAt),
	}
}
