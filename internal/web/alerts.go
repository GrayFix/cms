package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/rbac"
)

// alertRowView — строка таблицы алертов.
type alertRowView struct {
	ID            uuid.UUID
	CertificateID uuid.UUID
	ProbeID       uuid.UUID
	OrgName       string
	Kind          string
	Severity      string
	Status        string
	Message       string
	CreatedAt     time.Time
	ResolvedAt    *time.Time
}

// alertsData — данные страницы алертов.
type alertsData struct {
	Alerts        []alertRowView
	Organizations []organizationView
	OrgFilter     string
	StatusFilter  string
	KindFilter    string
	KindOptions   []string
	Statuses      []string
}

// listAlerts показывает алерты доступных организаций с фильтрами.
func (h *Handler) listAlerts(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	if statusFilter == "" {
		statusFilter = "open"
	}
	kindFilter := strings.TrimSpace(r.URL.Query().Get("kind"))
	orgFilter := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if orgFilter != "" {
		parsed, err := uuid.Parse(orgFilter)
		if err != nil || !scope.allows(parsed) {
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
	}

	data := alertsData{
		Organizations: scope.Organizations,
		OrgFilter:     orgFilter,
		StatusFilter:  statusFilter,
		KindFilter:    kindFilter,
		KindOptions:   []string{"expiry", "renewal_failed", "mismatch", "probe_error", "downtime", "window_missed"},
		Statuses:      []string{"open", "resolved"},
	}
	items, err := h.alerts.ListAll(r.Context(), statusFilter, kindFilter, pageLimit)
	if err != nil {
		if errors.Is(err, domain.ErrValidation) {
			h.render(w, r, http.StatusBadRequest, "alerts", data, i18n.T(i18n.FromRequest(r), "error.alert_filter"))
			return
		}
		h.logError(r, "list alerts", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	data.Alerts = make([]alertRowView, 0, len(items))
	for _, item := range items {
		if !scope.allows(item.OrgID) {
			continue
		}
		if orgFilter != "" && item.OrgID.String() != orgFilter {
			continue
		}
		view := alertRowView{
			ID:        item.ID,
			OrgName:   item.OrgName,
			Kind:      item.Kind,
			Severity:  item.Severity,
			Status:    item.Status,
			Message:   item.Message,
			CreatedAt: item.CreatedAt.Time.UTC(),
		}
		if item.CertificateID.Valid {
			view.CertificateID = uuid.UUID(item.CertificateID.Bytes)
		}
		if item.ProbeID.Valid {
			view.ProbeID = uuid.UUID(item.ProbeID.Bytes)
		}
		if item.ResolvedAt.Valid {
			resolvedAt := item.ResolvedAt.Time.UTC()
			view.ResolvedAt = &resolvedAt
		}
		data.Alerts = append(data.Alerts, view)
	}
	h.render(w, r, http.StatusOK, "alerts", data, "")
}

// resolveAlert закрывает алерт и возвращает на список.
func (h *Handler) resolveAlert(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	alertID, err := uuid.Parse(chi.URLParam(r, "alertID"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.alert_not_found")
		return
	}
	items, err := h.alerts.ListAll(r.Context(), "", "", pageLimit)
	if err != nil {
		h.logError(r, "list alerts", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	for _, item := range items {
		if item.ID != alertID {
			continue
		}
		if !scope.allows(item.OrgID) {
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
		if !h.requireOrgPermission(w, r, item.OrgID, rbac.PermOrgManage) {
			return
		}
		if _, err := h.alerts.ResolveByID(r.Context(), item.OrgID, alertID); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				h.renderError(w, r, http.StatusNotFound, "error.alert_not_found")
				return
			}
			h.logError(r, "resolve alert", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		http.Redirect(w, r, "/settings/monitoring/notifications", http.StatusSeeOther)
		return
	}
	h.renderError(w, r, http.StatusNotFound, "error.alert_not_found")
}
