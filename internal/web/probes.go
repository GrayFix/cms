package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/probe"
	"cms/internal/rbac"
)

// probeRowView — строка таблицы проб.
type probeRowView struct {
	ID            uuid.UUID
	Host          string
	Port          int32
	ServerName    string
	Certificate   string
	CertificateID uuid.UUID
	OrgName       string
	Status        string
	LastCheckedAt *time.Time
	Interval      string
	Downtime      string
	LastError     string
}

// certificateOption — сертификат в форме создания пробы.
type certificateOption struct {
	ID    uuid.UUID
	OrgID uuid.UUID
	Label string
}

// probesData — данные страницы проб.
type probesData struct {
	Probes        []probeRowView
	Certificates  []certificateOption
	Organizations []organizationView
	CertificateID string
	OrgID         string
	Host          string
	Port          string
	ServerName    string
	IntervalSec   string
}

// listProbes показывает пробы доступных организаций и форму создания.
func (h *Handler) listProbes(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	data, err := h.probesData(r, scope)
	if err != nil {
		h.logError(r, "load probes", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, http.StatusOK, "probes", data, "")
}

// createProbe принимает форму создания пробы.
func (h *Handler) createProbe(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	data, err := h.probesData(r, scope)
	if err != nil {
		h.logError(r, "load probes", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	data.Host = strings.TrimSpace(r.PostFormValue("host"))
	data.Port = strings.TrimSpace(r.PostFormValue("port"))
	data.ServerName = strings.TrimSpace(r.PostFormValue("servername"))
	data.IntervalSec = strings.TrimSpace(r.PostFormValue("interval_sec"))
	data.CertificateID = strings.TrimSpace(r.PostFormValue("certificate_id"))
	data.OrgID = strings.TrimSpace(r.PostFormValue("org_id"))

	orgID, err := h.selectedProbeOrg(r, data)
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "probes", data, probeFormMessage(r, err))
		return
	}
	if !scope.allows(orgID) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermOrgManage) {
		return
	}
	port := parseOptionalInt(data.Port)
	interval := parseOptionalInt(data.IntervalSec)

	var certificateID *uuid.UUID
	if data.CertificateID != "" {
		parsed, parseErr := uuid.Parse(data.CertificateID)
		if parseErr != nil {
			h.render(w, r, http.StatusBadRequest, "probes", data,
				i18n.T(i18n.FromRequest(r), "error.probe_invalid"))
			return
		}
		certificateID = &parsed
	}

	if _, err := h.probes.Create(r.Context(), probe.CreateRequest{
		OrgID:         orgID,
		CertificateID: certificateID,
		Host:          data.Host,
		Port:          port,
		ServerName:    data.ServerName,
		IntervalSec:   interval,
	}); err != nil {
		h.render(w, r, http.StatusBadRequest, "probes", data, probeFormMessage(r, err))
		return
	}
	http.Redirect(w, r, "/settings/monitoring/probes", http.StatusSeeOther)
}

// deleteProbe удаляет пробу после проверки прав на её организацию.
func (h *Handler) deleteProbe(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	probeID, err := uuid.Parse(chi.URLParam(r, "probeID"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.probe_not_found")
		return
	}
	probes, err := h.probes.ListAll(r.Context(), pageLimit)
	if err != nil {
		h.logError(r, "list probes", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	for _, item := range probes {
		if item.ID != probeID {
			continue
		}
		if !scope.allows(item.OrgID) {
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
		if !h.requireOrgPermission(w, r, item.OrgID, rbac.PermOrgManage) {
			return
		}
		if err := h.probes.Delete(r.Context(), item.OrgID, probeID); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				h.renderError(w, r, http.StatusNotFound, "error.probe_not_found")
				return
			}
			h.logError(r, "delete probe", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		http.Redirect(w, r, "/settings/monitoring/probes", http.StatusSeeOther)
		return
	}
	h.renderError(w, r, http.StatusNotFound, "error.probe_not_found")
}

// probesData загружает пробы, сертификаты и организации для шаблона.
func (h *Handler) probesData(r *http.Request, scope orgScope) (probesData, error) {
	var data probesData
	if h.probes != nil {
		probes, err := h.probes.ListAll(r.Context(), pageLimit)
		if err != nil {
			return probesData{}, err
		}
		data.Probes = make([]probeRowView, 0, len(probes))
		for _, item := range probes {
			if !scope.allows(item.OrgID) {
				continue
			}
			view := probeRowView{
				ID:          item.ID,
				Host:        item.Host,
				Port:        item.Port,
				OrgName:     item.OrgName,
				Downtime:    (time.Duration(item.LastDowntimeSeconds) * time.Second).String(),
				Interval:    (time.Duration(item.IntervalSec) * time.Second).String(),
				Certificate: "—",
			}
			if item.Servername != nil {
				view.ServerName = *item.Servername
			}
			if item.CertificateDomain != nil {
				view.Certificate = *item.CertificateDomain
			}
			if item.CertificateID.Valid {
				view.CertificateID = uuid.UUID(item.CertificateID.Bytes)
			}
			if item.Status != nil {
				view.Status = *item.Status
			}
			if item.LastError != nil {
				view.LastError = *item.LastError
			}
			if item.LastCheckedAt.Valid {
				checkedAt := item.LastCheckedAt.Time.UTC()
				view.LastCheckedAt = &checkedAt
			}
			data.Probes = append(data.Probes, view)
		}
	}

	data.Organizations = scope.Organizations
	data.OrgID = scope.Selected.ID.String()

	if h.certs != nil {
		summaries, err := h.certs.ListSummaries(r.Context(), pageLimit)
		if err != nil {
			return probesData{}, err
		}
		data.Certificates = make([]certificateOption, 0, len(summaries))
		for _, summary := range summaries {
			if !scope.allows(summary.OrgID) {
				continue
			}
			data.Certificates = append(data.Certificates, certificateOption{
				ID:    summary.ID,
				OrgID: summary.OrgID,
				Label: summary.OrgName + " / " + strings.Join(summary.Sans, ", "),
			})
		}
	}
	return data, nil
}

// selectedProbeOrg выбирает организацию пробы: по сертификату, если он задан,
// иначе по полю org_id.
func (h *Handler) selectedProbeOrg(r *http.Request, data probesData) (uuid.UUID, error) {
	if data.CertificateID != "" {
		certificateID, err := uuid.Parse(data.CertificateID)
		if err != nil {
			return uuid.Nil, domain.Validation(domain.FieldError{
				Field: "certificate_id", Message: "certificate_id must be a valid UUID",
			})
		}
		for _, option := range data.Certificates {
			if option.ID == certificateID {
				return option.OrgID, nil
			}
		}
		return uuid.Nil, domain.NotFound("certificate_not_found", "certificate not found")
	}
	if data.OrgID == "" {
		return uuid.Nil, domain.Validation(domain.FieldError{Field: "org_id", Message: "organization is required"})
	}
	orgID, err := uuid.Parse(data.OrgID)
	if err != nil {
		return uuid.Nil, domain.Validation(domain.FieldError{Field: "org_id", Message: "organization is required"})
	}
	return orgID, nil
}

// parseOptionalInt возвращает 0 для пустой строки и для мусора: диапазон
// проверяет сервис, а непарсибельное значение даст тот же 400.
func parseOptionalInt(raw string) int {
	if raw == "" {
		return 0
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return -1
	}
	return value
}

// probeFormMessage переводит доменную ошибку в сообщение формы.
func probeFormMessage(r *http.Request, err error) string {
	lang := i18n.FromRequest(r)
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		return i18n.T(lang, "error.internal")
	}
	switch domainErr.Code {
	case "certificate_not_found":
		return i18n.T(lang, "error.certificate_not_found")
	case "probe_not_found":
		return i18n.T(lang, "error.probe_not_found")
	default:
		if domainErr.Kind == domain.KindValidation {
			return i18n.T(lang, "error.probe_invalid")
		}
		return i18n.T(lang, "error.internal")
	}
}
