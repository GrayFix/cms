package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/certificates"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/rbac"
)

// issuerRowView — строка списка issuer'ов.
type issuerRowView struct {
	ID           uuid.UUID
	Name         string
	Type         string
	DirectoryURL string
	CreatedAt    time.Time
}

// issuerGroupView — issuer'ы одной организации.
type issuerGroupView struct {
	OrgName string
	Issuers []issuerRowView
}

// issuersData — данные страницы issuer'ов.
type issuersData struct {
	Groups        []issuerGroupView
	Organizations []organizationView
	OrgID         string
	Name          string
	Type          string
	Email         string
	DirectoryURL  string
}

// listIssuers показывает issuer'ы доступных организаций и форму создания.
func (h *Handler) listIssuers(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	data, err := h.issuerFormData(r, scope)
	if err != nil {
		h.logError(r, "list issuers", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, http.StatusOK, "issuers", data, "")
}

// createIssuer создаёт issuer из HTML-формы и редиректит на список.
func (h *Handler) createIssuer(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	data, err := h.issuerFormData(r, scope)
	if err != nil {
		h.logError(r, "load issuer form", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	data.OrgID = strings.TrimSpace(r.PostFormValue("org_id"))
	data.Name = strings.TrimSpace(r.PostFormValue("name"))
	data.Type = strings.TrimSpace(r.PostFormValue("type"))
	data.Email = strings.TrimSpace(r.PostFormValue("email"))
	data.DirectoryURL = strings.TrimSpace(r.PostFormValue("directory_url"))

	orgID, err := uuid.Parse(data.OrgID)
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "issuers", data,
			i18n.T(i18n.FromRequest(r), "error.organization_required"))
		return
	}
	if !scope.allows(orgID) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermIssuerManage) {
		return
	}

	user, _ := userFromContext(r.Context())
	actorID := "cms"
	if user != nil {
		actorID = "user:" + user.ID.String()
	}

	if _, err := h.certs.InitIssuer(r.Context(), certificates.InitIssuerRequest{
		OrgID:        orgID,
		Name:         data.Name,
		Type:         data.Type,
		Email:        data.Email,
		DirectoryURL: data.DirectoryURL,
		ActorType:    "user",
		ActorID:      actorID,
	}); err != nil {
		h.logError(r, "create issuer", err)
		h.render(w, r, issuerErrorStatus(err), "issuers", data, issuerErrorMessage(r, err))
		return
	}
	http.Redirect(w, r, "/settings/pki/issuers", http.StatusSeeOther)
}

// issuerFormData загружает доступные организации и их issuer'ы.
func (h *Handler) issuerFormData(r *http.Request, scope orgScope) (issuersData, error) {
	data := issuersData{
		Organizations: scope.Organizations,
		Groups:        make([]issuerGroupView, 0, len(scope.Organizations)),
		OrgID:         scope.Selected.ID.String(),
	}
	for _, org := range scope.Organizations {
		infos, err := h.certs.ListIssuerInfos(r.Context(), org.ID)
		if err != nil {
			return issuersData{}, err
		}
		if len(infos) == 0 {
			continue
		}
		group := issuerGroupView{OrgName: org.Name, Issuers: make([]issuerRowView, 0, len(infos))}
		for _, info := range infos {
			group.Issuers = append(group.Issuers, issuerRowView{
				ID:           info.ID,
				Name:         info.Name,
				Type:         info.Type,
				DirectoryURL: info.DirectoryURL,
				CreatedAt:    info.CreatedAt,
			})
		}
		data.Groups = append(data.Groups, group)
	}
	return data, nil
}

// issuerErrorStatus сопоставляет доменную ошибку со статусом страницы.
func issuerErrorStatus(err error) int {
	switch {
	case errors.Is(err, domain.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, domain.ErrBadGateway):
		return http.StatusBadGateway
	case errors.Is(err, domain.ErrValidation):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

// issuerErrorMessage переводит ошибку создания issuer в текст.
func issuerErrorMessage(r *http.Request, err error) string {
	lang := i18n.FromRequest(r)
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		return i18n.T(lang, "error.internal")
	}
	switch domainErr.Code {
	case "issuer_conflict":
		return i18n.T(lang, "error.issuer_conflict")
	case "issuer_not_found":
		return i18n.T(lang, "error.issuer_not_found")
	case "acme_failed":
		return i18n.T(lang, "error.acme_failed")
	}
	for _, field := range domainErr.Fields {
		switch field.Field {
		case "name":
			return i18n.T(lang, "error.issuer_name")
		case "email":
			return i18n.T(lang, "error.issuer_email")
		case "directory_url":
			return i18n.T(lang, "error.issuer_directory_url")
		case "type":
			return i18n.T(lang, "error.issuer_type")
		case "org_id":
			return i18n.T(lang, "error.organization_required")
		}
	}
	return i18n.T(lang, "error.bad_request")
}
