package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/certificates"
	"cms/internal/domain"
)

// issuerCreateRequest — тело POST /issuers.
type issuerCreateRequest struct {
	// OrgID заполняет platform_admin; для обычного токена организация берётся
	// из principal.
	OrgID        *uuid.UUID `json:"org_id,omitempty"`
	Name         string     `json:"name"`
	Type         string     `json:"type"`
	Email        string     `json:"email"`
	DirectoryURL string     `json:"directory_url"`
}

// issuerResponse — безопасное представление issuer без секретов аккаунта.
type issuerResponse struct {
	ID           uuid.UUID  `json:"id"`
	OrgID        uuid.UUID  `json:"org_id"`
	Name         string     `json:"name"`
	Type         string     `json:"type"`
	DirectoryURL string     `json:"directory_url,omitempty"`
	CreatedAt    *time.Time `json:"created_at,omitempty"`
}

// issuerListResponse — список issuer'ов.
type issuerListResponse struct {
	Items []issuerResponse `json:"items"`
}

// listIssuers возвращает issuer'ы организации.
func (h *apiHandlers) listIssuers(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	requested, err := queryOrgID(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	orgID, err := issuerOrgID(principal, requested)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	infos, err := h.certs.ListIssuerInfos(r.Context(), orgID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	items := make([]issuerResponse, 0, len(infos))
	for _, info := range infos {
		items = append(items, issuerToResponse(info))
	}
	writeJSON(w, r, http.StatusOK, issuerListResponse{Items: items})
}

// createIssuer создаёт issuer и регистрирует ACME-аккаунт.
func (h *apiHandlers) createIssuer(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	var req issuerCreateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	orgID, err := issuerOrgID(principal, req.OrgID)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	result, err := h.certs.InitIssuer(r.Context(), certificates.InitIssuerRequest{
		OrgID:        orgID,
		Name:         req.Name,
		Type:         req.Type,
		Email:        req.Email,
		DirectoryURL: req.DirectoryURL,
		ActorType:    auditActorToken,
		ActorID:      principal.TokenID.String(),
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	// Событие issuer.created записано сервисом при фактическом создании.
	if result.IssuerCreated {
		_ = audit.WithAction(r.Context(), "issuer.created", "issuer", result.IssuerID.String())
		audit.MarkRecorded(r.Context())
	}
	response := issuerResponse{
		ID:           result.IssuerID,
		OrgID:        orgID,
		Name:         result.Name,
		Type:         result.Type,
		DirectoryURL: result.DirectoryURL,
	}
	w.Header().Set("Location", "/api/v1/issuers/"+result.IssuerID.String())
	writeJSON(w, r, http.StatusCreated, response)
}

// getIssuer возвращает карточку issuer.
func (h *apiHandlers) getIssuer(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	issuerID, err := issuerIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	requested, err := queryOrgID(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	orgID, err := issuerOrgID(principal, requested)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	info, err := h.certs.GetIssuerInfo(r.Context(), orgID, issuerID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, issuerToResponse(info))
}

// issuerOrgID выбирает организацию из запроса с учётом прав principal.
func issuerOrgID(principal auth.Principal, requested *uuid.UUID) (uuid.UUID, error) {
	if requested != nil {
		if *requested == uuid.Nil {
			return uuid.Nil, domain.Validation(domain.FieldError{
				Field:   "org_id",
				Message: "organization is required",
			})
		}
		if !principal.RBACPrincipal().IsPlatformAdmin() && *requested != principal.OrgID {
			return uuid.Nil, domain.NotFound("organization_not_found", "organization not found")
		}
		return *requested, nil
	}
	if principal.OrgID == uuid.Nil {
		return uuid.Nil, domain.Validation(domain.FieldError{
			Field:   "org_id",
			Message: "organization is required",
		})
	}
	return principal.OrgID, nil
}

// queryOrgID разбирает необязательный ?org_id=.
func queryOrgID(r *http.Request) (*uuid.UUID, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, domain.Validation(domain.FieldError{
			Field:   "org_id",
			Message: "org_id must be a valid UUID",
		})
	}
	return &id, nil
}

// issuerIDFromPath разбирает id issuer из пути.
func issuerIDFromPath(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		return uuid.Nil, domain.Validation(domain.FieldError{
			Field:   "id",
			Message: "id must be a valid UUID",
		})
	}
	return id, nil
}

// issuerToResponse конвертирует безопасное представление в DTO.
func issuerToResponse(info certificates.IssuerInfo) issuerResponse {
	response := issuerResponse{
		ID:           info.ID,
		OrgID:        info.OrgID,
		Name:         info.Name,
		Type:         info.Type,
		DirectoryURL: info.DirectoryURL,
	}
	if !info.CreatedAt.IsZero() {
		createdAt := info.CreatedAt.UTC()
		response.CreatedAt = &createdAt
	}
	return response
}
