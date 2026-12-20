package web

import (
	"net/http"
	"strings"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/rbac"
	"cms/internal/store"
)

// orgAdminOrgIDs возвращает организации, в которых текущий пользователь
// является администратором организации. Для platform_admin возвращает
// restricted=false: платформенный администратор видит все организации.
func (h *Handler) orgAdminOrgIDs(r *http.Request) (map[uuid.UUID]bool, bool) {
	user, ok := userFromContext(r.Context())
	if !ok || user.Admin {
		return nil, false
	}
	access, ok := auth.AccessFromContext(r.Context())
	if !ok {
		return map[uuid.UUID]bool{}, true
	}
	ids := make(map[uuid.UUID]bool)
	for _, org := range access.Orgs {
		if org.Role == rbac.RoleOrgAdmin {
			ids[org.OrgID] = true
		}
	}
	return ids, true
}

// filterOrganizations оставляет только организации, доступные org_admin.
func (h *Handler) filterOrganizations(r *http.Request, orgs []store.Organization) []store.Organization {
	ids, restricted := h.orgAdminOrgIDs(r)
	if !restricted {
		return orgs
	}
	filtered := make([]store.Organization, 0, len(orgs))
	for _, org := range orgs {
		if ids[org.ID] {
			filtered = append(filtered, org)
		}
	}
	return filtered
}

func (h *Handler) isOrgAdminFor(r *http.Request, orgID uuid.UUID) bool {
	user, ok := userFromContext(r.Context())
	if !ok {
		return false
	}
	if user.Admin {
		return true
	}
	ids, restricted := h.orgAdminOrgIDs(r)
	return restricted && ids[orgID]
}

// allowOrgAdminRequest проверяет org-scoped разделы верхнего меню для
// администратора организации. Мутации, не входящие в его права, остаются
// платформенными: создание/удаление организаций, удаление и перенос сертификатов.
func (h *Handler) allowOrgAdminRequest(r *http.Request) bool {
	ids, restricted := h.orgAdminOrgIDs(r)
	if !restricted || len(ids) == 0 {
		return false
	}
	path := strings.Trim(r.URL.Path, "/")
	if path == "" {
		return r.Method == http.MethodGet
	}
	parts := strings.Split(path, "/")
	switch parts[0] {
	case "organizations":
		if len(parts) == 1 {
			return r.Method == http.MethodGet
		}
		orgID, err := uuid.Parse(parts[1])
		if err != nil {
			return false
		}
		if r.Method == http.MethodPost && strings.HasSuffix(path, "/delete") {
			return false
		}
		return h.isOrgAdminFor(r, orgID)
	case "certificates":
		return h.allowOrgAdminCertificate(r, parts)
	case "deployments":
		return h.allowOrgAdminDeployment(r, parts)
	default:
		return false
	}
}

func (h *Handler) allowOrgAdminCertificate(r *http.Request, parts []string) bool {
	if h.certs == nil {
		return false
	}
	if len(parts) == 1 {
		if r.Method == http.MethodGet {
			return true
		}
		if r.Method == http.MethodPost {
			return h.orgAdminCanUseTeamForm(r, "team_id")
		}
		return false
	}
	if parts[1] == "new" {
		return r.Method == http.MethodGet
	}
	if parts[1] == "import" {
		if r.Method == http.MethodGet {
			return true
		}
		return h.orgAdminCanUseTeamForm(r, "team_id")
	}
	certID, err := uuid.Parse(parts[1])
	if err != nil {
		return false
	}
	card, err := h.certs.GetByID(r.Context(), certID)
	if err != nil || !h.isOrgAdminFor(r, card.Certificate.OrgID) {
		return false
	}
	if r.Method == http.MethodPost && len(parts) > 2 &&
		(parts[2] == "delete" || parts[2] == "move") {
		return false
	}
	return true
}

func (h *Handler) allowOrgAdminDeployment(r *http.Request, parts []string) bool {
	if h.deployments == nil {
		return false
	}
	if len(parts) == 1 {
		if r.Method == http.MethodGet {
			return true
		}
		if r.Method == http.MethodPost {
			return h.orgAdminCanUseCertificateForm(r)
		}
		return false
	}
	if parts[1] == "new" {
		return r.Method == http.MethodGet
	}
	if parts[1] == "ssh" {
		return true
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return false
	}
	item, err := h.deployments.GetAny(r.Context(), id)
	if err != nil {
		return false
	}
	return h.isOrgAdminFor(r, item.OrgID)
}

func (h *Handler) parseOrgAdminForm(r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}
	_ = r.ParseMultipartForm(32 << 20)
}

func (h *Handler) orgAdminCanUseTeamForm(r *http.Request, field string) bool {
	h.parseOrgAdminForm(r)
	teamID, err := uuid.Parse(strings.TrimSpace(r.FormValue(field)))
	if err != nil || h.teams == nil {
		return false
	}
	team, err := h.teams.GetByID(r.Context(), teamID)
	if err != nil {
		return false
	}
	return h.isOrgAdminFor(r, team.OrgID)
}

func (h *Handler) orgAdminCanUseCertificateForm(r *http.Request) bool {
	h.parseOrgAdminForm(r)
	certificateID, err := uuid.Parse(strings.TrimSpace(r.FormValue("certificate_id")))
	if err != nil || h.certs == nil {
		return false
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		return false
	}
	return h.isOrgAdminFor(r, card.Certificate.OrgID)
}
