package web

import (
	"net/http"
	"strings"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/rbac"
	"cms/internal/store"
)

// webScope — организации и команды, доступные обычному пользователю.
type webScope struct {
	orgIDs  map[uuid.UUID]bool
	orgWide map[uuid.UUID]bool
	teamIDs map[uuid.UUID]bool
}

// requestScope возвращает nil для platform_admin (видит всё) и ограниченный
// набор организаций/команд для остальных пользователей.
func (h *Handler) requestScope(r *http.Request) *webScope {
	user, ok := userFromContext(r.Context())
	if !ok {
		return &webScope{orgIDs: map[uuid.UUID]bool{}, orgWide: map[uuid.UUID]bool{}, teamIDs: map[uuid.UUID]bool{}}
	}
	if user.Admin {
		return nil
	}
	scope := &webScope{orgIDs: map[uuid.UUID]bool{}, orgWide: map[uuid.UUID]bool{}, teamIDs: map[uuid.UUID]bool{}}
	access, ok := auth.AccessFromContext(r.Context())
	if !ok {
		return scope
	}
	for _, org := range access.Orgs {
		scope.orgIDs[org.OrgID] = true
		if org.Role != "" {
			scope.orgWide[org.OrgID] = true
		}
		for _, team := range org.Teams {
			scope.teamIDs[team.TeamID] = true
		}
	}
	return scope
}

func (s *webScope) canOrg(orgID uuid.UUID) bool { return s.orgIDs[orgID] }

func (s *webScope) canTeamsInOrg(orgID uuid.UUID) bool { return s.orgWide[orgID] }

func (s *webScope) canTeam(teamID uuid.UUID) bool { return s.teamIDs[teamID] }

func (s *webScope) canCert(orgID, teamID uuid.UUID) bool {
	return s.orgWide[orgID] || s.teamIDs[teamID]
}

// filterOrganizations оставляет только доступные пользователю организации.
func (h *Handler) filterOrganizations(r *http.Request, orgs []store.Organization) []store.Organization {
	scope := h.requestScope(r)
	if scope == nil {
		return orgs
	}
	filtered := make([]store.Organization, 0, len(orgs))
	for _, org := range orgs {
		if scope.canOrg(org.ID) {
			filtered = append(filtered, org)
		}
	}
	return filtered
}

// hasAnyPermission сообщает, есть ли у пользователя право хотя бы в одной
// доступной организации/команде.
func (h *Handler) hasAnyPermission(r *http.Request, perm rbac.Permission) bool {
	user, ok := userFromContext(r.Context())
	if !ok {
		return false
	}
	if user.Admin {
		return true
	}
	access, ok := auth.AccessFromContext(r.Context())
	if !ok {
		return false
	}
	for _, org := range access.Orgs {
		principal := access.PrincipalForOrg(user.ID, org.OrgID, false)
		if rbac.AllowedOrg(principal, perm, org.OrgID) {
			return true
		}
	}
	return false
}

// allowed проверяет право на конкретную организацию/команду.
func (h *Handler) allowed(r *http.Request, orgID, teamID uuid.UUID, perm rbac.Permission) bool {
	user, ok := userFromContext(r.Context())
	if !ok {
		return false
	}
	if user.Admin {
		return true
	}
	access, ok := auth.AccessFromContext(r.Context())
	if !ok {
		return false
	}
	principal := access.PrincipalForOrg(user.ID, orgID, false)
	var teamPtr *uuid.UUID
	if teamID != uuid.Nil {
		teamPtr = &teamID
	}
	return rbac.Allowed(principal, perm, rbac.Resource{OrgID: orgID, TeamID: teamPtr})
}

// allowOrgAdminRequest проверяет org/team-scoped разделы верхнего меню.
func (h *Handler) allowOrgAdminRequest(r *http.Request) bool {
	scope := h.requestScope(r)
	if scope == nil || len(scope.orgIDs) == 0 {
		return false
	}
	path := strings.Trim(r.URL.Path, "/")
	if path == "" {
		return r.Method == http.MethodGet
	}
	parts := strings.Split(path, "/")
	switch parts[0] {
	case "organizations":
		return h.allowOrganizationsRequest(r, parts)
	case "certificates":
		return h.allowCertificateRequest(r, parts)
	case "deployments":
		return h.allowDeploymentRequest(r, parts)
	default:
		return false
	}
}

func (h *Handler) allowOrganizationsRequest(r *http.Request, parts []string) bool {
	if len(parts) == 1 {
		return r.Method == http.MethodGet &&
			(h.hasAnyPermission(r, rbac.PermOrgRead) || h.hasAnyPermission(r, rbac.PermTeamRead))
	}
	orgID, err := uuid.Parse(parts[1])
	if err != nil {
		return false
	}
	if len(parts) == 2 {
		if r.Method == http.MethodPost {
			return h.allowed(r, orgID, uuid.Nil, rbac.PermOrgManage)
		}
		return false
	}
	if parts[2] != "teams" {
		return false
	}
	if len(parts) == 3 {
		if r.Method == http.MethodGet {
			return h.hasOrgPermission(r, orgID, rbac.PermTeamRead)
		}
		if r.Method == http.MethodPost {
			return h.allowed(r, orgID, uuid.Nil, rbac.PermTeamManage)
		}
		return false
	}
	if len(parts) >= 5 && (parts[4] == "update" || parts[4] == "delete") && r.Method == http.MethodPost {
		teamID, err := uuid.Parse(parts[3])
		if err != nil || h.teams == nil {
			return false
		}
		team, err := h.teams.GetByID(r.Context(), teamID)
		if err != nil || team.OrgID != orgID {
			return false
		}
		return h.allowed(r, orgID, teamID, rbac.PermTeamManage)
	}
	return false
}

// hasOrgPermission проверяет право на организацию, в том числе командные роли.
func (h *Handler) hasOrgPermission(r *http.Request, orgID uuid.UUID, perm rbac.Permission) bool {
	user, ok := userFromContext(r.Context())
	if !ok {
		return false
	}
	if user.Admin {
		return true
	}
	access, ok := auth.AccessFromContext(r.Context())
	if !ok {
		return false
	}
	principal := access.PrincipalForOrg(user.ID, orgID, false)
	return rbac.AllowedOrg(principal, perm, orgID)
}

func (h *Handler) allowCertificateRequest(r *http.Request, parts []string) bool {
	if h.certs == nil {
		return false
	}
	if len(parts) == 1 {
		if r.Method == http.MethodGet {
			return h.hasAnyPermission(r, rbac.PermCertRead)
		}
		if r.Method == http.MethodPost {
			return h.teamFormAllowed(r, rbac.PermCertIssue)
		}
		return false
	}
	if parts[1] == "new" {
		return r.Method == http.MethodGet && h.hasAnyPermission(r, rbac.PermCertIssue)
	}
	if parts[1] == "import" {
		if r.Method == http.MethodGet {
			return h.hasAnyPermission(r, rbac.PermCertIssue)
		}
		return h.teamFormAllowed(r, rbac.PermCertIssue)
	}
	certID, err := uuid.Parse(parts[1])
	if err != nil {
		return false
	}
	card, err := h.certs.GetByID(r.Context(), certID)
	if err != nil {
		return false
	}
	perm := rbac.PermCertRead
	if len(parts) > 2 {
		switch parts[2] {
		case "delete", "move":
			return false
		case "renew", "reissue", "pause", "resume":
			perm = rbac.PermCertIssue
		case "revoke":
			perm = rbac.PermCertRevoke
		case "export":
			perm = rbac.PermCertDownload
		case "audit.csv":
			perm = rbac.PermAuditRead
		case "versions":
			if strings.HasSuffix(r.URL.Path, "/download") {
				perm = rbac.PermCertDownload
			}
		}
	}
	if r.Method == http.MethodGet && len(parts) == 2 {
		perm = rbac.PermCertRead
	}
	if strings.HasSuffix(r.URL.Path, "/download") {
		perm = rbac.PermCertDownload
	}
	return h.allowed(r, card.Certificate.OrgID, card.Certificate.TeamID, perm)
}

func (h *Handler) allowDeploymentRequest(r *http.Request, parts []string) bool {
	if h.deployments == nil {
		return false
	}
	if len(parts) == 1 {
		if r.Method == http.MethodGet {
			return h.hasAnyPermission(r, rbac.PermDeployRead)
		}
		if r.Method == http.MethodPost {
			return h.certificateFormAllowed(r, rbac.PermDeployRun)
		}
		return false
	}
	if parts[1] == "new" {
		return r.Method == http.MethodGet && h.hasAnyPermission(r, rbac.PermDeployRun)
	}
	if parts[1] == "ssh" {
		return r.Method == http.MethodPost && h.hasAnyPermission(r, rbac.PermDeployRun)
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return false
	}
	item, err := h.deployments.GetAny(r.Context(), id)
	if err != nil {
		return false
	}
	perm := rbac.PermDeployRead
	if len(parts) > 2 && parts[2] == "edit" {
		perm = rbac.PermDeployRun
	}
	if r.Method != http.MethodGet {
		perm = rbac.PermDeployRun
	}
	return h.allowed(r, item.OrgID, item.TeamID, perm)
}

func (h *Handler) parseOrgAdminForm(r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}
	_ = r.ParseMultipartForm(32 << 20)
}

func (h *Handler) teamFormAllowed(r *http.Request, perm rbac.Permission) bool {
	h.parseOrgAdminForm(r)
	teamID, err := uuid.Parse(strings.TrimSpace(r.FormValue("team_id")))
	if err != nil || h.teams == nil {
		return false
	}
	team, err := h.teams.GetByID(r.Context(), teamID)
	if err != nil {
		return false
	}
	return h.allowed(r, team.OrgID, teamID, perm)
}

func (h *Handler) certificateFormAllowed(r *http.Request, perm rbac.Permission) bool {
	h.parseOrgAdminForm(r)
	certificateID, err := uuid.Parse(strings.TrimSpace(r.FormValue("certificate_id")))
	if err != nil || h.certs == nil {
		return false
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		return false
	}
	return h.allowed(r, card.Certificate.OrgID, card.Certificate.TeamID, perm)
}
