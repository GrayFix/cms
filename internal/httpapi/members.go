package httpapi

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/members"
	"cms/internal/rbac"
)

// MemberService — операции с участниками, необходимые API.
type MemberService interface {
	ListOrg(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]members.Member, error)
	AddOrg(ctx context.Context, actor rbac.Principal, orgID uuid.UUID, email string, role rbac.Role) (members.Change, error)
	RemoveOrg(ctx context.Context, actor rbac.Principal, orgID, userID uuid.UUID) (members.Member, error)
	ListTeam(ctx context.Context, actor rbac.Principal, teamID uuid.UUID) ([]members.Member, error)
	AddTeam(ctx context.Context, actor rbac.Principal, teamID uuid.UUID, email string, role rbac.Role) (members.Change, error)
	RemoveTeam(ctx context.Context, actor rbac.Principal, teamID, userID uuid.UUID) (members.Member, error)
	TeamOrg(ctx context.Context, teamID uuid.UUID) (uuid.UUID, error)
}

// memberResponse — участник в API.
type memberResponse struct {
	UserID      uuid.UUID `json:"user_id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
}

// memberListResponse — список участников.
type memberListResponse struct {
	Items []memberResponse `json:"items"`
}

// memberRequest — добавление участника или смена роли.
type memberRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
}

// listOrganizationMembers возвращает участников организации.
func (h *apiHandlers) listOrganizationMembers(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	orgID, err := organizationIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	items, err := h.members.ListOrg(r.Context(), actor, orgID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, memberListResponse{Items: memberResponses(items)})
}

// addOrganizationMember добавляет участника по email или меняет роль.
func (h *apiHandlers) addOrganizationMember(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	orgID, err := organizationIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	var req memberRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	role := rbac.Role(req.Role)
	if !members.ValidOrgRole(role) {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field: "role", Message: "role must be org_admin or org_auditor",
		}))
		return
	}

	change, err := h.members.AddOrg(r.Context(), actor, orgID, req.Email, role)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	switch {
	case change.Created:
		h.record(r, orgID, "member.added", "member", change.Member.UserID.String(), map[string]any{
			"email": change.Member.Email,
			"role":  string(change.Member.Role),
		})
	case change.RoleChanged():
		h.record(r, orgID, "member.role_changed", "member", change.Member.UserID.String(), map[string]any{
			"email":    change.Member.Email,
			"old_role": string(change.PreviousRole),
			"role":     string(change.Member.Role),
		})
	}
	writeJSON(w, r, http.StatusOK, memberToResponse(change.Member))
}

// deleteOrganizationMember удаляет участника организации.
func (h *apiHandlers) deleteOrganizationMember(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	orgID, err := organizationIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	userID, err := uuidFromParam(r, "userId", "userId")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	removed, err := h.members.RemoveOrg(r.Context(), actor, orgID, userID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, orgID, "member.removed", "member", removed.UserID.String(), map[string]any{
		"email": removed.Email,
		"role":  string(removed.Role),
	})
	w.WriteHeader(http.StatusNoContent)
}

// listTeamMembers возвращает участников команды.
func (h *apiHandlers) listTeamMembers(w http.ResponseWriter, r *http.Request) {
	actor, teamID, _, ok := h.teamMemberContext(w, r)
	if !ok {
		return
	}
	items, err := h.members.ListTeam(r.Context(), actor, teamID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, memberListResponse{Items: memberResponses(items)})
}

// addTeamMember добавляет участника команды или меняет роль.
func (h *apiHandlers) addTeamMember(w http.ResponseWriter, r *http.Request) {
	actor, teamID, orgID, ok := h.teamMemberContext(w, r)
	if !ok {
		return
	}
	var req memberRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	role := rbac.Role(req.Role)
	if !members.ValidTeamRole(role) {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field: "role", Message: "role must be team_owner, issuer, reader or deployer",
		}))
		return
	}
	change, err := h.members.AddTeam(r.Context(), actor, teamID, req.Email, role)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	details := map[string]any{
		"email":   change.Member.Email,
		"role":    string(change.Member.Role),
		"team_id": teamID.String(),
	}
	switch {
	case change.Created:
		h.record(r, orgID, "member.added", "member", change.Member.UserID.String(), details)
	case change.RoleChanged():
		details["old_role"] = string(change.PreviousRole)
		h.record(r, orgID, "member.role_changed", "member", change.Member.UserID.String(), details)
	}
	writeJSON(w, r, http.StatusOK, memberToResponse(change.Member))
}

// deleteTeamMember удаляет участника команды.
func (h *apiHandlers) deleteTeamMember(w http.ResponseWriter, r *http.Request) {
	actor, teamID, orgID, ok := h.teamMemberContext(w, r)
	if !ok {
		return
	}
	userID, err := uuidFromParam(r, "userId", "userId")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	removed, err := h.members.RemoveTeam(r.Context(), actor, teamID, userID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, orgID, "member.removed", "member", removed.UserID.String(), map[string]any{
		"email":   removed.Email,
		"role":    string(removed.Role),
		"team_id": teamID.String(),
	})
	w.WriteHeader(http.StatusNoContent)
}

// teamMemberContext разбирает команду и проверяет её организацию.
func (h *apiHandlers) teamMemberContext(w http.ResponseWriter, r *http.Request) (rbac.Principal, uuid.UUID, uuid.UUID, bool) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return rbac.Principal{}, uuid.Nil, uuid.Nil, false
	}
	teamID, err := uuidFromParam(r, "teamId", "teamId")
	if err != nil {
		WriteError(w, r, err)
		return rbac.Principal{}, uuid.Nil, uuid.Nil, false
	}
	orgID, err := h.members.TeamOrg(r.Context(), teamID)
	if err != nil {
		WriteError(w, r, err)
		return rbac.Principal{}, uuid.Nil, uuid.Nil, false
	}
	if !actor.IsPlatformAdmin() && actor.OrgID != orgID {
		WriteError(w, r, domain.NotFound("team_not_found", "team not found"))
		return rbac.Principal{}, uuid.Nil, uuid.Nil, false
	}
	return actor, teamID, orgID, true
}

// memberResponses конвертирует участников в DTO.
func memberResponses(items []members.Member) []memberResponse {
	out := make([]memberResponse, 0, len(items))
	for _, item := range items {
		out = append(out, memberToResponse(item))
	}
	return out
}

// memberToResponse конвертирует участника в DTO.
func memberToResponse(item members.Member) memberResponse {
	return memberResponse{
		UserID: item.UserID, Email: item.Email, DisplayName: item.DisplayName, Role: string(item.Role),
	}
}
