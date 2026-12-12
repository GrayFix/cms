package httpapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/groups"
	"cms/internal/rbac"
)

// GroupService — операции с локальными и доменными группами для API.
type GroupService interface {
	ListLocalGroups(ctx context.Context, actor rbac.Principal, orgID *uuid.UUID) ([]groups.LocalGroup, error)
	GetLocalGroup(ctx context.Context, actor rbac.Principal, id uuid.UUID) (groups.LocalGroup, error)
	CreateLocalGroup(ctx context.Context, actor rbac.Principal, input groups.CreateLocalGroupInput) (groups.LocalGroup, error)
	UpdateLocalGroup(ctx context.Context, actor rbac.Principal, id uuid.UUID, input groups.UpdateLocalGroupInput) (groups.LocalGroup, error)
	DeleteLocalGroup(ctx context.Context, actor rbac.Principal, id uuid.UUID) error
	AddGrant(ctx context.Context, actor rbac.Principal, localGroupID uuid.UUID, input groups.GrantInput) (groups.Grant, error)
	DeleteGrant(ctx context.Context, actor rbac.Principal, localGroupID, grantID uuid.UUID) error
	LinkDomainGroup(ctx context.Context, actor rbac.Principal, localGroupID, domainGroupID uuid.UUID) (groups.DomainGroupLink, error)
	UnlinkDomainGroup(ctx context.Context, actor rbac.Principal, localGroupID, domainGroupID uuid.UUID) error
	ListDomainGroups(ctx context.Context, actor rbac.Principal) ([]groups.DomainGroup, error)
}

type groupGrantResponse struct {
	ID       uuid.UUID  `json:"id"`
	Scope    string     `json:"scope"`
	OrgID    *uuid.UUID `json:"org_id,omitempty"`
	TeamID   *uuid.UUID `json:"team_id,omitempty"`
	Role     string     `json:"role"`
	OrgName  string     `json:"org_name,omitempty"`
	TeamName string     `json:"team_name,omitempty"`
}

type groupLinkResponse struct {
	DomainGroupID   uuid.UUID `json:"domain_group_id"`
	DomainGroupName string    `json:"domain_group_name"`
	LocalGroupID    uuid.UUID `json:"local_group_id"`
	LocalGroupName  string    `json:"local_group_name"`
}

type localGroupResponse struct {
	ID               uuid.UUID            `json:"id"`
	OrgID            *uuid.UUID           `json:"org_id,omitempty"`
	OrgName          string               `json:"org_name,omitempty"`
	Name             string               `json:"name"`
	Description      string               `json:"description"`
	Grants           []groupGrantResponse `json:"grants"`
	Links            []groupLinkResponse  `json:"links"`
	UserCount        int64                `json:"user_count"`
	DomainGroupCount int64                `json:"domain_group_count"`
	CreatedAt        string               `json:"created_at"`
	UpdatedAt        string               `json:"updated_at"`
}

type localGroupListResponse struct {
	Items []localGroupResponse `json:"items"`
}

type domainGroupResponse struct {
	ID          uuid.UUID           `json:"id"`
	Name        string              `json:"name"`
	FirstSeenAt string              `json:"first_seen_at"`
	LastSeenAt  string              `json:"last_seen_at"`
	UserCount   int64               `json:"user_count"`
	Links       []groupLinkResponse `json:"links"`
	Status      string              `json:"status"`
}

type domainGroupListResponse struct {
	Items []domainGroupResponse `json:"items"`
}

type localGroupRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type grantRequest struct {
	Scope  string     `json:"scope"`
	TeamID *uuid.UUID `json:"team_id"`
	Role   string     `json:"role"`
}

type linkRequest struct {
	DomainGroupID uuid.UUID `json:"domain_group_id"`
}

// listDomainGroups возвращает каталог доменных групп.
func (h *apiHandlers) listDomainGroups(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	items, err := h.groups.ListDomainGroups(r.Context(), actor)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	resp := domainGroupListResponse{Items: make([]domainGroupResponse, 0, len(items))}
	for _, item := range items {
		resp.Items = append(resp.Items, domainGroupToResponse(item))
	}
	writeJSON(w, r, http.StatusOK, resp)
}

// listLocalGroups возвращает локальные группы.
func (h *apiHandlers) listLocalGroups(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	items, err := h.groups.ListLocalGroups(r.Context(), actor, nil)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	resp := localGroupListResponse{Items: make([]localGroupResponse, 0, len(items))}
	for _, item := range items {
		resp.Items = append(resp.Items, localGroupToResponse(item))
	}
	writeJSON(w, r, http.StatusOK, resp)
}

// getLocalGroup возвращает локальную группу.
func (h *apiHandlers) getLocalGroup(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	item, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, localGroupToResponse(item))
}

// createLocalGroup создаёт локальную группу.
func (h *apiHandlers) createLocalGroup(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	orgID, err := createGroupOrgID(r, actor)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	var req localGroupRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	created, err := h.groups.CreateLocalGroup(r.Context(), actor, groups.CreateLocalGroupInput{
		OrgID: orgID, Name: req.Name, Description: req.Description,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}
	details := map[string]any{"name": created.Name, "org_id": nullableUUID(created.OrgID)}
	h.recordGroup(r, created.OrgID, "local_group.created", "local_group", created.ID.String(), details)
	writeJSON(w, r, http.StatusCreated, localGroupToResponse(created))
}

// updateLocalGroup меняет локальную группу.
func (h *apiHandlers) updateLocalGroup(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	before, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	var req localGroupRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	updated, err := h.groups.UpdateLocalGroup(r.Context(), actor, id, groups.UpdateLocalGroupInput{
		Name: req.Name, Description: req.Description,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.recordGroup(r, updated.OrgID, "local_group.updated", "local_group", updated.ID.String(), map[string]any{
		"name":            updated.Name,
		"old_name":        before.Name,
		"description":     updated.Description,
		"old_description": before.Description,
	})
	writeJSON(w, r, http.StatusOK, localGroupToResponse(updated))
}

// deleteLocalGroup удаляет локальную группу.
func (h *apiHandlers) deleteLocalGroup(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	before, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.groups.DeleteLocalGroup(r.Context(), actor, id); err != nil {
		WriteError(w, r, err)
		return
	}
	h.recordGroup(r, before.OrgID, "local_group.deleted", "local_group", id.String(), map[string]any{
		"name":   before.Name,
		"org_id": nullableUUID(before.OrgID),
	})
	w.WriteHeader(http.StatusNoContent)
}

// addLocalGroupGrant добавляет грант.
func (h *apiHandlers) addLocalGroupGrant(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	var req grantRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	grant, err := h.groups.AddGrant(r.Context(), actor, id, groups.GrantInput{
		Scope: groups.Scope(req.Scope), TeamID: req.TeamID, Role: rbac.Role(req.Role),
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}
	details := map[string]any{
		"scope": grant.Scope, "role": string(grant.Role),
		"org_id": nullableUUID(grant.OrgID), "team_id": nullableUUID(grant.TeamID),
	}
	h.recordGroup(r, grant.OrgID, "local_group.grant_added", "local_group", id.String(), details)
	if grant.Role == rbac.RolePlatformAdmin {
		h.recordGroup(r, grant.OrgID, "local_group.platform_admin_granted", "local_group", id.String(), details)
	}
	writeJSON(w, r, http.StatusCreated, groupGrantToResponse(grant))
}

// deleteLocalGroupGrant удаляет грант.
func (h *apiHandlers) deleteLocalGroupGrant(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	grantID, err := uuidFromParam(r, "grantId", "grantId")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	group, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.groups.DeleteGrant(r.Context(), actor, id, grantID); err != nil {
		WriteError(w, r, err)
		return
	}
	details := map[string]any{"grant_id": grantID.String()}
	for _, grant := range group.Grants {
		if grant.ID == grantID {
			details["scope"] = grant.Scope
			details["role"] = string(grant.Role)
			details["org_id"] = nullableUUID(grant.OrgID)
			details["team_id"] = nullableUUID(grant.TeamID)
		}
	}
	h.recordGroup(r, group.OrgID, "local_group.grant_removed", "local_group", id.String(), details)
	w.WriteHeader(http.StatusNoContent)
}

// linkLocalGroupDomain связывает доменную группу.
func (h *apiHandlers) linkLocalGroupDomain(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	var req linkRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	link, err := h.groups.LinkDomainGroup(r.Context(), actor, id, req.DomainGroupID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.recordGroup(r, link.LocalGroupOrgID, "domain_group.linked", "domain_group", link.DomainGroupID.String(), map[string]any{
		"domain_group_id": link.DomainGroupID.String(), "domain_group_name": link.DomainGroupName,
		"local_group_id": link.LocalGroupID.String(), "local_group_name": link.LocalGroupName,
	})
	writeJSON(w, r, http.StatusCreated, groupLinkToResponse(link))
}

// unlinkLocalGroupDomain удаляет связь.
func (h *apiHandlers) unlinkLocalGroupDomain(w http.ResponseWriter, r *http.Request) {
	actor, ok := rbacPrincipalFromRequest(r)
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	domainGroupID, err := uuidFromParam(r, "domainGroupId", "domainGroupId")
	if err != nil {
		WriteError(w, r, err)
		return
	}
	group, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.groups.UnlinkDomainGroup(r.Context(), actor, id, domainGroupID); err != nil {
		WriteError(w, r, err)
		return
	}
	details := map[string]any{"domain_group_id": domainGroupID.String(), "local_group_id": id.String()}
	for _, link := range group.Links {
		if link.DomainGroupID == domainGroupID {
			details["domain_group_name"] = link.DomainGroupName
			details["local_group_name"] = link.LocalGroupName
		}
	}
	h.recordGroup(r, group.OrgID, "domain_group.unlinked", "domain_group", domainGroupID.String(), details)
	w.WriteHeader(http.StatusNoContent)
}

// createGroupOrgID определяет организацию новой локальной группы.
func createGroupOrgID(r *http.Request, actor rbac.Principal) (*uuid.UUID, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if !actor.IsPlatformAdmin() {
		if actor.OrgID == uuid.Nil {
			return nil, domain.Forbidden("forbidden", "organization is required")
		}
		if raw != "" {
			parsed, err := uuid.Parse(raw)
			if err != nil {
				return nil, domain.Validation(domain.FieldError{Field: "org_id", Message: "org_id must be a valid UUID"})
			}
			if parsed != actor.OrgID {
				return nil, domain.Forbidden("forbidden", "foreign organization")
			}
		}
		orgID := actor.OrgID
		return &orgID, nil
	}
	if raw == "" {
		return nil, nil
	}
	parsed, err := uuid.Parse(raw)
	if err != nil {
		return nil, domain.Validation(domain.FieldError{Field: "org_id", Message: "org_id must be a valid UUID"})
	}
	return &parsed, nil
}

// recordGroup пишет аудит изменения группы; org_id может быть nil для
// платформенной группы.
func (h *apiHandlers) recordGroup(r *http.Request, orgID *uuid.UUID, action, resourceType, resourceID string, details map[string]any) {
	_ = audit.WithAction(r.Context(), action, resourceType, resourceID)
	if h.audit == nil {
		return
	}
	principal, _ := auth.PrincipalFromContext(r.Context())
	if details == nil {
		details = make(map[string]any)
	}
	details["request_id"] = RequestIDFromContext(r.Context())
	event := audit.Event{
		OrgID:        orgID,
		ActorType:    auditActorToken,
		ActorID:      principal.TokenID.String(),
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		IP:           remoteIP(r),
		UserAgent:    truncateUTF8(r.UserAgent(), maxUserAgentLen),
		Details:      details,
	}
	if err := h.audit.Write(r.Context(), event); err != nil {
		h.logger.Warn("audit write failed", "error", err.Error(), "action", action)
		return
	}
	audit.MarkRecorded(r.Context())
}

// localGroupToResponse конвертирует локальную группу в API-представление.
func localGroupToResponse(group groups.LocalGroup) localGroupResponse {
	resp := localGroupResponse{
		ID: group.ID, OrgID: group.OrgID, OrgName: group.OrgName,
		Name: group.Name, Description: group.Description,
		UserCount: group.UserCount, DomainGroupCount: group.DomainGroupCount,
		CreatedAt: group.CreatedAt.UTC().Format(timeFormat),
		UpdatedAt: group.UpdatedAt.UTC().Format(timeFormat),
		Grants:    make([]groupGrantResponse, 0, len(group.Grants)),
		Links:     make([]groupLinkResponse, 0, len(group.Links)),
	}
	for _, grant := range group.Grants {
		resp.Grants = append(resp.Grants, groupGrantToResponse(grant))
	}
	for _, link := range group.Links {
		resp.Links = append(resp.Links, groupLinkToResponse(link))
	}
	return resp
}

// domainGroupToResponse конвертирует доменную группу.
func domainGroupToResponse(group groups.DomainGroup) domainGroupResponse {
	resp := domainGroupResponse{
		ID: group.ID, Name: group.Name,
		FirstSeenAt: group.FirstSeenAt.UTC().Format(timeFormat),
		LastSeenAt:  group.LastSeenAt.UTC().Format(timeFormat),
		UserCount:   group.UserCount,
		Links:       make([]groupLinkResponse, 0, len(group.Links)),
		Status:      domainGroupStatus(group),
	}
	for _, link := range group.Links {
		resp.Links = append(resp.Links, groupLinkToResponse(link))
	}
	return resp
}

// groupGrantToResponse конвертирует грант.
func groupGrantToResponse(grant groups.Grant) groupGrantResponse {
	return groupGrantResponse{
		ID: grant.ID, Scope: string(grant.Scope), OrgID: grant.OrgID, TeamID: grant.TeamID,
		Role: string(grant.Role), OrgName: grant.OrgName, TeamName: grant.TeamName,
	}
}

// groupLinkToResponse конвертирует связь.
func groupLinkToResponse(link groups.DomainGroupLink) groupLinkResponse {
	return groupLinkResponse{
		DomainGroupID: link.DomainGroupID, DomainGroupName: link.DomainGroupName,
		LocalGroupID: link.LocalGroupID, LocalGroupName: link.LocalGroupName,
	}
}

// domainGroupStatus возвращает машинный статус доменной группы.
func domainGroupStatus(group groups.DomainGroup) string {
	switch {
	case len(group.Links) > 0:
		return "linked"
	case auth.FallbackMatches(group.Name):
		return "name_match"
	case auth.LooksLikeFallback(group.Name):
		return "ignored"
	default:
		return "unlinked"
	}
}

// nullableUUID возвращает UUID или nil для JSON.
func nullableUUID(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

// timeFormat — формат времени в API.
const timeFormat = "2006-01-02T15:04:05Z07:00"
