package web

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/groups"
	"cms/internal/i18n"
	"cms/internal/rbac"
)

// settingsGroupsData — данные страницы групп доступа.
type settingsGroupsData struct {
	Tab             string
	Query           string
	Saved           bool
	IsPlatformAdmin bool
	CanCreate       bool
	Organizations   []organizationView
	LocalGroups     []localGroupView
	DomainGroups    []domainGroupView
	OrgRoles        []roleOption
	TeamRoles       []roleOption
	ErrorMessage    string
}

// localGroupView — локальная группа с правами текущего пользователя.
type localGroupView struct {
	groups.LocalGroup
	CanManage   bool
	Teams       []teamOption
	LinkOptions []domainGroupView
}

// domainGroupView — доменная группа со статусом и связями.
type domainGroupView struct {
	groups.DomainGroup
	StatusKey string
}

// groupsScope — организации и principals, доступные для управления группами.
type groupsScope struct {
	user       *User
	access     auth.Access
	orgs       []organizationView
	principals []rbac.Principal
	platform   bool
	manageable map[uuid.UUID]bool
}

// settingsGroupsPage показывает страницу групп.
func (h *Handler) settingsGroupsPage(w http.ResponseWriter, r *http.Request) {
	data, ok := h.loadGroupsData(w, r)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "settings_access_groups", data, "")
}

// settingsGroupsCreate создаёт локальную группу.
func (h *Handler) settingsGroupsCreate(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return
	}
	var orgID *uuid.UUID
	if raw := strings.TrimSpace(r.PostFormValue("org_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			h.renderGroupsError(w, r, http.StatusBadRequest, "error.organization_required")
			return
		}
		orgID = &parsed
	}
	created, err := h.groups.CreateLocalGroup(r.Context(), principalForGroups(scope, orgID), groups.CreateLocalGroupInput{
		OrgID:       orgID,
		Name:        r.PostFormValue("name"),
		Description: r.PostFormValue("description"),
	})
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	h.auditGroup(r, created.OrgID, "local_group.created", "local_group", created.ID.String(), map[string]any{
		"name": created.Name, "org_id": uuidString(created.OrgID),
	})
	if created.OrgID == nil {
		h.auditGroup(r, nil, "local_group.platform_admin_granted", "local_group", created.ID.String(), map[string]any{
			"name": created.Name, "scope": string(groups.ScopePlatform),
			"role": string(rbac.RolePlatformAdmin),
		})
	}
	redirectGroups(w, r)
}

// settingsGroupsUpdate меняет название и описание группы.
func (h *Handler) settingsGroupsUpdate(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.group_not_found")
		return
	}
	actor := principalForGroups(scope, formOrgID(r))
	before, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	updated, err := h.groups.UpdateLocalGroup(r.Context(), actor, id, groups.UpdateLocalGroupInput{
		Name:        r.PostFormValue("name"),
		Description: r.PostFormValue("description"),
	})
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	h.auditGroup(r, updated.OrgID, "local_group.updated", "local_group", updated.ID.String(), map[string]any{
		"name": updated.Name, "old_name": before.Name,
		"description": updated.Description, "old_description": before.Description,
	})
	redirectGroups(w, r)
}

// settingsGroupsDelete удаляет локальную группу.
func (h *Handler) settingsGroupsDelete(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.group_not_found")
		return
	}
	actor := principalForGroups(scope, formOrgID(r))
	before, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	if err := h.groups.DeleteLocalGroup(r.Context(), actor, id); err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	h.auditGroup(r, before.OrgID, "local_group.deleted", "local_group", id.String(), map[string]any{
		"name": before.Name, "org_id": uuidString(before.OrgID),
	})
	redirectGroups(w, r)
}

// settingsGroupsGrantAdd добавляет грант.
func (h *Handler) settingsGroupsGrantAdd(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.group_not_found")
		return
	}
	var teamID *uuid.UUID
	if raw := strings.TrimSpace(r.PostFormValue("team_id")); raw != "" {
		parsed, parseErr := uuid.Parse(raw)
		if parseErr != nil {
			h.renderGroupsError(w, r, http.StatusBadRequest, "error.group_invalid")
			return
		}
		teamID = &parsed
	}
	grant, err := h.groups.AddGrant(r.Context(), principalForGroups(scope, formOrgID(r)), id, groups.GrantInput{
		Scope:  groups.Scope(strings.TrimSpace(r.PostFormValue("scope"))),
		OrgID:  formOrgID(r),
		TeamID: teamID,
		Role:   rbac.Role(strings.TrimSpace(r.PostFormValue("role"))),
	})
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	details := map[string]any{
		"scope": grant.Scope, "role": string(grant.Role),
		"org_id": uuidString(grant.OrgID), "team_id": uuidString(grant.TeamID),
	}
	h.auditGroup(r, grant.OrgID, "local_group.grant_added", "local_group", id.String(), details)
	if grant.Role == rbac.RolePlatformAdmin {
		h.auditGroup(r, grant.OrgID, "local_group.platform_admin_granted", "local_group", id.String(), details)
	}
	redirectGroups(w, r)
}

// settingsGroupsGrantDelete удаляет грант.
func (h *Handler) settingsGroupsGrantDelete(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.group_not_found")
		return
	}
	grantID, err := uuid.Parse(chi.URLParam(r, "grantID"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.grant_not_found")
		return
	}
	actor := principalForGroups(scope, formOrgID(r))
	group, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	if err := h.groups.DeleteGrant(r.Context(), actor, id, grantID); err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	details := map[string]any{"grant_id": grantID.String()}
	for _, grant := range group.Grants {
		if grant.ID == grantID {
			details["scope"] = grant.Scope
			details["role"] = string(grant.Role)
			details["org_id"] = uuidString(grant.OrgID)
			details["team_id"] = uuidString(grant.TeamID)
		}
	}
	h.auditGroup(r, group.OrgID, "local_group.grant_removed", "local_group", id.String(), details)
	redirectGroups(w, r)
}

// settingsGroupsLinkAdd связывает доменную группу с локальной.
func (h *Handler) settingsGroupsLinkAdd(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.group_not_found")
		return
	}
	domainID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("domain_group_id")))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusBadRequest, "error.domain_group_required")
		return
	}
	link, err := h.groups.LinkDomainGroup(r.Context(), principalForGroups(scope, formOrgID(r)), id, domainID)
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	h.auditGroup(r, link.LocalGroupOrgID, "domain_group.linked", "domain_group", link.DomainGroupID.String(), map[string]any{
		"domain_group_id": link.DomainGroupID.String(), "domain_group_name": link.DomainGroupName,
		"local_group_id": link.LocalGroupID.String(), "local_group_name": link.LocalGroupName,
	})
	redirectGroups(w, r)
}

// settingsGroupsLinkDelete удаляет связь доменной и локальной групп.
func (h *Handler) settingsGroupsLinkDelete(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.group_not_found")
		return
	}
	domainID, err := uuid.Parse(chi.URLParam(r, "domainID"))
	if err != nil {
		h.renderGroupsError(w, r, http.StatusNotFound, "error.domain_group_not_found")
		return
	}
	actor := principalForGroups(scope, formOrgID(r))
	group, err := h.groups.GetLocalGroup(r.Context(), actor, id)
	if err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	if err := h.groups.UnlinkDomainGroup(r.Context(), actor, id, domainID); err != nil {
		h.renderGroupsServiceError(w, r, err)
		return
	}
	details := map[string]any{"domain_group_id": domainID.String(), "local_group_id": id.String()}
	for _, link := range group.Links {
		if link.DomainGroupID == domainID {
			details["domain_group_name"] = link.DomainGroupName
			details["local_group_name"] = link.LocalGroupName
		}
	}
	h.auditGroup(r, group.OrgID, "domain_group.unlinked", "domain_group", domainID.String(), details)
	redirectGroups(w, r)
}

// groupsScope загружает организации, доступные для управления группами.
func (h *Handler) groupsScope(w http.ResponseWriter, r *http.Request) (groupsScope, bool) {
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return groupsScope{}, false
	}
	access, _ := auth.AccessFromContext(r.Context())
	scope := groupsScope{user: user, access: access, platform: user.Admin, manageable: make(map[uuid.UUID]bool)}
	if user.Admin {
		orgs, err := h.orgs.List(r.Context(), pageLimit, 0)
		if err != nil {
			h.logError(r, "list organizations for groups", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return groupsScope{}, false
		}
		for _, org := range orgs {
			scope.orgs = append(scope.orgs, organizationView{ID: org.ID, Name: org.Name, Slug: org.Slug, CreatedAt: org.CreatedAt.Time.UTC()})
			scope.manageable[org.ID] = true
		}
		scope.principals = []rbac.Principal{{UserID: user.ID, PlatformAdmin: true}}
		return scope, true
	}
	for _, orgAccess := range access.Orgs {
		if orgAccess.Role != rbac.RoleOrgAdmin {
			continue
		}
		org, err := h.orgs.Get(r.Context(), orgAccess.OrgID)
		if err != nil {
			continue
		}
		scope.orgs = append(scope.orgs, organizationView{ID: org.ID, Name: org.Name, Slug: org.Slug, CreatedAt: org.CreatedAt.Time.UTC()})
		scope.manageable[org.ID] = true
		scope.principals = append(scope.principals, access.PrincipalForOrg(user.ID, org.ID, false))
	}
	if len(scope.orgs) == 0 {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return groupsScope{}, false
	}
	return scope, true
}

// principalForGroups выбирает principal для организации формы.
func principalForGroups(scope groupsScope, orgID *uuid.UUID) rbac.Principal {
	if scope.platform {
		return rbac.Principal{UserID: scope.user.ID, PlatformAdmin: true}
	}
	if orgID != nil {
		for _, principal := range scope.principals {
			if principal.OrgID == *orgID {
				return principal
			}
		}
	}
	if len(scope.principals) > 0 {
		return scope.principals[0]
	}
	return rbac.Principal{UserID: scope.user.ID}
}

// formOrgID читает необязательный org_id из формы.
func formOrgID(r *http.Request) *uuid.UUID {
	raw := strings.TrimSpace(r.PostFormValue("org_id"))
	if raw == "" {
		return nil
	}
	parsed, err := uuid.Parse(raw)
	if err != nil {
		return nil
	}
	return &parsed
}

// loadGroupsData загружает страницу с учётом вкладки, поиска и прав.
func (h *Handler) loadGroupsData(w http.ResponseWriter, r *http.Request) (settingsGroupsData, bool) {
	if h.groups == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return settingsGroupsData{}, false
	}
	scope, ok := h.groupsScope(w, r)
	if !ok {
		return settingsGroupsData{}, false
	}
	tab := strings.TrimSpace(r.URL.Query().Get("tab"))
	if tab != "domain" {
		tab = "local"
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	data := settingsGroupsData{
		Tab:             tab,
		Query:           query,
		Saved:           r.URL.Query().Get("saved") == "1",
		IsPlatformAdmin: scope.platform,
		CanCreate:       scope.platform || len(scope.orgs) > 0,
		Organizations:   scope.orgs,
		OrgRoles:        orgRoleOptions(scope.platform),
		TeamRoles:       teamRoleOptions(),
	}

	localGroups, domains, err := h.loadGroupLists(r.Context(), scope)
	if err != nil {
		h.logError(r, "load groups", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return settingsGroupsData{}, false
	}
	teamsByOrg := h.loadGroupTeams(r.Context(), scope)
	domainViews := make([]domainGroupView, 0, len(domains))
	for _, domain := range domains {
		domainViews = append(domainViews, domainGroupView{DomainGroup: domain, StatusKey: domainStatus(domain)})
	}
	domainByName := make(map[uuid.UUID]domainGroupView, len(domainViews))
	for _, domain := range domainViews {
		domainByName[domain.ID] = domain
	}

	for _, group := range localGroups {
		view := localGroupView{
			LocalGroup: group,
			CanManage:  canManageGroup(scope, group),
			Teams:      teamsForGroup(teamsByOrg, group.OrgID),
		}
		linked := make(map[uuid.UUID]bool, len(group.Links))
		for _, link := range group.Links {
			linked[link.DomainGroupID] = true
		}
		for _, domain := range domainViews {
			if !linked[domain.ID] {
				view.LinkOptions = append(view.LinkOptions, domain)
			}
		}
		if matchesGroupQuery(view, query) {
			data.LocalGroups = append(data.LocalGroups, view)
		}
	}
	for _, domain := range domainViews {
		if query == "" || strings.Contains(strings.ToLower(domain.Name), strings.ToLower(query)) ||
			strings.Contains(strings.ToLower(domainLinksText(domain.DomainGroup)), strings.ToLower(query)) {
			data.DomainGroups = append(data.DomainGroups, domain)
		}
	}
	return data, true
}

// loadGroupLists собирает локальные и доменные группы по всем principals.
func (h *Handler) loadGroupLists(ctx context.Context, scope groupsScope) ([]groups.LocalGroup, []groups.DomainGroup, error) {
	localGroups := make([]groups.LocalGroup, 0)
	domainMap := make(map[uuid.UUID]groups.DomainGroup)
	for _, principal := range scope.principals {
		groupsList, err := h.groups.ListLocalGroups(ctx, principal, nil)
		if err != nil {
			return nil, nil, err
		}
		localGroups = append(localGroups, groupsList...)
		domains, err := h.groups.ListDomainGroups(ctx, principal)
		if err != nil {
			return nil, nil, err
		}
		for _, domain := range domains {
			if existing, ok := domainMap[domain.ID]; ok {
				existing.Links = mergeDomainLinks(existing.Links, domain.Links)
				domainMap[domain.ID] = existing
				continue
			}
			domainMap[domain.ID] = domain
		}
	}
	domains := make([]groups.DomainGroup, 0, len(domainMap))
	for _, domain := range domainMap {
		domains = append(domains, domain)
	}
	return localGroups, domains, nil
}

// loadGroupTeams загружает команды организаций, доступных администратору.
func (h *Handler) loadGroupTeams(ctx context.Context, scope groupsScope) map[uuid.UUID][]teamOption {
	out := make(map[uuid.UUID][]teamOption)
	for _, org := range scope.orgs {
		teams, err := h.teams.List(ctx, org.ID, pageLimit, 0)
		if err != nil {
			continue
		}
		options := make([]teamOption, 0, len(teams))
		for _, team := range teams {
			options = append(options, teamOption{
				ID:      team.ID,
				OrgID:   org.ID,
				OrgName: org.Name,
				Name:    team.Name,
				Label:   org.Name + " / " + team.Name + " (" + team.Slug + ")",
			})
		}
		out[org.ID] = options
	}
	return out
}

// renderGroupsError рисует страницу групп с ошибкой.
func (h *Handler) renderGroupsError(w http.ResponseWriter, r *http.Request, status int, key string) {
	data, ok := h.loadGroupsData(w, r)
	if !ok {
		return
	}
	data.ErrorMessage = i18n.T(i18n.FromRequest(r), key)
	h.render(w, r, status, "settings_access_groups", data, "")
}

// renderGroupsServiceError переводит доменную ошибку в сообщение страницы.
func (h *Handler) renderGroupsServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrValidation):
		h.renderGroupsError(w, r, http.StatusBadRequest, "error.group_invalid")
	case errors.Is(err, domain.ErrForbidden):
		h.renderGroupsError(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, domain.ErrNotFound):
		h.renderGroupsError(w, r, http.StatusNotFound, "error.group_not_found")
	case errors.Is(err, domain.ErrConflict):
		h.renderGroupsError(w, r, http.StatusConflict, "error.group_conflict")
	default:
		h.logError(r, "manage groups", err)
		h.renderGroupsError(w, r, http.StatusInternalServerError, "error.internal")
	}
}

// redirectGroups возвращает на страницу групп с сохранением вкладки.
func redirectGroups(w http.ResponseWriter, r *http.Request) {
	target := "/settings/access/groups?tab=local"
	if query := strings.TrimSpace(r.FormValue("q")); query != "" {
		target += "&q=" + query
	}
	target += "&saved=1"
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// auditGroup пишет событие аудита изменения группы.
func (h *Handler) auditGroup(r *http.Request, orgID *uuid.UUID, action, resourceType, resourceID string, details map[string]any) {
	user, ok := userFromContext(r.Context())
	if !ok {
		return
	}
	h.writeAudit(r, audit.Event{
		OrgID:        orgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Details:      details,
	})
}

// uuidString возвращает UUID строкой или nil.
func uuidString(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

// canManageGroup сообщает, может ли текущий администратор менять группу.
func canManageGroup(scope groupsScope, group groups.LocalGroup) bool {
	if scope.platform {
		return true
	}
	if group.OrgID == nil {
		return false
	}
	return scope.manageable[*group.OrgID]
}

// matchesGroupQuery фильтрует локальную группу по названию, организации и грантам.
func matchesGroupQuery(group localGroupView, query string) bool {
	if query == "" {
		return true
	}
	query = strings.ToLower(query)
	if strings.Contains(strings.ToLower(group.Name), query) ||
		strings.Contains(strings.ToLower(group.OrgName), query) {
		return true
	}
	for _, grant := range group.Grants {
		if strings.Contains(strings.ToLower(string(grant.Role)), query) ||
			strings.Contains(strings.ToLower(grant.OrgName), query) ||
			strings.Contains(strings.ToLower(grant.TeamName), query) {
			return true
		}
	}
	for _, link := range group.Links {
		if strings.Contains(strings.ToLower(link.DomainGroupName), query) {
			return true
		}
	}
	return false
}

// domainStatus возвращает ключ статуса доменной группы.
func domainStatus(domain groups.DomainGroup) string {
	switch {
	case len(domain.Links) > 0:
		return "settings.groups.status.linked"
	case auth.FallbackMatches(domain.Name):
		return "settings.groups.status.name_match"
	case auth.LooksLikeFallback(domain.Name):
		return "settings.groups.status.ignored"
	default:
		return "settings.groups.status.unlinked"
	}
}

// domainLinksText склеивает названия связанных локальных групп для поиска.
func domainLinksText(domain groups.DomainGroup) string {
	parts := make([]string, 0, len(domain.Links))
	for _, link := range domain.Links {
		parts = append(parts, link.LocalGroupName)
	}
	return strings.Join(parts, " ")
}

// mergeDomainLinks объединяет связи без дублей.
func mergeDomainLinks(left, right []groups.DomainGroupLink) []groups.DomainGroupLink {
	seen := make(map[uuid.UUID]bool, len(left)+len(right))
	out := make([]groups.DomainGroupLink, 0, len(left)+len(right))
	for _, link := range append(append([]groups.DomainGroupLink{}, left...), right...) {
		if seen[link.ID] {
			continue
		}
		seen[link.ID] = true
		out = append(out, link)
	}
	return out
}

// teamsForGroup выбирает команды организации группы.
func teamsForGroup(teams map[uuid.UUID][]teamOption, orgID *uuid.UUID) []teamOption {
	if orgID == nil {
		return nil
	}
	return teams[*orgID]
}
