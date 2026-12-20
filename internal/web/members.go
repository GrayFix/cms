package web

import (
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/members"
	"cms/internal/rbac"
	"cms/internal/store"
)

// roleOption — вариант роли в форме.
type roleOption struct {
	Value string
	Key   string
}

// memberView — участник для шаблона.
type memberView struct {
	UserID      uuid.UUID
	Email       string
	DisplayName string
	Role        string
	RoleKey     string
	Source      string
	OIDCUser    bool
	CanChange   bool
	CanRemove   bool
}

// memberListRow — строка единого списка пользователей. Организационные и
// командные членства собраны в один список; Target/TeamID задают действие.
type memberListRow struct {
	UserID      uuid.UUID
	Email       string
	DisplayName string
	OrgID       uuid.UUID
	OrgName     string
	Scope       string
	Role        string
	RoleKey     string
	Source      string
	OIDCUser    bool
	Target      string
	TeamID      string
	CanChange   bool
	CanRemove   bool
}

// memberUserRow — пользователь и все его членства в организации и командах.
type memberUserRow struct {
	UserID      uuid.UUID
	Email       string
	DisplayName string
	OrgNames    []string
	Memberships []memberListRow
}

// membersData — данные страницы участников.
type membersData struct {
	Organizations   []organizationView
	Selected        organizationView
	MemberUsers     []memberUserRow
	ManageableTeams []teamOption
	CanAddMember    bool
	Invitations     []invitationView
	InviteLink      string
	CanManageOrg    bool
	IsPlatformAdmin bool
	OrgRoles        []roleOption
	TeamRoles       []roleOption
	Email           string
	Role            string
	TeamID          string
	Target          string
	InviteEmail     string
	InviteTarget    string
	InviteTeamID    string
	InviteRole      string
	InvitePending   bool
}

// orgRoleOptions — роли организации для формы.
func orgRoleOptions(platformAdmin bool) []roleOption {
	options := make([]roleOption, 0, 2)
	if platformAdmin {
		options = append(options, roleOption{Value: string(rbac.RoleOrgAdmin), Key: "role.org_admin"})
	}
	options = append(options, roleOption{Value: string(rbac.RoleOrgAuditor), Key: "role.org_auditor"})
	return options
}

// teamRoleOptions — роли команды для формы.
func teamRoleOptions() []roleOption {
	return []roleOption{
		{Value: string(rbac.RoleTeamOwner), Key: "role.team_owner"},
		{Value: string(rbac.RoleIssuer), Key: "role.issuer"},
		{Value: string(rbac.RoleReader), Key: "role.reader"},
		{Value: string(rbac.RoleDeployer), Key: "role.deployer"},
	}
}

// membersPage показывает участников выбранной организации.
func (h *Handler) membersPage(w http.ResponseWriter, r *http.Request) {
	h.renderMembers(w, r, http.StatusOK, membersData{}, "")
}

// membersAdd добавляет участника или меняет роль из формы.
func (h *Handler) membersAdd(w http.ResponseWriter, r *http.Request) {
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderMembersError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())
	if !user.Admin && !access.HasOrg(orgID) {
		h.renderMembersError(w, r, http.StatusNotFound, "error.organization_not_found")
		return
	}
	actor := access.PrincipalForOrg(user.ID, orgID, user.Admin)
	email := strings.TrimSpace(r.PostFormValue("email"))
	role := rbac.Role(strings.TrimSpace(r.PostFormValue("role")))
	target := strings.TrimSpace(r.PostFormValue("target"))

	data := membersData{Email: email, Role: string(role), TeamID: r.PostFormValue("team_id"), Target: target}
	if target == "team" {
		teamID, parseErr := uuid.Parse(strings.TrimSpace(r.PostFormValue("team_id")))
		if parseErr != nil {
			h.renderMembersWith(w, r, http.StatusBadRequest, data, "error.team_required")
			return
		}
		teamOrg, teamErr := h.members.TeamOrg(r.Context(), teamID)
		if teamErr != nil || teamOrg != orgID {
			h.renderMembersWith(w, r, http.StatusNotFound, data, "error.team_not_found")
			return
		}
		change, err := h.members.AddTeam(r.Context(), actor, teamID, email, role)
		if err != nil {
			h.renderMemberError(w, r, data, err)
			return
		}
		h.recordMemberChange(r, orgID, change, &teamID)
		http.Redirect(w, r, "/settings/users/members?org_id="+orgID.String(), http.StatusSeeOther)
		return
	}

	change, err := h.members.AddOrg(r.Context(), actor, orgID, email, role)
	if err != nil {
		h.renderMemberError(w, r, data, err)
		return
	}
	h.recordMemberChange(r, orgID, change, nil)
	http.Redirect(w, r, "/settings/users/members?org_id="+orgID.String(), http.StatusSeeOther)
}

// membersRemove удаляет участника из организации или команды.
func (h *Handler) membersRemove(w http.ResponseWriter, r *http.Request) {
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderMembersError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	userID, err := uuid.Parse(chi.URLParam(r, "userID"))
	if err != nil {
		h.renderMembersError(w, r, http.StatusNotFound, "error.member_not_found")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())
	if !user.Admin && !access.HasOrg(orgID) {
		h.renderMembersError(w, r, http.StatusNotFound, "error.organization_not_found")
		return
	}
	actor := access.PrincipalForOrg(user.ID, orgID, user.Admin)
	data := membersData{}

	if strings.TrimSpace(r.PostFormValue("target")) == "team" {
		teamID, parseErr := uuid.Parse(strings.TrimSpace(r.PostFormValue("team_id")))
		if parseErr != nil {
			h.renderMembersWith(w, r, http.StatusBadRequest, data, "error.team_required")
			return
		}
		removed, err := h.members.RemoveTeam(r.Context(), actor, teamID, userID)
		if err != nil {
			h.renderMemberError(w, r, data, err)
			return
		}
		h.recordMemberRemoved(r, orgID, removed, &teamID)
		http.Redirect(w, r, "/settings/users/members?org_id="+orgID.String(), http.StatusSeeOther)
		return
	}

	removed, err := h.members.RemoveOrg(r.Context(), actor, orgID, userID)
	if err != nil {
		h.renderMemberError(w, r, data, err)
		return
	}
	h.recordMemberRemoved(r, orgID, removed, nil)
	http.Redirect(w, r, "/settings/users/members?org_id="+orgID.String(), http.StatusSeeOther)
}

// renderMembers загружает данные и рисует страницу.
func (h *Handler) renderMembers(w http.ResponseWriter, r *http.Request, status int, form membersData, errMessage string) {
	if h.members == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	access, _ := auth.AccessFromContext(r.Context())

	orgs, selected, ok := h.userOrganizations(w, r, user, access)
	if !ok {
		return
	}

	data := form
	data.Organizations = orgs
	data.Selected = selected
	data.IsPlatformAdmin = user.Admin
	data.OrgRoles = orgRoleOptions(user.Admin)
	data.TeamRoles = teamRoleOptions()
	if link, ok := h.takeInviteLink(w, r); ok {
		data.InviteLink = link
	}

	rows := make([]memberListRow, 0)
	manageable := make([]teamOption, 0)
	canAdd := false
	canManageAnyOrg := false
	for _, org := range orgs {
		principal := access.PrincipalForOrg(user.ID, org.ID, user.Admin)
		canManageOrg := rbac.Allowed(principal, rbac.PermOrgManage, rbac.Resource{OrgID: org.ID})
		if canManageOrg {
			canAdd = true
			canManageAnyOrg = true
		}

		if rbac.Allowed(principal, rbac.PermOrgRead, rbac.Resource{OrgID: org.ID}) {
			orgMembers, err := h.members.ListOrg(r.Context(), principal, org.ID)
			if err != nil {
				if errors.Is(err, domain.ErrForbidden) {
					continue
				}
				h.logError(r, "list organization members", err)
				h.renderError(w, r, http.StatusInternalServerError, "error.internal")
				return
			}
			for _, member := range h.memberViews(orgMembers, canManageOrg, user.Admin) {
				rows = append(rows, memberListRow{
					UserID:      member.UserID,
					Email:       member.Email,
					DisplayName: member.DisplayName,
					OrgID:       org.ID,
					OrgName:     org.Name,
					Role:        member.Role,
					RoleKey:     member.RoleKey,
					Source:      member.Source,
					OIDCUser:    member.OIDCUser,
					Target:      "org",
					CanChange:   member.CanChange,
					CanRemove:   member.CanRemove,
				})
			}
		}

		if canManageOrg && h.invitations != nil {
			pending, listErr := h.invitations.List(r.Context(), principal, org.ID)
			if listErr != nil {
				if errors.Is(listErr, domain.ErrForbidden) {
					continue
				}
				h.logError(r, "list invitations", listErr)
				h.renderError(w, r, http.StatusInternalServerError, "error.internal")
				return
			}
			for _, item := range pending {
				view := invitationToView(item)
				if view.OrgName == "" {
					view.OrgName = org.Name
				}
				data.Invitations = append(data.Invitations, view)
			}
		}

		teams, listErr := h.teams.List(r.Context(), org.ID, pageLimit, 0)
		if listErr != nil {
			h.logError(r, "list teams for members", listErr)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		for _, team := range teams {
			teamID := team.ID
			teamMembers, memberErr := h.members.ListTeam(r.Context(), principal, teamID)
			if memberErr != nil {
				if errors.Is(memberErr, domain.ErrForbidden) {
					continue
				}
				h.logError(r, "list team members", memberErr)
				h.renderError(w, r, http.StatusInternalServerError, "error.internal")
				return
			}
			canManageTeam := rbac.Allowed(principal, rbac.PermTeamManage, rbac.Resource{OrgID: org.ID, TeamID: &teamID})
			if canManageTeam {
				canAdd = true
				manageable = append(manageable, teamOption{
					ID:      team.ID,
					OrgID:   org.ID,
					OrgName: org.Name,
					Name:    team.Name,
					Label:   org.Name + " / " + team.Name + " (" + team.Slug + ")",
				})
			}
			scope := team.Name + " (" + team.Slug + ")"
			for _, member := range h.memberViews(teamMembers, canManageTeam, user.Admin) {
				rows = append(rows, memberListRow{
					UserID:      member.UserID,
					Email:       member.Email,
					DisplayName: member.DisplayName,
					OrgID:       org.ID,
					OrgName:     org.Name,
					Scope:       scope,
					Role:        member.Role,
					RoleKey:     member.RoleKey,
					Source:      member.Source,
					OIDCUser:    member.OIDCUser,
					Target:      "team",
					TeamID:      team.ID.String(),
					CanChange:   member.CanChange,
					CanRemove:   member.CanRemove,
				})
			}
		}
	}

	if data.InviteEmail != "" {
		for _, invitation := range data.Invitations {
			if strings.EqualFold(invitation.Email, data.InviteEmail) {
				data.InvitePending = true
				break
			}
		}
	}

	if user.Admin {
		accounts, listErr := h.users.ListDirectoryUsers(r.Context())
		if listErr != nil {
			h.logError(r, "list active users", listErr)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		lang := i18n.FromRequest(r)
		platformLabel := i18n.T(lang, "settings.groups.scope.platform")
		noOrgLabel := i18n.T(lang, "members.no_organization")
		seenUsers := make(map[uuid.UUID]bool, len(rows))
		for _, row := range rows {
			seenUsers[row.UserID] = true
		}
		for _, account := range accounts {
			if account.IsPlatformAdmin {
				source := account.PlatformAdminSource
				if source == "" {
					source = "local"
				}
				rows = append(rows, memberListRow{
					UserID:      account.ID,
					Email:       account.Email,
					DisplayName: account.DisplayName,
					OrgName:     platformLabel,
					Role:        string(rbac.RolePlatformAdmin),
					RoleKey:     "role.platform_admin",
					Source:      source,
					OIDCUser:    account.OidcSubject != nil,
					Target:      "platform",
					CanChange:   false,
					CanRemove:   false,
				})
				continue
			}
			if seenUsers[account.ID] {
				continue
			}
			// ADFS-пользователь мог войти в CMS, но ещё не получить ни одной
			// роли. Показываем его в общем списке без действий назначения.
			rows = append(rows, memberListRow{
				UserID:      account.ID,
				Email:       account.Email,
				DisplayName: account.DisplayName,
				OrgName:     noOrgLabel,
				RoleKey:     "members.no_role",
				OIDCUser:    account.OidcSubject != nil,
				Target:      "none",
				CanChange:   false,
				CanRemove:   false,
			})
		}
	}

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Email != rows[j].Email {
			return rows[i].Email < rows[j].Email
		}
		if rows[i].OrgName != rows[j].OrgName {
			return rows[i].OrgName < rows[j].OrgName
		}
		if rows[i].Target != rows[j].Target {
			return rows[i].Target == "org"
		}
		return rows[i].Scope < rows[j].Scope
	})
	data.ManageableTeams = manageable
	data.CanAddMember = canAdd
	data.CanManageOrg = canManageAnyOrg

	memberUsers := make([]memberUserRow, 0, len(rows))
	userIndex := make(map[uuid.UUID]int, len(rows))
	for _, row := range rows {
		if i, ok := userIndex[row.UserID]; ok {
			memberUsers[i].Memberships = append(memberUsers[i].Memberships, row)
			if !slices.Contains(memberUsers[i].OrgNames, row.OrgName) {
				memberUsers[i].OrgNames = append(memberUsers[i].OrgNames, row.OrgName)
			}
			continue
		}
		userIndex[row.UserID] = len(memberUsers)
		memberUsers = append(memberUsers, memberUserRow{
			UserID:      row.UserID,
			Email:       row.Email,
			DisplayName: row.DisplayName,
			OrgNames:    []string{row.OrgName},
			Memberships: []memberListRow{row},
		})
	}
	data.MemberUsers = memberUsers

	if errMessage != "" {
		lang := i18n.FromRequest(r)
		errMessage = i18n.T(lang, errMessage)
	}
	h.render(w, r, status, "members", data, errMessage)
}

// renderMembersWith рисует страницу с сохранённой формой и ошибкой.
func (h *Handler) renderMembersWith(w http.ResponseWriter, r *http.Request, status int, form membersData, key string) {
	h.renderMembers(w, r, status, form, key)
}

// renderMembersError рисует страницу с ошибкой без сохранения формы.
func (h *Handler) renderMembersError(w http.ResponseWriter, r *http.Request, status int, key string) {
	h.renderMembers(w, r, status, membersData{}, key)
}

// renderMemberError переводит доменную ошибку в сообщение страницы.
func (h *Handler) renderMemberError(w http.ResponseWriter, r *http.Request, form membersData, err error) {
	var domainErr *domain.Error
	if errors.As(err, &domainErr) {
		switch domainErr.Code {
		case "user_not_found":
			form.InviteEmail = form.Email
			form.InviteTarget = form.Target
			form.InviteTeamID = form.TeamID
			form.InviteRole = form.Role
			// Сообщение и кнопка приглашения выводятся одним блоком на странице;
			// общий alert сверху в этом случае не нужен.
			h.renderMembersWith(w, r, http.StatusNotFound, form, "")
			return
		case "member_not_found":
			h.renderMembersWith(w, r, http.StatusNotFound, form, "error.member_not_found")
			return
		case "oidc_manual_management":
			h.renderMembersWith(w, r, http.StatusForbidden, form, "error.oidc_manual_management")
			return
		case "managed_by_group":
			h.renderMembersWith(w, r, http.StatusConflict, form, "error.managed_by_group")
			return
		}
	}
	switch {
	case errors.Is(err, domain.ErrNotFound):
		h.renderMembersWith(w, r, http.StatusNotFound, form, "error.member_not_found")
	case errors.Is(err, domain.ErrForbidden):
		h.renderMembersWith(w, r, http.StatusForbidden, form, "error.forbidden")
	case errors.Is(err, domain.ErrConflict):
		h.renderMembersWith(w, r, http.StatusConflict, form, "error.last_org_admin")
	case errors.Is(err, domain.ErrValidation):
		h.renderMembersWith(w, r, http.StatusBadRequest, form, "error.member_invalid")
	default:
		h.logError(r, "manage member", err)
		h.renderMembersWith(w, r, http.StatusInternalServerError, form, "error.internal")
	}
}

// userOrganizations загружает доступные пользователю организации и выбранную.
// platform_admin видит все организации, остальные — только свои членства.
func (h *Handler) userOrganizations(w http.ResponseWriter, r *http.Request, user *User, access auth.Access) ([]organizationView, organizationView, bool) {
	var orgs []store.Organization
	if user.Admin {
		list, err := h.orgs.List(r.Context(), pageLimit, 0)
		if err != nil {
			h.logError(r, "list organizations for members", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return nil, organizationView{}, false
		}
		orgs = list
	} else {
		for _, orgID := range access.OrgIDs() {
			org, err := h.orgs.Get(r.Context(), orgID)
			if err != nil {
				continue
			}
			orgs = append(orgs, org)
		}
	}

	selectedID := user.OrgID
	if raw := strings.TrimSpace(r.URL.Query().Get("org_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
			return nil, organizationView{}, false
		}
		selectedID = parsed
	}
	if selectedID == uuid.Nil && len(orgs) > 0 {
		selectedID = orgs[0].ID
	}

	views := make([]organizationView, 0, len(orgs))
	var selected organizationView
	for _, org := range orgs {
		view := organizationView{ID: org.ID, Name: org.Name, Slug: org.Slug, CreatedAt: org.CreatedAt.Time.UTC()}
		views = append(views, view)
		if org.ID == selectedID {
			selected = view
		}
	}
	if selected.ID == uuid.Nil {
		if len(orgs) == 0 {
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
			return nil, organizationView{}, false
		}
		h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
		return nil, organizationView{}, false
	}
	return views, selected, true
}

// memberViews конвертирует участников, вычисляя доступные действия.
func (h *Handler) memberViews(items []members.Member, canManage, platformAdmin bool) []memberView {
	out := make([]memberView, 0, len(items))
	for _, item := range items {
		view := memberView{
			UserID:      item.UserID,
			Email:       item.Email,
			DisplayName: item.DisplayName,
			Role:        string(item.Role),
			RoleKey:     "role." + string(item.Role),
			Source:      item.Source,
			OIDCUser:    item.OIDCUser,
			CanChange:   canManage,
			CanRemove:   canManage,
		}
		if item.Source == "oidc" {
			// Роль из ADFS-группы меняется только через группу. Платформенный
			// администратор может явно перевести её в ручное исключение сменой
			// роли, но удалить групповую строку вручную нельзя.
			view.CanRemove = false
		}
		if item.OIDCUser && !platformAdmin {
			view.CanChange = false
			view.CanRemove = false
		}
		if item.Role == rbac.RoleOrgAdmin && !platformAdmin {
			view.CanChange = false
			view.CanRemove = false
		}
		out = append(out, view)
	}
	return out
}

// recordMemberChange пишет аудит добавления или смены роли.
func (h *Handler) recordMemberChange(r *http.Request, orgID uuid.UUID, change members.Change, teamID *uuid.UUID) {
	user, _ := userFromContext(r.Context())
	action := "member.added"
	if change.RoleChanged() {
		action = "member.role_changed"
	} else if !change.Created {
		return
	}
	details := map[string]any{"email": change.Member.Email, "role": string(change.Member.Role)}
	if teamID != nil {
		details["team_id"] = teamID.String()
	}
	if change.RoleChanged() {
		details["old_role"] = string(change.PreviousRole)
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       action,
		ResourceType: "member",
		ResourceID:   change.Member.UserID.String(),
		Details:      details,
	})
}

// recordMemberRemoved пишет аудит удаления участника.
func (h *Handler) recordMemberRemoved(r *http.Request, orgID uuid.UUID, member members.Member, teamID *uuid.UUID) {
	user, _ := userFromContext(r.Context())
	details := map[string]any{"email": member.Email, "role": string(member.Role)}
	if teamID != nil {
		details["team_id"] = teamID.String()
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       "member.removed",
		ResourceType: "member",
		ResourceID:   member.UserID.String(),
		Details:      details,
	})
}
