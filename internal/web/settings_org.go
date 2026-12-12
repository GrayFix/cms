package web

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/rbac"
	"cms/internal/store"
)

// orgScope — организации, доступные текущему пользователю в организационных
// разделах настроек. platform_admin видит все организации, остальные — только
// свои членства. Проверка выполняется на сервере до загрузки данных.
type orgScope struct {
	All           bool
	Organizations []organizationView
	Selected      organizationView
	allowed       map[uuid.UUID]bool
}

// allows сообщает, разрешена ли организация в текущей области.
func (s orgScope) allows(orgID uuid.UUID) bool {
	return s.allowed[orgID]
}

// orgIDs возвращает разрешённые идентификаторы организаций.
func (s orgScope) orgIDs() []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(s.Organizations))
	for _, org := range s.Organizations {
		ids = append(ids, org.ID)
	}
	return ids
}

// selectedID возвращает выбранную организацию или uuid.Nil.
func (s orgScope) selectedID() uuid.UUID {
	return s.Selected.ID
}

// orgScope загружает доступные организации и проверяет выбор в запросе.
// Недостаточные права сразу отрисовываются как 403.
func (h *Handler) orgScope(w http.ResponseWriter, r *http.Request) (orgScope, bool) {
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return orgScope{}, false
	}
	access, _ := auth.AccessFromContext(r.Context())
	scope := orgScope{All: user.Admin, allowed: make(map[uuid.UUID]bool)}

	var orgs []store.Organization
	if user.Admin {
		list, err := h.orgs.List(r.Context(), pageLimit, 0)
		if err != nil {
			h.logError(r, "list organizations for settings", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return orgScope{}, false
		}
		orgs = list
	} else {
		for _, orgAccess := range access.Orgs {
			if orgAccess.Role != rbac.RoleOrgAdmin && orgAccess.Role != rbac.RoleOrgAuditor {
				continue
			}
			org, err := h.orgs.Get(r.Context(), orgAccess.OrgID)
			if err != nil {
				continue
			}
			orgs = append(orgs, org)
		}
		if len(orgs) == 0 {
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
			return orgScope{}, false
		}
	}

	scope.Organizations = make([]organizationView, 0, len(orgs))
	for _, org := range orgs {
		scope.allowed[org.ID] = true
		scope.Organizations = append(scope.Organizations, organizationView{
			ID:        org.ID,
			Name:      org.Name,
			Slug:      org.Slug,
			CreatedAt: org.CreatedAt.Time.UTC(),
		})
	}

	requested := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if requested == "" {
		requested = strings.TrimSpace(r.URL.Query().Get("org"))
	}
	selectedID := uuid.Nil
	if requested != "" {
		parsed, err := uuid.Parse(requested)
		if err != nil || !scope.allows(parsed) {
			h.renderError(w, r, http.StatusForbidden, "error.forbidden")
			return orgScope{}, false
		}
		selectedID = parsed
	} else if scope.allows(user.OrgID) {
		selectedID = user.OrgID
	} else if len(orgs) > 0 {
		selectedID = orgs[0].ID
	}
	for _, view := range scope.Organizations {
		if view.ID == selectedID {
			scope.Selected = view
		}
	}
	return scope, true
}

// requireOrgPermission проверяет право над организацией и рисует 403.
func (h *Handler) requireOrgPermission(w http.ResponseWriter, r *http.Request, orgID uuid.UUID, perm rbac.Permission) bool {
	user, ok := userFromContext(r.Context())
	if !ok {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return false
	}
	access, _ := auth.AccessFromContext(r.Context())
	principal := access.PrincipalForOrg(user.ID, orgID, user.Admin)
	if !rbac.Allowed(principal, perm, rbac.Resource{OrgID: orgID}) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return false
	}
	return true
}

// settingsGroupData — данные обзорных страниц организационных разделов и
// счётчики первого уровня. Нулевые значения означают недоступный сервис.
type settingsGroupData struct {
	Organizations []organizationView
	Selected      organizationView
	IssuersCount  int
	AccountsCount int
	DomainsCount  int
	ProbesCount   int
	ProbeErrors   int
	OpenAlerts    int
	MembersCount  int
	TokensCount   int
	// OIDCEnabled и LocalAdminEnabled нужны карточке «Доступы» на обзоре
	// пользователей и доступов.
	OIDCEnabled       bool
	LocalAdminEnabled bool
}

// settingsGroupCounts собирает счётчики в пределах видимых организаций.
func (h *Handler) settingsGroupCounts(ctx context.Context, user *User, access auth.Access, scope orgScope) settingsGroupData {
	data := settingsGroupData{Organizations: scope.Organizations, Selected: scope.Selected}
	for _, org := range scope.Organizations {
		principal := access.PrincipalForOrg(user.ID, org.ID, user.Admin)
		if h.certs != nil {
			if infos, err := h.certs.ListIssuerInfos(ctx, org.ID); err == nil {
				data.IssuersCount += len(infos)
			}
		}
		if h.dns != nil {
			if accounts, err := h.dns.List(ctx, org.ID); err == nil {
				data.AccountsCount += len(accounts)
			}
		}
		if h.domains != nil {
			if domains, err := h.domains.List(ctx, org.ID); err == nil {
				data.DomainsCount += len(domains)
			}
		}
		if h.members != nil {
			if members, err := h.members.ListOrg(ctx, principal, org.ID); err == nil {
				data.MembersCount += len(members)
			}
		}
		if h.tokens != nil {
			if tokens, err := h.tokens.List(ctx, principal, org.ID); err == nil {
				data.TokensCount += len(tokens)
			}
		}
	}

	if h.probes != nil {
		if probes, err := h.probes.ListAll(ctx, pageLimit); err == nil {
			for _, item := range probes {
				if !scope.allows(item.OrgID) {
					continue
				}
				data.ProbesCount++
				if (item.LastError != nil && *item.LastError != "") ||
					(item.Status != nil && *item.Status == "error") {
					data.ProbeErrors++
				}
			}
		}
	}
	if h.alerts != nil {
		if alerts, err := h.alerts.ListAll(ctx, "open", "", pageLimit); err == nil {
			for _, item := range alerts {
				if scope.allows(item.OrgID) {
					data.OpenAlerts++
				}
			}
		}
	}
	return data
}

// settingsPKIPage показывает обзор раздела PKI.
func (h *Handler) settingsPKIPage(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if scope.Selected.ID != uuid.Nil && !h.requireOrgPermission(w, r, scope.Selected.ID, rbac.PermOrgRead) {
		return
	}
	user, _ := userFromContext(r.Context())
	access, _ := auth.AccessFromContext(r.Context())
	data := h.settingsGroupCounts(r.Context(), user, access, scope)
	h.render(w, r, http.StatusOK, "settings_pki", data, "")
}

// settingsMonitoringPage показывает обзор мониторинга.
func (h *Handler) settingsMonitoringPage(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if scope.Selected.ID != uuid.Nil && !h.requireOrgPermission(w, r, scope.Selected.ID, rbac.PermOrgRead) {
		return
	}
	user, _ := userFromContext(r.Context())
	access, _ := auth.AccessFromContext(r.Context())
	data := h.settingsGroupCounts(r.Context(), user, access, scope)
	h.render(w, r, http.StatusOK, "settings_monitoring", data, "")
}

// settingsUsersPage показывает обзор участников и API-токенов.
func (h *Handler) settingsUsersPage(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	if scope.Selected.ID != uuid.Nil && !h.requireOrgPermission(w, r, scope.Selected.ID, rbac.PermOrgRead) {
		return
	}
	user, _ := userFromContext(r.Context())
	access, _ := auth.AccessFromContext(r.Context())
	data := h.settingsGroupCounts(r.Context(), user, access, scope)
	if h.settings != nil {
		if state, err := h.settings.State(r.Context()); err == nil {
			data.OIDCEnabled = state.Global.OIDCEnabled
			data.LocalAdminEnabled = state.Global.OIDCLocalAdminEnabled
		}
	}
	h.render(w, r, http.StatusOK, "settings_users", data, "")
}
