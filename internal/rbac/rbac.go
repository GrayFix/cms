// Package rbac задаёт матрицу ролей и прав CMS и единую точку проверки —
// Allowed. Пакет не знает про HTTP, БД и сессии: вызывающий код собирает
// Principal из UI-сессии или PAT и спрашивает, можно ли выполнить Permission
// над Resource.
package rbac

import (
	"slices"

	"github.com/google/uuid"
)

// Role — роль субъекта. Роль platform_admin действует вне организаций,
// остальные роли привязаны к организации или команде.
type Role string

// Роли CMS.
const (
	RolePlatformAdmin Role = "platform_admin"
	RoleOrgAdmin      Role = "org_admin"
	RoleOrgAuditor    Role = "org_auditor"
	RoleTeamOwner     Role = "team_owner"
	RoleIssuer        Role = "issuer"
	RoleReader        Role = "reader"
	RoleDeployer      Role = "deployer"
)

// Permission — атомарное право. Права проверяются на сервере; неизвестное
// право всегда запрещено.
type Permission string

// Права CMS.
const (
	PermPlatformManage   Permission = "platform.manage"
	PermOrgRead          Permission = "org.read"
	PermOrgManage        Permission = "org.manage"
	PermTeamRead         Permission = "team.read"
	PermTeamManage       Permission = "team.manage"
	PermDomainRead       Permission = "domain.read"
	PermDomainManage     Permission = "domain.manage"
	PermCertRead         Permission = "cert.read"
	PermCertIssue        Permission = "cert.issue"
	PermCertDownload     Permission = "cert.download"
	PermCertRevoke       Permission = "cert.revoke"
	PermDeployRead       Permission = "deploy.read"
	PermDeployRun        Permission = "deploy.run"
	PermTokenManage      Permission = "token.manage"
	PermAuditRead        Permission = "audit.read"
	PermIssuerManage     Permission = "issuer.manage"
	PermDNSAccountManage Permission = "dns_account.manage"
)

// Principal — субъект проверки. Для UI-сессии заполняются Roles и TeamIDs,
// для PAT — Scopes и, если токен выдан на команду, TeamIDs. OrgID — домашняя
// организация субъекта; PlatformAdmin обходит проверку членства.
//
// TeamRoles уточняет роли команд, когда в разных командах они разные. Если
// карта задана, командные права проверяются только по ней; плоские Roles
// используются как fallback для простых Principal (PAT и тесты).
type Principal struct {
	UserID        uuid.UUID
	OrgID         uuid.UUID
	TeamIDs       []uuid.UUID
	TeamRoles     map[uuid.UUID][]Role
	PlatformAdmin bool
	Roles         []Role
	Scopes        []string
}

// Resource — объект, над которым выполняется операция. OrgID обязателен;
// TeamID задаётся для командных сущностей (сертификат, деплоймент).
type Resource struct {
	OrgID  uuid.UUID
	TeamID *uuid.UUID
}

// IsPlatformAdmin сообщает, действует ли principal как администратор
// платформы — по флагу или по роли platform_admin.
func (p Principal) IsPlatformAdmin() bool {
	return p.PlatformAdmin || slices.Contains(p.Roles, RolePlatformAdmin)
}

// Clone возвращает глубокую копию principal: срезы и карта ролей команд не
// разделяются с исходным значением.
func (p Principal) Clone() Principal {
	p.TeamIDs = slices.Clone(p.TeamIDs)
	p.Roles = slices.Clone(p.Roles)
	p.Scopes = slices.Clone(p.Scopes)
	if p.TeamRoles != nil {
		teamRoles := make(map[uuid.UUID][]Role, len(p.TeamRoles))
		for teamID, roles := range p.TeamRoles {
			teamRoles[teamID] = slices.Clone(roles)
		}
		p.TeamRoles = teamRoles
	}
	return p
}

var (
	// orgPermissions — все права уровня организации. Их получает org_admin и
	// PAT со scope admin. platform.manage сюда не входит.
	orgPermissions = []Permission{
		PermOrgRead, PermOrgManage,
		PermTeamRead, PermTeamManage,
		PermDomainRead, PermDomainManage,
		PermCertRead, PermCertIssue, PermCertDownload, PermCertRevoke,
		PermDeployRead, PermDeployRun,
		PermTokenManage, PermAuditRead, PermIssuerManage, PermDNSAccountManage,
	}

	// allPermissions — все известные права, включая платформенное.
	allPermissions = append([]Permission{PermPlatformManage}, orgPermissions...)

	// rolePermissions — матрица «роль → права». Командные роли проверяются
	// только для команд из Principal.TeamIDs.
	rolePermissions = map[Role]map[Permission]struct{}{
		RolePlatformAdmin: permissionSet(allPermissions...),
		RoleOrgAdmin:      permissionSet(orgPermissions...),
		RoleOrgAuditor: permissionSet(
			PermOrgRead, PermTeamRead, PermDomainRead,
			PermCertRead, PermDeployRead, PermAuditRead,
		),
		RoleTeamOwner: permissionSet(
			PermTeamRead, PermTeamManage, PermDomainRead,
			PermCertRead, PermCertIssue, PermCertDownload, PermCertRevoke,
			PermDeployRead, PermDeployRun,
		),
		RoleIssuer: permissionSet(
			PermCertRead, PermCertIssue, PermCertDownload, PermCertRevoke,
			PermDomainRead,
		),
		RoleReader:   permissionSet(PermCertRead, PermDomainRead, PermDeployRead),
		RoleDeployer: permissionSet(PermCertRead, PermDeployRead, PermDeployRun),
	}

	// knownPermissions — множество известных прав для быстрой проверки.
	knownPermissions = permissionSet(allPermissions...)

	// scopePermissions — права, которые даёт каждый scope PAT. admin даёт все
	// права организации, но не platform.manage.
	scopePermissions = map[string][]Permission{
		"cert:read":     {PermCertRead},
		"cert:issue":    {PermCertIssue},
		"cert:download": {PermCertDownload},
		"deploy:run":    {PermDeployRun},
		"admin":         orgPermissions,
	}
)

// PermissionsFor возвращает эффективные права набора ролей. Неизвестные роли
// пропускаются; результат всегда не nil.
func PermissionsFor(roles []Role) map[Permission]bool {
	permissions := make(map[Permission]bool)
	for _, role := range roles {
		for perm := range rolePermissions[role] {
			permissions[perm] = true
		}
	}
	return permissions
}

// Allowed сообщает, разрешено ли principal выполнить perm над ресурсом r.
//
// Право должно быть известно, а ресурс — иметь непустой org_id: даже
// platform_admin не действует без контекста организации. Platform_admin
// обходит матрицу ролей и изоляцию организаций. Остальные субъекты действуют
// только в своей организации. Роли организации (org_admin, org_auditor)
// покрывают все её команды; роли команды — только команды из TeamIDs. PAT
// (Roles пуст) получает права из Scopes, а выданный на команду токен не
// действует на чужие командные ресурсы. Неизвестная роль или право — deny.
func Allowed(p Principal, perm Permission, r Resource) bool {
	if _, ok := knownPermissions[perm]; !ok {
		return false
	}
	if r.OrgID == uuid.Nil || (r.TeamID != nil && *r.TeamID == uuid.Nil) {
		return false
	}

	if p.IsPlatformAdmin() {
		return true
	}
	if p.OrgID == uuid.Nil || p.OrgID != r.OrgID {
		return false
	}

	if orgRoleAllows(p.Roles, perm) {
		return true
	}
	if r.TeamID != nil && teamRoleAllows(p, perm, *r.TeamID) {
		return true
	}
	return scopeAllows(p.Scopes, p.TeamIDs, perm, r.TeamID)
}

// AllowedOrg сообщает, есть ли у principal право perm хотя бы в одной команде
// организации orgID. Это грубая проверка для маршрутов без team_id: конкретная
// команда ресурса проверяется в сервисе или обработчике.
func AllowedOrg(p Principal, perm Permission, orgID uuid.UUID) bool {
	if _, ok := knownPermissions[perm]; !ok {
		return false
	}
	if orgID == uuid.Nil {
		return false
	}
	if p.IsPlatformAdmin() {
		return true
	}
	if p.OrgID == uuid.Nil || p.OrgID != orgID {
		return false
	}
	if orgRoleAllows(p.Roles, perm) {
		return true
	}
	if p.TeamRoles != nil {
		for teamID := range p.TeamRoles {
			if Allowed(p, perm, Resource{OrgID: orgID, TeamID: &teamID}) {
				return true
			}
		}
		return false
	}
	for _, teamID := range p.TeamIDs {
		if Allowed(p, perm, Resource{OrgID: orgID, TeamID: &teamID}) {
			return true
		}
	}
	return scopeAllows(p.Scopes, p.TeamIDs, perm, nil)
}

// orgRoleAllows проверяет права ролей уровня организации. Такие роли
// действуют во всех командах организации, поэтому TeamID не проверяется.
func orgRoleAllows(roles []Role, perm Permission) bool {
	for _, role := range roles {
		if role != RoleOrgAdmin && role != RoleOrgAuditor {
			continue
		}
		if _, ok := rolePermissions[role][perm]; ok {
			return true
		}
	}
	return false
}

// teamRoleAllows проверяет права командной роли с учётом членства в команде.
// Если Principal.TeamRoles задан, роли берутся только для этой команды — это
// исключает повышение прав между командами с разными ролями.
func teamRoleAllows(p Principal, perm Permission, teamID uuid.UUID) bool {
	if !slices.Contains(p.TeamIDs, teamID) {
		return false
	}
	roles := p.Roles
	if p.TeamRoles != nil {
		roles = p.TeamRoles[teamID]
	}
	for _, role := range roles {
		switch role {
		case RoleTeamOwner, RoleIssuer, RoleReader, RoleDeployer:
			if _, ok := rolePermissions[role][perm]; ok {
				return true
			}
		}
	}
	return false
}

// scopeAllows проверяет права PAT. Токен, выданный на команду, не действует на
// чужие командные ресурсы; ресурсы уровня организации остаются в границах
// org_id.
func scopeAllows(scopes []string, teamIDs []uuid.UUID, perm Permission, teamID *uuid.UUID) bool {
	granted := false
	for _, scope := range scopes {
		if slices.Contains(scopePermissions[scope], perm) {
			granted = true
			break
		}
	}
	if !granted {
		return false
	}
	if teamID != nil && len(teamIDs) > 0 && !slices.Contains(teamIDs, *teamID) {
		return false
	}
	return true
}

// permissionSet строит множество прав.
func permissionSet(perms ...Permission) map[Permission]struct{} {
	set := make(map[Permission]struct{}, len(perms))
	for _, perm := range perms {
		set[perm] = struct{}{}
	}
	return set
}
