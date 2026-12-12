package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// DomainGroup — запись каталога доменных групп ADFS.
type DomainGroup struct {
	ID          uuid.UUID
	Name        string
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	UserCount   int64
}

// groupPlatformAdmin — единственная группа, дающая platform_admin.
const groupPlatformAdmin = "cms-platform-admin"

// OrgGrant — членство в организации, полученное из группы ADFS.
type OrgGrant struct {
	OrgID uuid.UUID
	Role  rbac.Role
}

// TeamGrant — членство в команде, полученное из группы ADFS.
type TeamGrant struct {
	TeamID uuid.UUID
	Role   rbac.Role
}

// DomainGroupBinding — грант локальной группы, связанной с доменной группой.
// Scope пустой означает, что связь есть, но у локальной группы нет грантов.
type DomainGroupBinding struct {
	DomainGroupName string
	LocalGroupID    uuid.UUID
	Scope           string
	OrgID           *uuid.UUID
	TeamID          *uuid.UUID
	Role            rbac.Role
}

// GroupRepository разрешает слаги и применяет членства из групп.
type GroupRepository interface {
	OrganizationBySlug(ctx context.Context, slug string) (store.Organization, error)
	TeamBySlug(ctx context.Context, orgID uuid.UUID, slug string) (store.Team, error)
	ApplyGroupGrants(ctx context.Context, userID uuid.UUID, orgGrants []OrgGrant, teamGrants []TeamGrant, platformAdmin bool) error
	UpsertDomainGroups(ctx context.Context, userID uuid.UUID, names []string) error
	DomainGroups(ctx context.Context) ([]DomainGroup, error)
	DomainGroupBindings(ctx context.Context, names []string) ([]DomainGroupBinding, error)
}

// GroupSyncService переводит группы ADFS в членства CMS при входе.
type GroupSyncService struct {
	repo   GroupRepository
	filter *GroupFilter
}

// NewGroupSyncService создаёт сервис синхронизации групп.
func NewGroupSyncService(repo GroupRepository) *GroupSyncService {
	return &GroupSyncService{repo: repo}
}

// SetGroupFilter задаёт фильтр групп ADFS до синхронизации.
func (s *GroupSyncService) SetGroupFilter(kind, value string) error {
	filter, err := NewGroupFilter(kind, value)
	if err != nil {
		return err
	}
	s.filter = filter
	return nil
}

// Sync применяет группы пользователя. Вызов равнозначен SyncPresent(..., true).
func (s *GroupSyncService) Sync(ctx context.Context, userID uuid.UUID, groups []string) error {
	return s.SyncPresent(ctx, userID, groups, true)
}

// SyncPresent применяет группы пользователя, только если claim групп присутствовал.
// При present=false каталог и членства не изменяются: ошибка настройки ADFS не
// должна снимать доступ. Неизвестные группы и слаги игнорируются, роли OIDC
// заменяются набором из групп. Ручные членства (source=manual) не затрагиваются.
func (s *GroupSyncService) SyncPresent(ctx context.Context, userID uuid.UUID, groups []string, present bool) error {
	if !present {
		return nil
	}
	if s == nil || s.repo == nil {
		return nil
	}
	groups = s.filter.Apply(groups)

	groups = normalizeGroupNames(groups)

	// Каталог обновляется только при наличии claim групп: OIDCService вызывает
	// SyncPresent лишь при GroupsPresent=true. Имена сохраняются как есть.
	if err := s.repo.UpsertDomainGroups(ctx, userID, groups); err != nil {
		return fmt.Errorf("upsert domain groups: %w", err)
	}

	bindings, err := s.repo.DomainGroupBindings(ctx, groups)
	if err != nil {
		return fmt.Errorf("load domain group bindings: %w", err)
	}

	orgRoles := make(map[uuid.UUID]rbac.Role)
	teamRoles := make(map[uuid.UUID]rbac.Role)
	platformAdmin := false

	// Явная связь имеет приоритет: для связанной доменной группы fallback не
	// применяется, даже если у локальной группы нет грантов.
	linked := make(map[string]struct{}, len(bindings))
	for _, binding := range bindings {
		linked[binding.DomainGroupName] = struct{}{}
		if binding.Scope == "" || !validBindingRole(binding.Scope, binding.Role) {
			continue
		}
		switch binding.Scope {
		case "platform":
			platformAdmin = true
		case "org":
			if binding.OrgID != nil {
				mergeRole(orgRoles, *binding.OrgID, binding.Role)
			}
		case "team":
			if binding.TeamID != nil {
				mergeRole(teamRoles, *binding.TeamID, binding.Role)
			}
		}
	}

	for _, raw := range groups {
		if _, ok := linked[raw]; ok {
			continue
		}
		grant, ok := parseGroup(raw)
		if !ok {
			continue
		}
		if grant.platform {
			platformAdmin = true
			continue
		}
		if grant.orgSlug != "" {
			org, err := s.repo.OrganizationBySlug(ctx, grant.orgSlug)
			if err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					continue
				}
				return fmt.Errorf("resolve organization %q: %w", grant.orgSlug, err)
			}
			mergeRole(orgRoles, org.ID, grant.orgRole)
			continue
		}
		if grant.teamTail != "" {
			team, role, ok, err := s.resolveTeam(ctx, grant.teamTail, grant.teamRole)
			if err != nil {
				return err
			}
			if ok {
				mergeRole(teamRoles, team, role)
			}
		}
	}

	orgGrants := make([]OrgGrant, 0, len(orgRoles))
	for orgID, role := range orgRoles {
		orgGrants = append(orgGrants, OrgGrant{OrgID: orgID, Role: role})
	}
	teamGrants := make([]TeamGrant, 0, len(teamRoles))
	for teamID, role := range teamRoles {
		teamGrants = append(teamGrants, TeamGrant{TeamID: teamID, Role: role})
	}
	return s.repo.ApplyGroupGrants(ctx, userID, orgGrants, teamGrants, platformAdmin)
}

// resolveTeam подбирает пару «организация/команда» по хвосту группы. Слаги
// могут содержать дефисы, поэтому перебираются все варианты разделения, пока
// пара не найдётся в БД.
func (s *GroupSyncService) resolveTeam(ctx context.Context, tail string, role rbac.Role) (uuid.UUID, rbac.Role, bool, error) {
	for i := 1; i < len(tail)-1; i++ {
		if tail[i] != '-' {
			continue
		}
		orgSlug, teamSlug := tail[:i], tail[i+1:]
		if orgSlug == "" || teamSlug == "" {
			continue
		}
		org, err := s.repo.OrganizationBySlug(ctx, orgSlug)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			return uuid.Nil, "", false, fmt.Errorf("resolve organization %q: %w", orgSlug, err)
		}
		team, err := s.repo.TeamBySlug(ctx, org.ID, teamSlug)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			return uuid.Nil, "", false, fmt.Errorf("resolve team %q/%q: %w", orgSlug, teamSlug, err)
		}
		return team.ID, role, true, nil
	}
	return uuid.Nil, "", false, nil
}

// groupGrant — разобранная группа до разрешения слагов.
type groupGrant struct {
	platform bool
	orgSlug  string
	orgRole  rbac.Role
	teamTail string
	teamRole rbac.Role
}

// parseGroup разбирает поддерживаемые шаблоны групп. Неизвестная группа
// возвращает ok=false и не влияет на роли.
func parseGroup(raw string) (groupGrant, bool) {
	group := strings.TrimSpace(raw)
	if group == groupPlatformAdmin {
		return groupGrant{platform: true}, true
	}
	if tail, ok := strings.CutPrefix(group, "cms-org-"); ok {
		for _, role := range []rbac.Role{rbac.RoleOrgAdmin, rbac.RoleOrgAuditor} {
			if slug, found := strings.CutSuffix(tail, "-"+string(role)); found && slug != "" {
				return groupGrant{orgSlug: slug, orgRole: role}, true
			}
		}
	}
	if tail, ok := strings.CutPrefix(group, "cms-team-"); ok {
		for _, role := range []rbac.Role{rbac.RoleTeamOwner, rbac.RoleIssuer, rbac.RoleReader, rbac.RoleDeployer} {
			if rest, found := strings.CutSuffix(tail, "-"+string(role)); found && rest != "" {
				return groupGrant{teamTail: rest, teamRole: role}, true
			}
		}
	}
	return groupGrant{}, false
}

// FallbackMatches сообщает, что имя группы соответствует старому шаблону cms-*.
func FallbackMatches(name string) bool {
	_, ok := parseGroup(name)
	return ok
}

// LooksLikeFallback сообщает, что имя начинается с cms-, даже если шаблон
// неверный. Используется для статуса «Игнорируется» в каталоге.
func LooksLikeFallback(name string) bool {
	return strings.HasPrefix(strings.TrimSpace(name), "cms-")
}

// normalizeGroupNames обрезает пробелы, отбрасывает пустые и дубли.
func normalizeGroupNames(groups []string) []string {
	seen := make(map[string]struct{}, len(groups))
	out := make([]string, 0, len(groups))
	for _, raw := range groups {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// validBindingRole проверяет, что роль соответствует области гранта.
func validBindingRole(scope string, role rbac.Role) bool {
	switch scope {
	case "platform":
		return role == rbac.RolePlatformAdmin
	case "org":
		return role == rbac.RoleOrgAdmin || role == rbac.RoleOrgAuditor
	case "team":
		switch role {
		case rbac.RoleTeamOwner, rbac.RoleIssuer, rbac.RoleReader, rbac.RoleDeployer:
			return true
		}
	}
	return false
}

// mergeRole сохраняет более привилегированную роль при конфликте групп.
func mergeRole(roles map[uuid.UUID]rbac.Role, id uuid.UUID, role rbac.Role) {
	if existing, ok := roles[id]; !ok || roleRank(role) > roleRank(existing) {
		roles[id] = role
	}
}

// roleRank задаёт порядок ролей при конфликте групп.
func roleRank(role rbac.Role) int {
	switch role {
	case rbac.RolePlatformAdmin:
		return 100
	case rbac.RoleOrgAdmin:
		return 40
	case rbac.RoleOrgAuditor:
		return 30
	case rbac.RoleTeamOwner:
		return 20
	case rbac.RoleIssuer:
		return 15
	case rbac.RoleReader:
		return 10
	case rbac.RoleDeployer:
		return 5
	default:
		return 0
	}
}
