package auth

import (
	"context"
	"sort"

	"github.com/google/uuid"

	"cms/internal/rbac"
)

// AccessRow — одна строка членства пользователя: организация и, опционально,
// команда с ролью. Пустой OrgRole или TeamRole означает отсутствие членства
// соответствующего уровня.
type AccessRow struct {
	OrgID    uuid.UUID
	OrgRole  string
	TeamID   uuid.UUID
	TeamRole string
}

// TeamAccess — членство в команде и её роль.
type TeamAccess struct {
	TeamID uuid.UUID
	Role   rbac.Role
}

// OrgAccess — членство в организации и роли её команд.
type OrgAccess struct {
	OrgID uuid.UUID
	Role  rbac.Role
	Teams []TeamAccess
}

// Access — все членства пользователя, загруженные одним запросом.
type Access struct {
	Orgs []OrgAccess
}

// OrgIDs возвращает идентификаторы организаций пользователя.
func (a Access) OrgIDs() []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(a.Orgs))
	for _, org := range a.Orgs {
		ids = append(ids, org.OrgID)
	}
	return ids
}

// HasOrg сообщает, есть ли у пользователя членство в организации.
func (a Access) HasOrg(orgID uuid.UUID) bool {
	_, ok := a.org(orgID)
	return ok
}

// PrincipalForOrg собирает rbac.Principal для выбранной организации. Если
// организация не входит в членства, роли и команды остаются пустыми;
// platform_admin при этом сохраняет bypass.
func (a Access) PrincipalForOrg(userID, orgID uuid.UUID, platformAdmin bool) rbac.Principal {
	p := rbac.Principal{
		UserID:        userID,
		OrgID:         orgID,
		PlatformAdmin: platformAdmin,
	}
	org, ok := a.org(orgID)
	if !ok {
		return p
	}
	if org.Role != "" {
		p.Roles = append(p.Roles, org.Role)
	}
	if len(org.Teams) > 0 {
		p.TeamRoles = make(map[uuid.UUID][]rbac.Role, len(org.Teams))
		for _, team := range org.Teams {
			p.TeamIDs = append(p.TeamIDs, team.TeamID)
			p.TeamRoles[team.TeamID] = append(p.TeamRoles[team.TeamID], team.Role)
			p.Roles = append(p.Roles, team.Role)
		}
	}
	return p
}

// org ищет членство в организации.
func (a Access) org(orgID uuid.UUID) (OrgAccess, bool) {
	for _, org := range a.Orgs {
		if org.OrgID == orgID {
			return org, true
		}
	}
	return OrgAccess{}, false
}

// AccessRepository — источник членств пользователя.
type AccessRepository interface {
	ListUserAccess(ctx context.Context, userID uuid.UUID) ([]AccessRow, error)
}

// AccessService загружает членства пользователя и собирает rbac.Principal.
// Один вызов Load — один запрос к БД; результат кладётся в контекст запроса.
type AccessService struct {
	repo AccessRepository
}

// NewAccessService создаёт сервис загрузки ролей.
func NewAccessService(repo AccessRepository) *AccessService {
	return &AccessService{repo: repo}
}

// Load загружает все членства пользователя. Строки без организации
// игнорируются, роли команд группируются по организациям.
func (s *AccessService) Load(ctx context.Context, userID uuid.UUID) (Access, error) {
	rows, err := s.repo.ListUserAccess(ctx, userID)
	if err != nil {
		return Access{}, err
	}

	index := make(map[uuid.UUID]int, len(rows))
	access := Access{Orgs: make([]OrgAccess, 0, len(rows))}
	for _, row := range rows {
		if row.OrgID == uuid.Nil {
			continue
		}
		i, ok := index[row.OrgID]
		if !ok {
			i = len(access.Orgs)
			index[row.OrgID] = i
			access.Orgs = append(access.Orgs, OrgAccess{OrgID: row.OrgID})
		}
		if row.OrgRole != "" {
			access.Orgs[i].Role = rbac.Role(row.OrgRole)
		}
		if row.TeamRole != "" && row.TeamID != uuid.Nil {
			access.Orgs[i].Teams = append(access.Orgs[i].Teams, TeamAccess{
				TeamID: row.TeamID,
				Role:   rbac.Role(row.TeamRole),
			})
		}
	}

	// Детерминированный порядок нужен для выбора организации по умолчанию.
	sort.Slice(access.Orgs, func(i, j int) bool {
		return access.Orgs[i].OrgID.String() < access.Orgs[j].OrgID.String()
	})
	for i := range access.Orgs {
		sort.Slice(access.Orgs[i].Teams, func(j, k int) bool {
			return access.Orgs[i].Teams[j].TeamID.String() < access.Orgs[i].Teams[k].TeamID.String()
		})
	}
	return access, nil
}

// accessKey — ключ контекста для Access.
type accessKey struct{}

// WithAccess кладёт членства в контекст запроса.
func WithAccess(ctx context.Context, a Access) context.Context {
	return context.WithValue(ctx, accessKey{}, a.clone())
}

// AccessFromContext возвращает членства из контекста.
func AccessFromContext(ctx context.Context) (Access, bool) {
	a, ok := ctx.Value(accessKey{}).(Access)
	if !ok {
		return Access{}, false
	}
	return a.clone(), true
}

// clone копирует срезы членств.
func (a Access) clone() Access {
	orgs := make([]OrgAccess, len(a.Orgs))
	for i, org := range a.Orgs {
		orgs[i] = org
		orgs[i].Teams = append([]TeamAccess(nil), org.Teams...)
	}
	return Access{Orgs: orgs}
}
