// Package groups управляет локальными группами CMS, их грантами и связями
// с доменными группами ADFS.
package groups

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// Scope — область действия гранта.
type Scope string

// Области грантов.
const (
	ScopePlatform Scope = "platform"
	ScopeOrg      Scope = "org"
	ScopeTeam     Scope = "team"
)

// LocalGroup — локальная группа CMS.
type LocalGroup struct {
	ID               uuid.UUID
	OrgID            *uuid.UUID
	OrgName          string
	Name             string
	Description      string
	CreatedBy        *uuid.UUID
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Grants           []Grant
	Links            []DomainGroupLink
	UserCount        int64
	DomainGroupCount int64
}

// Grant — право, которое даёт локальная группа.
type Grant struct {
	ID           uuid.UUID
	LocalGroupID uuid.UUID
	Scope        Scope
	OrgID        *uuid.UUID
	TeamID       *uuid.UUID
	Role         rbac.Role
	CreatedAt    time.Time
	OrgName      string
	TeamName     string
}

// DomainGroup — доменная группа ADFS и её связи с локальными группами.
type DomainGroup struct {
	ID          uuid.UUID
	Name        string
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	UserCount   int64
	Links       []DomainGroupLink
}

// DomainGroupLink — связь доменной группы с локальной.
type DomainGroupLink struct {
	ID              uuid.UUID
	DomainGroupID   uuid.UUID
	DomainGroupName string
	LocalGroupID    uuid.UUID
	LocalGroupName  string
	LocalGroupOrgID *uuid.UUID
	CreatedBy       *uuid.UUID
	CreatedAt       time.Time
}

// CreateLocalGroupInput — параметры создания локальной группы.
type CreateLocalGroupInput struct {
	OrgID       *uuid.UUID
	Name        string
	Description string
}

// UpdateLocalGroupInput — параметры изменения локальной группы.
type UpdateLocalGroupInput struct {
	Name        string
	Description string
}

// GrantInput — параметры добавления гранта.
type GrantInput struct {
	Scope  Scope
	OrgID  *uuid.UUID
	TeamID *uuid.UUID
	Role   rbac.Role
}

// Repository — хранилище локальных групп. Интерфейс объявлен у потребителя.
type Repository interface {
	ListLocalGroups(ctx context.Context, orgID *uuid.UUID) ([]LocalGroup, error)
	GetLocalGroup(ctx context.Context, id uuid.UUID) (LocalGroup, error)
	CreateLocalGroup(ctx context.Context, params CreateLocalGroupParams) (LocalGroup, error)
	UpdateLocalGroup(ctx context.Context, params UpdateLocalGroupParams) (LocalGroup, error)
	DeleteLocalGroup(ctx context.Context, id uuid.UUID) error

	ListGrants(ctx context.Context, localGroupID uuid.UUID) ([]Grant, error)
	CreateGrant(ctx context.Context, params GrantParams) (Grant, error)
	DeleteGrant(ctx context.Context, localGroupID, grantID uuid.UUID) error

	GetDomainGroup(ctx context.Context, id uuid.UUID) (DomainGroup, error)
	ListDomainGroups(ctx context.Context) ([]DomainGroup, error)
	ListLinks(ctx context.Context) ([]DomainGroupLink, error)
	CreateLink(ctx context.Context, params LinkParams) (DomainGroupLink, error)
	DeleteLink(ctx context.Context, localGroupID, domainGroupID uuid.UUID) error

	Organization(ctx context.Context, id uuid.UUID) (store.Organization, error)
	Team(ctx context.Context, id uuid.UUID) (store.Team, error)
}

// CreateLocalGroupParams — проверенные параметры создания.
type CreateLocalGroupParams struct {
	OrgID       *uuid.UUID
	Name        string
	Description string
	CreatedBy   *uuid.UUID
}

// UpdateLocalGroupParams — параметры изменения.
type UpdateLocalGroupParams struct {
	ID          uuid.UUID
	Name        string
	Description string
}

// GrantParams — проверенные параметры гранта.
type GrantParams struct {
	LocalGroupID uuid.UUID
	Scope        Scope
	OrgID        *uuid.UUID
	TeamID       *uuid.UUID
	Role         rbac.Role
}

// LinkParams — параметры связи.
type LinkParams struct {
	DomainGroupID uuid.UUID
	LocalGroupID  uuid.UUID
	CreatedBy     *uuid.UUID
}

// Service реализует CRUD локальных групп, грантов и связей с проверкой RBAC.
type Service struct {
	repo Repository
}

// NewService создаёт сервис групп.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// ListLocalGroups возвращает локальные группы, доступные администратору.
func (s *Service) ListLocalGroups(ctx context.Context, actor rbac.Principal, orgID *uuid.UUID) ([]LocalGroup, error) {
	scope, err := listScope(actor, orgID)
	if err != nil {
		return nil, err
	}
	groups, err := s.repo.ListLocalGroups(ctx, scope)
	if err != nil {
		return nil, err
	}
	links, err := s.repo.ListLinks(ctx)
	if err != nil {
		return nil, err
	}
	for i := range groups {
		grants, grantErr := s.repo.ListGrants(ctx, groups[i].ID)
		if grantErr != nil {
			return nil, grantErr
		}
		groups[i].Grants = grants
		groups[i].Links = linksForGroup(links, groups[i].ID)
	}
	return groups, nil
}

// GetLocalGroup возвращает одну локальную группу.
func (s *Service) GetLocalGroup(ctx context.Context, actor rbac.Principal, id uuid.UUID) (LocalGroup, error) {
	group, err := s.repo.GetLocalGroup(ctx, id)
	if err != nil {
		return LocalGroup{}, err
	}
	if err := authorizeGroup(actor, group); err != nil {
		return LocalGroup{}, err
	}
	grants, err := s.repo.ListGrants(ctx, id)
	if err != nil {
		return LocalGroup{}, err
	}
	links, err := s.repo.ListLinks(ctx)
	if err != nil {
		return LocalGroup{}, err
	}
	group.Grants = grants
	group.Links = linksForGroup(links, id)
	return group, nil
}

// CreateLocalGroup создаёт локальную (платформенную или организационную) группу.
func (s *Service) CreateLocalGroup(ctx context.Context, actor rbac.Principal, input CreateLocalGroupInput) (LocalGroup, error) {
	name, description, err := validateLocalGroup(input.Name, input.Description)
	if err != nil {
		return LocalGroup{}, err
	}
	if input.OrgID == nil {
		if !actor.IsPlatformAdmin() {
			return LocalGroup{}, domain.Forbidden("forbidden", "only platform admin can create platform groups")
		}
	} else {
		if err := requireOrgManage(actor, *input.OrgID); err != nil {
			return LocalGroup{}, err
		}
		if _, err := s.repo.Organization(ctx, *input.OrgID); err != nil {
			return LocalGroup{}, err
		}
	}
	createdBy := actor.UserID
	var createdByPtr *uuid.UUID
	if createdBy != uuid.Nil {
		createdByPtr = &createdBy
	}
	created, err := s.repo.CreateLocalGroup(ctx, CreateLocalGroupParams{
		OrgID:       input.OrgID,
		Name:        name,
		Description: description,
		CreatedBy:   createdByPtr,
	})
	if err != nil {
		return LocalGroup{}, err
	}
	if input.OrgID == nil {
		if _, err := s.repo.CreateGrant(ctx, GrantParams{
			LocalGroupID: created.ID,
			Scope:        ScopePlatform,
			Role:         rbac.RolePlatformAdmin,
		}); err != nil {
			if deleteErr := s.repo.DeleteLocalGroup(ctx, created.ID); deleteErr != nil {
				return LocalGroup{}, fmt.Errorf("create platform grant: %w; rollback group: %v", err, deleteErr)
			}
			return LocalGroup{}, fmt.Errorf("create platform grant: %w", err)
		}
	}
	return s.GetLocalGroup(ctx, actor, created.ID)
}

// UpdateLocalGroup меняет название и описание группы.
func (s *Service) UpdateLocalGroup(ctx context.Context, actor rbac.Principal, id uuid.UUID, input UpdateLocalGroupInput) (LocalGroup, error) {
	group, err := s.repo.GetLocalGroup(ctx, id)
	if err != nil {
		return LocalGroup{}, err
	}
	if err := authorizeGroup(actor, group); err != nil {
		return LocalGroup{}, err
	}
	name, description, err := validateLocalGroup(input.Name, input.Description)
	if err != nil {
		return LocalGroup{}, err
	}
	if _, err := s.repo.UpdateLocalGroup(ctx, UpdateLocalGroupParams{ID: id, Name: name, Description: description}); err != nil {
		return LocalGroup{}, err
	}
	return s.GetLocalGroup(ctx, actor, id)
}

// DeleteLocalGroup удаляет группу; гранты и связи удаляются каскадно.
func (s *Service) DeleteLocalGroup(ctx context.Context, actor rbac.Principal, id uuid.UUID) error {
	group, err := s.repo.GetLocalGroup(ctx, id)
	if err != nil {
		return err
	}
	if err := authorizeGroup(actor, group); err != nil {
		return err
	}
	return s.repo.DeleteLocalGroup(ctx, id)
}

// AddGrant добавляет грант локальной группе.
func (s *Service) AddGrant(ctx context.Context, actor rbac.Principal, localGroupID uuid.UUID, input GrantInput) (Grant, error) {
	group, err := s.repo.GetLocalGroup(ctx, localGroupID)
	if err != nil {
		return Grant{}, err
	}
	if err := authorizeGroup(actor, group); err != nil {
		return Grant{}, err
	}
	if group.OrgID == nil {
		return Grant{}, domain.Conflict("platform_group_role_fixed", "platform group always has platform_admin")
	}
	params, err := s.grantParams(ctx, actor, group, input)
	if err != nil {
		return Grant{}, err
	}
	grants, err := s.repo.ListGrants(ctx, localGroupID)
	if err != nil {
		return Grant{}, err
	}
	for _, existing := range grants {
		if grantMatches(existing, params) {
			return Grant{}, domain.Conflict("grant_exists", "grant already exists")
		}
	}
	return s.repo.CreateGrant(ctx, params)
}

// DeleteGrant удаляет грант локальной группы.
func (s *Service) DeleteGrant(ctx context.Context, actor rbac.Principal, localGroupID, grantID uuid.UUID) error {
	group, err := s.repo.GetLocalGroup(ctx, localGroupID)
	if err != nil {
		return err
	}
	if err := authorizeGroup(actor, group); err != nil {
		return err
	}
	if group.OrgID == nil {
		return domain.Conflict("platform_group_role_fixed", "platform group always has platform_admin")
	}
	return s.repo.DeleteGrant(ctx, localGroupID, grantID)
}

// LinkDomainGroup связывает доменную группу с локальной.
func (s *Service) LinkDomainGroup(ctx context.Context, actor rbac.Principal, localGroupID, domainGroupID uuid.UUID) (DomainGroupLink, error) {
	group, err := s.repo.GetLocalGroup(ctx, localGroupID)
	if err != nil {
		return DomainGroupLink{}, err
	}
	if err := authorizeGroup(actor, group); err != nil {
		return DomainGroupLink{}, err
	}
	domainGroup, err := s.repo.GetDomainGroup(ctx, domainGroupID)
	if err != nil {
		return DomainGroupLink{}, err
	}
	createdBy := actor.UserID
	var createdByPtr *uuid.UUID
	if createdBy != uuid.Nil {
		createdByPtr = &createdBy
	}
	link, err := s.repo.CreateLink(ctx, LinkParams{
		DomainGroupID: domainGroupID,
		LocalGroupID:  localGroupID,
		CreatedBy:     createdByPtr,
	})
	if err != nil {
		return DomainGroupLink{}, err
	}
	link.DomainGroupName = domainGroup.Name
	link.LocalGroupName = group.Name
	link.LocalGroupOrgID = group.OrgID
	return link, nil
}

// UnlinkDomainGroup удаляет связь доменной группы с локальной.
func (s *Service) UnlinkDomainGroup(ctx context.Context, actor rbac.Principal, localGroupID, domainGroupID uuid.UUID) error {
	group, err := s.repo.GetLocalGroup(ctx, localGroupID)
	if err != nil {
		return err
	}
	if err := authorizeGroup(actor, group); err != nil {
		return err
	}
	return s.repo.DeleteLink(ctx, localGroupID, domainGroupID)
}

// ListDomainGroups возвращает каталог доменных групп с доступными связями.
func (s *Service) ListDomainGroups(ctx context.Context, actor rbac.Principal) ([]DomainGroup, error) {
	if !actor.IsPlatformAdmin() {
		if actor.OrgID == uuid.Nil {
			return nil, domain.Forbidden("forbidden", "organization is required")
		}
		if err := requireOrgManage(actor, actor.OrgID); err != nil {
			return nil, err
		}
	}
	groups, err := s.repo.ListDomainGroups(ctx)
	if err != nil {
		return nil, err
	}
	links, err := s.repo.ListLinks(ctx)
	if err != nil {
		return nil, err
	}
	for i := range groups {
		for _, link := range links {
			if link.DomainGroupID != groups[i].ID {
				continue
			}
			if !actor.IsPlatformAdmin() && (link.LocalGroupOrgID == nil || *link.LocalGroupOrgID != actor.OrgID) {
				continue
			}
			groups[i].Links = append(groups[i].Links, link)
		}
	}
	return groups, nil
}

// grantParams проверяет грант и приводит его к параметрам хранилища.
func (s *Service) grantParams(ctx context.Context, actor rbac.Principal, group LocalGroup, input GrantInput) (GrantParams, error) {
	params := GrantParams{
		LocalGroupID: group.ID,
		Scope:        input.Scope,
		Role:         input.Role,
	}
	if group.OrgID == nil {
		if input.Scope != ScopePlatform || input.Role != rbac.RolePlatformAdmin {
			return GrantParams{}, domain.Validation(domain.FieldError{Field: "role", Message: "platform group accepts only platform_admin"})
		}
		if input.OrgID != nil || input.TeamID != nil {
			return GrantParams{}, domain.Validation(domain.FieldError{Field: "scope", Message: "platform grant has no organization or team"})
		}
		return params, nil
	}

	orgID := *group.OrgID
	if input.OrgID != nil && *input.OrgID != orgID {
		return GrantParams{}, domain.Validation(domain.FieldError{Field: "org_id", Message: "grant organization must match the local group"})
	}
	params.OrgID = &orgID
	switch input.Scope {
	case ScopeOrg:
		if input.TeamID != nil {
			return GrantParams{}, domain.Validation(domain.FieldError{Field: "team_id", Message: "organization grant has no team"})
		}
		if !validOrgRole(input.Role) {
			return GrantParams{}, domain.Validation(domain.FieldError{Field: "role", Message: "role must be org_admin or org_auditor"})
		}
	case ScopeTeam:
		if input.TeamID == nil {
			return GrantParams{}, domain.Validation(domain.FieldError{Field: "team_id", Message: "team is required"})
		}
		team, err := s.repo.Team(ctx, *input.TeamID)
		if err != nil {
			return GrantParams{}, err
		}
		if team.OrgID != orgID {
			return GrantParams{}, domain.Validation(domain.FieldError{Field: "team_id", Message: "team must belong to the local group organization"})
		}
		if !validTeamRole(input.Role) {
			return GrantParams{}, domain.Validation(domain.FieldError{Field: "role", Message: "invalid team role"})
		}
		if !rbac.Allowed(actor, rbac.PermTeamManage, rbac.Resource{OrgID: orgID, TeamID: input.TeamID}) {
			return GrantParams{}, domain.Forbidden("forbidden", "forbidden")
		}
		params.TeamID = input.TeamID
	default:
		return GrantParams{}, domain.Validation(domain.FieldError{Field: "scope", Message: "scope must be org or team"})
	}
	return params, nil
}

// listScope вычисляет фильтр организаций и проверяет права на список.
func listScope(actor rbac.Principal, requested *uuid.UUID) (*uuid.UUID, error) {
	if actor.IsPlatformAdmin() {
		return requested, nil
	}
	if actor.OrgID == uuid.Nil {
		return nil, domain.Forbidden("forbidden", "organization is required")
	}
	if requested != nil && *requested != actor.OrgID {
		return nil, domain.Forbidden("forbidden", "foreign organization")
	}
	if err := requireOrgManage(actor, actor.OrgID); err != nil {
		return nil, err
	}
	orgID := actor.OrgID
	return &orgID, nil
}

// authorizeGroup проверяет доступ к конкретной локальной группе.
func authorizeGroup(actor rbac.Principal, group LocalGroup) error {
	if group.OrgID == nil {
		if !actor.IsPlatformAdmin() {
			return domain.Forbidden("forbidden", "platform group is available only to platform admin")
		}
		return nil
	}
	return requireOrgManage(actor, *group.OrgID)
}

// requireOrgManage требует право управления организацией.
func requireOrgManage(actor rbac.Principal, orgID uuid.UUID) error {
	if !rbac.Allowed(actor, rbac.PermOrgManage, rbac.Resource{OrgID: orgID}) {
		return domain.Forbidden("forbidden", "forbidden")
	}
	return nil
}

// validateLocalGroup проверяет и нормализует название и описание.
func validateLocalGroup(name, description string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", domain.Validation(domain.FieldError{Field: "name", Message: "name is required"})
	}
	if len([]rune(name)) > 200 {
		return "", "", domain.Validation(domain.FieldError{Field: "name", Message: "name is too long"})
	}
	description = strings.TrimSpace(description)
	if len([]rune(description)) > 2000 {
		return "", "", domain.Validation(domain.FieldError{Field: "description", Message: "description is too long"})
	}
	return name, description, nil
}

// linksForGroup выбирает связи указанной локальной группы.
func linksForGroup(links []DomainGroupLink, localGroupID uuid.UUID) []DomainGroupLink {
	out := make([]DomainGroupLink, 0)
	for _, link := range links {
		if link.LocalGroupID == localGroupID {
			out = append(out, link)
		}
	}
	return out
}

// grantMatches сравнивает существующий грант с параметрами нового.
func grantMatches(grant Grant, params GrantParams) bool {
	return grant.Scope == params.Scope &&
		uuidPtrEqual(grant.OrgID, params.OrgID) &&
		uuidPtrEqual(grant.TeamID, params.TeamID) &&
		grant.Role == params.Role
}

// uuidPtrEqual сравнивает два необязательных UUID.
func uuidPtrEqual(a, b *uuid.UUID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// validOrgRole сообщает, допустима ли роль организационного гранта.
func validOrgRole(role rbac.Role) bool {
	return role == rbac.RoleOrgAdmin || role == rbac.RoleOrgAuditor
}

// validTeamRole сообщает, допустима ли роль командного гранта.
func validTeamRole(role rbac.Role) bool {
	switch role {
	case rbac.RoleTeamOwner, rbac.RoleIssuer, rbac.RoleReader, rbac.RoleDeployer:
		return true
	default:
		return false
	}
}
