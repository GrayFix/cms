package members

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// storeRepository — операции хранилища, необходимые сервису. Интерфейс
// объявлен здесь, чтобы сервис можно было тестировать без PostgreSQL.
type storeRepository interface {
	Organization(ctx context.Context, orgID uuid.UUID) (store.Organization, error)
	ListOrg(ctx context.Context, orgID uuid.UUID) ([]Member, error)
	GetOrg(ctx context.Context, orgID, userID uuid.UUID) (Member, error)
	UpsertOrg(ctx context.Context, orgID, userID uuid.UUID, role rbac.Role) error
	DeleteOrg(ctx context.Context, orgID, userID uuid.UUID) (Member, error)
	CountOrgAdmins(ctx context.Context, orgID uuid.UUID) (int64, error)
	GetUserByEmail(ctx context.Context, email string) (store.User, error)
	GetTeam(ctx context.Context, teamID uuid.UUID) (store.Team, error)
	ListTeam(ctx context.Context, teamID uuid.UUID) ([]Member, error)
	GetTeamMember(ctx context.Context, teamID, userID uuid.UUID) (Member, error)
	UpsertTeam(ctx context.Context, teamID, userID uuid.UUID, role rbac.Role) error
	DeleteTeam(ctx context.Context, teamID, userID uuid.UUID) (Member, error)
}

// Service управляет участниками и проверяет допустимость ролей.
type Service struct {
	repo storeRepository
}

// NewService создаёт сервис участников.
func NewService(repo *Repository) *Service {
	return &Service{repo: repo}
}

// ListOrg возвращает участников организации.
func (s *Service) ListOrg(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]Member, error) {
	if _, err := s.repo.Organization(ctx, orgID); err != nil {
		return nil, err
	}
	if err := authorize(actor, rbac.PermOrgRead, orgID, nil); err != nil {
		return nil, err
	}
	return s.repo.ListOrg(ctx, orgID)
}

// AddOrg добавляет участника по email или меняет его роль. Назначать и менять
// org_admin может только platform_admin; последнего org_admin удалить нельзя.
func (s *Service) AddOrg(ctx context.Context, actor rbac.Principal, orgID uuid.UUID, email string, role rbac.Role) (Change, error) {
	if err := authorize(actor, rbac.PermOrgManage, orgID, nil); err != nil {
		return Change{}, err
	}
	if !ValidOrgRole(role) {
		return Change{}, domain.Validation(domain.FieldError{
			Field: "role", Message: "role must be org_admin or org_auditor",
		})
	}
	if role == rbac.RoleOrgAdmin && !actor.IsPlatformAdmin() {
		return Change{}, domain.Forbidden("forbidden", "only platform admin can assign org_admin")
	}
	if _, err := s.repo.Organization(ctx, orgID); err != nil {
		return Change{}, err
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return Change{}, domain.Validation(domain.FieldError{
			Field: "email", Message: "email is required",
		})
	}

	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		return Change{}, err
	}

	if user.OidcSubject != nil && !actor.IsPlatformAdmin() {
		return Change{}, domain.Forbidden("oidc_manual_management",
			"only platform admin can change roles of an OIDC user")
	}

	change := Change{Created: true}
	existing, err := s.repo.GetOrg(ctx, orgID, user.ID)
	switch {
	case err == nil:
		change.Created = false
		change.PreviousRole = existing.Role
		if existing.Role == rbac.RoleOrgAdmin && !actor.IsPlatformAdmin() {
			return Change{}, domain.Forbidden("forbidden", "only platform admin can change org_admin")
		}
		if existing.Role == rbac.RoleOrgAdmin && role != rbac.RoleOrgAdmin {
			admins, countErr := s.repo.CountOrgAdmins(ctx, orgID)
			if countErr != nil {
				return Change{}, countErr
			}
			if admins <= 1 {
				return Change{}, domain.Conflict("last_org_admin",
					"cannot demote the last organization administrator")
			}
		}
		if existing.Role == role {
			change.Member = existing
			return change, nil
		}
	case errors.Is(err, domain.ErrNotFound):
		// Новый участник.
	default:
		return Change{}, err
	}

	if err := s.repo.UpsertOrg(ctx, orgID, user.ID, role); err != nil {
		return Change{}, err
	}
	change.Member = Member{
		UserID: user.ID, Email: user.Email, DisplayName: user.DisplayName,
		Role: role, Source: "manual", OIDCUser: user.OidcSubject != nil,
	}
	return change, nil
}

// RemoveOrg удаляет участника организации.
func (s *Service) RemoveOrg(ctx context.Context, actor rbac.Principal, orgID, userID uuid.UUID) (Member, error) {
	if err := authorize(actor, rbac.PermOrgManage, orgID, nil); err != nil {
		return Member{}, err
	}
	existing, err := s.repo.GetOrg(ctx, orgID, userID)
	if err != nil {
		return Member{}, err
	}
	if existing.Source == "oidc" {
		return Member{}, domain.Conflict("managed_by_group", "role is managed by an ADFS group")
	}
	if existing.OIDCUser && !actor.IsPlatformAdmin() {
		return Member{}, domain.Forbidden("oidc_manual_management",
			"only platform admin can change roles of an OIDC user")
	}
	if !actor.IsPlatformAdmin() && existing.Role == rbac.RoleOrgAdmin {
		return Member{}, domain.Forbidden("forbidden", "only platform admin can remove org_admin")
	}
	return s.repo.DeleteOrg(ctx, orgID, userID)
}

// ListTeam возвращает участников команды.
func (s *Service) ListTeam(ctx context.Context, actor rbac.Principal, teamID uuid.UUID) ([]Member, error) {
	team, err := s.repo.GetTeam(ctx, teamID)
	if err != nil {
		return nil, err
	}
	if err := authorize(actor, rbac.PermTeamRead, team.OrgID, &teamID); err != nil {
		return nil, err
	}
	return s.repo.ListTeam(ctx, teamID)
}

// AddTeam добавляет участника команды или меняет его роль.
func (s *Service) AddTeam(ctx context.Context, actor rbac.Principal, teamID uuid.UUID, email string, role rbac.Role) (Change, error) {
	team, err := s.repo.GetTeam(ctx, teamID)
	if err != nil {
		return Change{}, err
	}
	if err := authorize(actor, rbac.PermTeamManage, team.OrgID, &teamID); err != nil {
		return Change{}, err
	}
	if !ValidTeamRole(role) {
		return Change{}, domain.Validation(domain.FieldError{
			Field: "role", Message: "role must be team_owner, issuer, reader or deployer",
		})
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return Change{}, domain.Validation(domain.FieldError{
			Field: "email", Message: "email is required",
		})
	}

	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		return Change{}, err
	}
	if user.OidcSubject != nil && !actor.IsPlatformAdmin() {
		return Change{}, domain.Forbidden("oidc_manual_management",
			"only platform admin can change roles of an OIDC user")
	}

	change := Change{Created: true}
	existing, err := s.repo.GetTeamMember(ctx, teamID, user.ID)
	switch {
	case err == nil:
		change.Created = false
		change.PreviousRole = existing.Role
		if existing.Role == role {
			change.Member = existing
			return change, nil
		}
	case errors.Is(err, domain.ErrNotFound):
		// Новый участник.
	default:
		return Change{}, err
	}

	if err := s.repo.UpsertTeam(ctx, teamID, user.ID, role); err != nil {
		return Change{}, err
	}
	change.Member = Member{
		UserID: user.ID, Email: user.Email, DisplayName: user.DisplayName,
		Role: role, Source: "manual", OIDCUser: user.OidcSubject != nil,
	}
	return change, nil
}

// RemoveTeam удаляет участника команды.
func (s *Service) RemoveTeam(ctx context.Context, actor rbac.Principal, teamID, userID uuid.UUID) (Member, error) {
	team, err := s.repo.GetTeam(ctx, teamID)
	if err != nil {
		return Member{}, err
	}
	if err := authorize(actor, rbac.PermTeamManage, team.OrgID, &teamID); err != nil {
		return Member{}, err
	}
	existing, err := s.repo.GetTeamMember(ctx, teamID, userID)
	if err != nil {
		return Member{}, err
	}
	if existing.Source == "oidc" {
		return Member{}, domain.Conflict("managed_by_group", "role is managed by an ADFS group")
	}
	if existing.OIDCUser && !actor.IsPlatformAdmin() {
		return Member{}, domain.Forbidden("oidc_manual_management",
			"only platform admin can change roles of an OIDC user")
	}
	return s.repo.DeleteTeam(ctx, teamID, userID)
}

// TeamOrg возвращает организацию команды.
func (s *Service) TeamOrg(ctx context.Context, teamID uuid.UUID) (uuid.UUID, error) {
	team, err := s.repo.GetTeam(ctx, teamID)
	if err != nil {
		return uuid.Nil, err
	}
	return team.OrgID, nil
}

// ValidOrgRole проверяет роль уровня организации.
func ValidOrgRole(role rbac.Role) bool {
	return role == rbac.RoleOrgAdmin || role == rbac.RoleOrgAuditor
}

// ValidTeamRole проверяет роль уровня команды.
func ValidTeamRole(role rbac.Role) bool {
	switch role {
	case rbac.RoleTeamOwner, rbac.RoleIssuer, rbac.RoleReader, rbac.RoleDeployer:
		return true
	default:
		return false
	}
}

// authorize проверяет право actor над ресурсом.
func authorize(actor rbac.Principal, perm rbac.Permission, orgID uuid.UUID, teamID *uuid.UUID) error {
	if !rbac.Allowed(actor, perm, rbac.Resource{OrgID: orgID, TeamID: teamID}) {
		return domain.Forbidden("forbidden", "forbidden")
	}
	return nil
}
