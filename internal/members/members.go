// Package members управляет членством пользователей в организациях и командах
// и загружает роли для RBAC.
package members

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// Member — участник организации или команды.
type Member struct {
	UserID      uuid.UUID
	Email       string
	DisplayName string
	Role        rbac.Role
	Source      string
	OIDCUser    bool
}

// Change описывает результат добавления или смены роли.
type Change struct {
	Member       Member
	Created      bool
	PreviousRole rbac.Role
}

// RoleChanged сообщает, изменилась ли роль существующего участника.
func (c Change) RoleChanged() bool {
	return !c.Created && c.PreviousRole != "" && c.PreviousRole != c.Member.Role
}

// Repository — хранилище членств поверх sqlc.
type Repository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewRepository создаёт репозиторий членств.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool, queries: store.New(pool)}
}

// ListUserAccess загружает организации и команды пользователя одним запросом.
func (r *Repository) ListUserAccess(ctx context.Context, userID uuid.UUID) ([]auth.AccessRow, error) {
	rows, err := r.queries.ListUserAccess(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list user access: %w", err)
	}
	out := make([]auth.AccessRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, auth.AccessRow{
			OrgID:    row.OrgID,
			OrgRole:  row.OrgRole,
			TeamID:   row.TeamID,
			TeamRole: row.TeamRole,
		})
	}
	return out, nil
}

// GetUserByEmail возвращает пользователя по email.
func (r *Repository) GetUserByEmail(ctx context.Context, email string) (store.User, error) {
	user, err := r.queries.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.User{}, domain.NotFound("user_not_found", "user not found")
		}
		return store.User{}, fmt.Errorf("get user by email: %w", err)
	}
	return user, nil
}

// Organization возвращает организацию по идентификатору.
func (r *Repository) Organization(ctx context.Context, orgID uuid.UUID) (store.Organization, error) {
	org, err := r.queries.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return store.Organization{}, fmt.Errorf("get organization: %w", err)
	}
	return org, nil
}

// ListOrg возвращает участников организации.
func (r *Repository) ListOrg(ctx context.Context, orgID uuid.UUID) ([]Member, error) {
	rows, err := r.queries.ListOrganizationMembers(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list organization members: %w", err)
	}
	out := make([]Member, 0, len(rows))
	for _, row := range rows {
		out = append(out, Member{
			UserID:      row.UserID,
			Email:       row.Email,
			DisplayName: row.DisplayName,
			Role:        rbac.Role(row.Role),
			Source:      row.Source,
			OIDCUser:    row.OidcUser,
		})
	}
	return out, nil
}

// GetOrg возвращает участника организации.
func (r *Repository) GetOrg(ctx context.Context, orgID, userID uuid.UUID) (Member, error) {
	row, err := r.queries.GetOrganizationMember(ctx, store.GetOrganizationMemberParams{
		OrgID: orgID, UserID: userID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Member{}, domain.NotFound("member_not_found", "member not found")
		}
		return Member{}, fmt.Errorf("get organization member: %w", err)
	}
	return Member{
		UserID: row.UserID, Email: row.Email, DisplayName: row.DisplayName,
		Role: rbac.Role(row.Role), Source: row.Source, OIDCUser: row.OidcUser,
	}, nil
}

// CountOrgAdmins возвращает число администраторов организации.
func (r *Repository) CountOrgAdmins(ctx context.Context, orgID uuid.UUID) (int64, error) {
	count, err := r.queries.CountOrganizationAdmins(ctx, orgID)
	if err != nil {
		return 0, fmt.Errorf("count organization admins: %w", err)
	}
	return count, nil
}

// UpsertOrg добавляет участника или меняет его роль в организации.
func (r *Repository) UpsertOrg(ctx context.Context, orgID, userID uuid.UUID, role rbac.Role) error {
	if err := r.queries.UpsertOrganizationMember(ctx, store.UpsertOrganizationMemberParams{
		OrgID: orgID, UserID: userID, Role: string(role),
	}); err != nil {
		return fmt.Errorf("upsert organization member: %w", err)
	}
	return nil
}

// DeleteOrg удаляет участника организации. Удаление последнего org_admin
// запрещено; проверка и удаление выполняются в одной транзакции с блокировкой
// организации.
func (r *Repository) DeleteOrg(ctx context.Context, orgID, userID uuid.UUID) (Member, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Member{}, fmt.Errorf("begin delete organization member: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := store.New(tx)
	if _, err := q.LockOrganization(ctx, orgID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Member{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return Member{}, fmt.Errorf("lock organization: %w", err)
	}

	row, err := q.GetOrganizationMember(ctx, store.GetOrganizationMemberParams{OrgID: orgID, UserID: userID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Member{}, domain.NotFound("member_not_found", "member not found")
		}
		return Member{}, fmt.Errorf("get organization member: %w", err)
	}
	if row.Role == string(rbac.RoleOrgAdmin) {
		admins, err := q.CountOrganizationAdmins(ctx, orgID)
		if err != nil {
			return Member{}, fmt.Errorf("count organization admins: %w", err)
		}
		if admins <= 1 {
			return Member{}, domain.Conflict("last_org_admin", "cannot remove the last organization administrator")
		}
	}

	deleted, err := q.DeleteOrganizationMember(ctx, store.DeleteOrganizationMemberParams{
		OrgID: orgID, UserID: userID,
	})
	if err != nil {
		return Member{}, fmt.Errorf("delete organization member: %w", err)
	}
	if deleted == 0 {
		return Member{}, domain.NotFound("member_not_found", "member not found")
	}
	if err := tx.Commit(ctx); err != nil {
		return Member{}, fmt.Errorf("commit delete organization member: %w", err)
	}
	return Member{
		UserID: row.UserID, Email: row.Email, DisplayName: row.DisplayName,
		Role: rbac.Role(row.Role), Source: row.Source, OIDCUser: row.OidcUser,
	}, nil
}

// GetTeam возвращает команду по идентификатору.
func (r *Repository) GetTeam(ctx context.Context, teamID uuid.UUID) (store.Team, error) {
	team, err := r.queries.GetTeamByID(ctx, teamID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("get team: %w", err)
	}
	return team, nil
}

// ListTeam возвращает участников команды.
func (r *Repository) ListTeam(ctx context.Context, teamID uuid.UUID) ([]Member, error) {
	rows, err := r.queries.ListTeamMembers(ctx, teamID)
	if err != nil {
		return nil, fmt.Errorf("list team members: %w", err)
	}
	out := make([]Member, 0, len(rows))
	for _, row := range rows {
		out = append(out, Member{
			UserID:      row.UserID,
			Email:       row.Email,
			DisplayName: row.DisplayName,
			Role:        rbac.Role(row.Role),
			Source:      row.Source,
			OIDCUser:    row.OidcUser,
		})
	}
	return out, nil
}

// GetTeamMember возвращает участника команды.
func (r *Repository) GetTeamMember(ctx context.Context, teamID, userID uuid.UUID) (Member, error) {
	row, err := r.queries.GetTeamMember(ctx, store.GetTeamMemberParams{TeamID: teamID, UserID: userID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Member{}, domain.NotFound("member_not_found", "member not found")
		}
		return Member{}, fmt.Errorf("get team member: %w", err)
	}
	return Member{
		UserID: row.UserID, Email: row.Email, DisplayName: row.DisplayName,
		Role: rbac.Role(row.Role), Source: row.Source, OIDCUser: row.OidcUser,
	}, nil
}

// UpsertTeam добавляет участника или меняет его роль в команде.
func (r *Repository) UpsertTeam(ctx context.Context, teamID, userID uuid.UUID, role rbac.Role) error {
	if err := r.queries.UpsertTeamMember(ctx, store.UpsertTeamMemberParams{
		TeamID: teamID, UserID: userID, Role: string(role),
	}); err != nil {
		return fmt.Errorf("upsert team member: %w", err)
	}
	return nil
}

// DeleteTeam удаляет участника команды.
func (r *Repository) DeleteTeam(ctx context.Context, teamID, userID uuid.UUID) (Member, error) {
	member, err := r.GetTeamMember(ctx, teamID, userID)
	if err != nil {
		return Member{}, err
	}
	deleted, err := r.queries.DeleteTeamMember(ctx, store.DeleteTeamMemberParams{TeamID: teamID, UserID: userID})
	if err != nil {
		return Member{}, fmt.Errorf("delete team member: %w", err)
	}
	if deleted == 0 {
		return Member{}, domain.NotFound("member_not_found", "member not found")
	}
	return member, nil
}
