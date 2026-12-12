package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// GroupRepository разрешает слаги групп ADFS и применяет членства.
type GroupRepository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewGroupRepository создаёт репозиторий групповых членств.
func NewGroupRepository(pool *pgxpool.Pool) *GroupRepository {
	return &GroupRepository{pool: pool, queries: store.New(pool)}
}

// OrganizationBySlug возвращает организацию по slug.
func (r *GroupRepository) OrganizationBySlug(ctx context.Context, slug string) (store.Organization, error) {
	org, err := r.queries.GetOrganizationBySlug(ctx, slug)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return store.Organization{}, fmt.Errorf("get organization by slug: %w", err)
	}
	return org, nil
}

// TeamBySlug возвращает команду организации по slug.
func (r *GroupRepository) TeamBySlug(ctx context.Context, orgID uuid.UUID, slug string) (store.Team, error) {
	team, err := r.queries.GetTeamByOrgAndSlug(ctx, store.GetTeamByOrgAndSlugParams{OrgID: orgID, Slug: slug})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("get team by slug: %w", err)
	}
	return team, nil
}

// UpsertDomainGroups сохраняет все доменные группы пользователя в каталоге.
// Имена не разбираются: формат ADFS произвольный. Пустые имена отбрасываются.
func (r *GroupRepository) UpsertDomainGroups(ctx context.Context, userID uuid.UUID, names []string) error {
	names = normalizeDomainGroupNames(names)
	if len(names) == 0 {
		return nil
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin domain groups upsert: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := r.queries.WithTx(tx)

	if err := queries.UpsertDomainGroups(ctx, names); err != nil {
		return fmt.Errorf("upsert domain groups: %w", err)
	}
	if err := queries.UpsertUserDomainGroups(ctx, store.UpsertUserDomainGroupsParams{
		UserID: userID,
		Names:  names,
	}); err != nil {
		return fmt.Errorf("upsert user domain groups: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit domain groups upsert: %w", err)
	}
	return nil
}

// DomainGroups возвращает каталог доменных групп с числом пользователей.
func (r *GroupRepository) DomainGroups(ctx context.Context) ([]auth.DomainGroup, error) {
	rows, err := r.queries.ListDomainGroups(ctx)
	if err != nil {
		return nil, fmt.Errorf("list domain groups: %w", err)
	}
	groups := make([]auth.DomainGroup, 0, len(rows))
	for _, row := range rows {
		groups = append(groups, auth.DomainGroup{
			ID:          row.ID,
			Name:        row.Name,
			FirstSeenAt: row.FirstSeenAt.Time.UTC(),
			LastSeenAt:  row.LastSeenAt.Time.UTC(),
			UserCount:   row.UserCount,
		})
	}
	return groups, nil
}

// normalizeDomainGroupNames обрезает пробелы, отбрасывает пустые и дубли.
func normalizeDomainGroupNames(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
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

// optionalUUIDValue конвертирует nullable UUID в указатель.
func optionalUUIDValue(id pgtype.UUID) *uuid.UUID {
	if !id.Valid {
		return nil
	}
	value := uuid.UUID(id.Bytes)
	return &value
}

// DomainGroupBindings возвращает гранты локальных групп, связанных с
// указанными доменными группами. Связь без грантов даёт строку с пустым Scope.
func (r *GroupRepository) DomainGroupBindings(ctx context.Context, names []string) ([]auth.DomainGroupBinding, error) {
	names = normalizeDomainGroupNames(names)
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := r.queries.ListDomainGroupBindings(ctx, names)
	if err != nil {
		return nil, fmt.Errorf("list domain group bindings: %w", err)
	}
	bindings := make([]auth.DomainGroupBinding, 0, len(rows))
	for _, row := range rows {
		binding := auth.DomainGroupBinding{
			DomainGroupName: row.DomainGroupName,
			LocalGroupID:    row.LocalGroupID,
			OrgID:           optionalUUIDValue(row.OrgID),
			TeamID:          optionalUUIDValue(row.TeamID),
		}
		if row.Scope != nil {
			binding.Scope = *row.Scope
		}
		if row.Role != nil {
			binding.Role = rbac.Role(*row.Role)
		}
		bindings = append(bindings, binding)
	}
	return bindings, nil
}

// ApplyGroupGrants заменяет OIDC-членства пользователя набором из групп.
// Ручные членства (source=manual) не изменяются: они имеют приоритет.
func (r *GroupRepository) ApplyGroupGrants(
	ctx context.Context,
	userID uuid.UUID,
	orgGrants []auth.OrgGrant,
	teamGrants []auth.TeamGrant,
	platformAdmin bool,
) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin group sync: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := r.queries.WithTx(tx)

	desiredOrgs := make(map[uuid.UUID]string, len(orgGrants))
	for _, grant := range orgGrants {
		desiredOrgs[grant.OrgID] = string(grant.Role)
	}
	currentOrgs, err := queries.ListOIDCOrgMemberships(ctx, userID)
	if err != nil {
		return fmt.Errorf("list oidc org memberships: %w", err)
	}
	for _, current := range currentOrgs {
		if _, ok := desiredOrgs[current.OrgID]; ok {
			continue
		}
		if _, err := queries.DeleteOIDCOrgMember(ctx, store.DeleteOIDCOrgMemberParams{
			OrgID: current.OrgID, UserID: userID,
		}); err != nil {
			return fmt.Errorf("delete oidc org membership: %w", err)
		}
	}
	for orgID, role := range desiredOrgs {
		if err := queries.UpsertOIDCOrgMember(ctx, store.UpsertOIDCOrgMemberParams{
			OrgID: orgID, UserID: userID, Role: role,
		}); err != nil {
			return fmt.Errorf("upsert oidc org membership: %w", err)
		}
	}

	desiredTeams := make(map[uuid.UUID]string, len(teamGrants))
	for _, grant := range teamGrants {
		desiredTeams[grant.TeamID] = string(grant.Role)
	}
	currentTeams, err := queries.ListOIDCTeamMemberships(ctx, userID)
	if err != nil {
		return fmt.Errorf("list oidc team memberships: %w", err)
	}
	for _, current := range currentTeams {
		if _, ok := desiredTeams[current.TeamID]; ok {
			continue
		}
		if _, err := queries.DeleteOIDCTeamMember(ctx, store.DeleteOIDCTeamMemberParams{
			TeamID: current.TeamID, UserID: userID,
		}); err != nil {
			return fmt.Errorf("delete oidc team membership: %w", err)
		}
	}
	for teamID, role := range desiredTeams {
		if err := queries.UpsertOIDCTeamMember(ctx, store.UpsertOIDCTeamMemberParams{
			TeamID: teamID, UserID: userID, Role: role,
		}); err != nil {
			return fmt.Errorf("upsert oidc team membership: %w", err)
		}
	}

	if _, err := queries.SetOIDCPlatformAdmin(ctx, store.SetOIDCPlatformAdminParams{
		ID: userID, IsPlatformAdmin: platformAdmin,
	}); err != nil {
		return fmt.Errorf("set oidc platform admin: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit group sync: %w", err)
	}
	return nil
}
