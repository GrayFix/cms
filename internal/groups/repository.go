package groups

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// PostgresRepository — хранилище групп поверх PostgreSQL/sqlc.
type PostgresRepository struct {
	queries *store.Queries
}

// NewRepository создаёт репозиторий групп.
func NewRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{queries: store.New(pool)}
}

// ListLocalGroups возвращает локальные группы с фильтром по организации.
func (r *PostgresRepository) ListLocalGroups(ctx context.Context, orgID *uuid.UUID) ([]LocalGroup, error) {
	rows, err := r.queries.ListLocalGroups(ctx, pgUUID(orgID))
	if err != nil {
		return nil, fmt.Errorf("list local groups: %w", err)
	}
	groups := make([]LocalGroup, 0, len(rows))
	for _, row := range rows {
		groups = append(groups, localGroupFromRow(row))
	}
	return groups, nil
}

// GetLocalGroup возвращает локальную группу по id.
func (r *PostgresRepository) GetLocalGroup(ctx context.Context, id uuid.UUID) (LocalGroup, error) {
	groups, err := r.ListLocalGroups(ctx, nil)
	if err != nil {
		return LocalGroup{}, err
	}
	for _, group := range groups {
		if group.ID == id {
			return group, nil
		}
	}
	return LocalGroup{}, domain.NotFound("local_group_not_found", "local group not found")
}

// CreateLocalGroup создаёт локальную группу.
func (r *PostgresRepository) CreateLocalGroup(ctx context.Context, params CreateLocalGroupParams) (LocalGroup, error) {
	row, err := r.queries.CreateLocalGroup(ctx, store.CreateLocalGroupParams{
		OrgID:       pgUUID(params.OrgID),
		Name:        params.Name,
		Description: params.Description,
		CreatedBy:   pgUUID(params.CreatedBy),
	})
	if err != nil {
		return LocalGroup{}, mapWriteError(err, "local_group_exists", "local group with this name already exists")
	}
	return localGroupFromModel(row), nil
}

// UpdateLocalGroup меняет название и описание группы.
func (r *PostgresRepository) UpdateLocalGroup(ctx context.Context, params UpdateLocalGroupParams) (LocalGroup, error) {
	row, err := r.queries.UpdateLocalGroup(ctx, store.UpdateLocalGroupParams{
		ID:          params.ID,
		Name:        params.Name,
		Description: params.Description,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LocalGroup{}, domain.NotFound("local_group_not_found", "local group not found")
		}
		return LocalGroup{}, mapWriteError(err, "local_group_exists", "local group with this name already exists")
	}
	return localGroupFromModel(row), nil
}

// DeleteLocalGroup удаляет локальную группу.
func (r *PostgresRepository) DeleteLocalGroup(ctx context.Context, id uuid.UUID) error {
	removed, err := r.queries.DeleteLocalGroup(ctx, id)
	if err != nil {
		return fmt.Errorf("delete local group: %w", err)
	}
	if removed == 0 {
		return domain.NotFound("local_group_not_found", "local group not found")
	}
	return nil
}

// ListGrants возвращает гранты локальной группы.
func (r *PostgresRepository) ListGrants(ctx context.Context, localGroupID uuid.UUID) ([]Grant, error) {
	rows, err := r.queries.ListLocalGroupGrants(ctx, localGroupID)
	if err != nil {
		return nil, fmt.Errorf("list local group grants: %w", err)
	}
	grants := make([]Grant, 0, len(rows))
	for _, row := range rows {
		grants = append(grants, grantFromRow(row))
	}
	return grants, nil
}

// CreateGrant добавляет грант.
func (r *PostgresRepository) CreateGrant(ctx context.Context, params GrantParams) (Grant, error) {
	row, err := r.queries.CreateLocalGroupGrant(ctx, store.CreateLocalGroupGrantParams{
		LocalGroupID: params.LocalGroupID,
		Scope:        string(params.Scope),
		OrgID:        pgUUID(params.OrgID),
		TeamID:       pgUUID(params.TeamID),
		Role:         string(params.Role),
	})
	if err != nil {
		return Grant{}, fmt.Errorf("create local group grant: %w", err)
	}
	return Grant{
		ID:           row.ID,
		LocalGroupID: row.LocalGroupID,
		Scope:        Scope(row.Scope),
		OrgID:        uuidPtr(row.OrgID),
		TeamID:       uuidPtr(row.TeamID),
		Role:         rbac.Role(row.Role),
		CreatedAt:    row.CreatedAt.Time.UTC(),
	}, nil
}

// DeleteGrant удаляет грант.
func (r *PostgresRepository) DeleteGrant(ctx context.Context, localGroupID, grantID uuid.UUID) error {
	removed, err := r.queries.DeleteLocalGroupGrant(ctx, store.DeleteLocalGroupGrantParams{
		ID:           grantID,
		LocalGroupID: localGroupID,
	})
	if err != nil {
		return fmt.Errorf("delete local group grant: %w", err)
	}
	if removed == 0 {
		return domain.NotFound("grant_not_found", "grant not found")
	}
	return nil
}

// GetDomainGroup возвращает доменную группу по id.
func (r *PostgresRepository) GetDomainGroup(ctx context.Context, id uuid.UUID) (DomainGroup, error) {
	row, err := r.queries.GetDomainGroupByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DomainGroup{}, domain.NotFound("domain_group_not_found", "domain group not found")
		}
		return DomainGroup{}, fmt.Errorf("get domain group: %w", err)
	}
	return DomainGroup{
		ID:          row.ID,
		Name:        row.Name,
		FirstSeenAt: row.FirstSeenAt.Time.UTC(),
		LastSeenAt:  row.LastSeenAt.Time.UTC(),
	}, nil
}

// ListDomainGroups возвращает каталог доменных групп.
func (r *PostgresRepository) ListDomainGroups(ctx context.Context) ([]DomainGroup, error) {
	rows, err := r.queries.ListDomainGroups(ctx)
	if err != nil {
		return nil, fmt.Errorf("list domain groups: %w", err)
	}
	groups := make([]DomainGroup, 0, len(rows))
	for _, row := range rows {
		groups = append(groups, DomainGroup{
			ID:          row.ID,
			Name:        row.Name,
			FirstSeenAt: row.FirstSeenAt.Time.UTC(),
			LastSeenAt:  row.LastSeenAt.Time.UTC(),
			UserCount:   row.UserCount,
		})
	}
	return groups, nil
}

// ListLinks возвращает все связи доменных групп с локальными.
func (r *PostgresRepository) ListLinks(ctx context.Context) ([]DomainGroupLink, error) {
	rows, err := r.queries.ListDomainGroupLinks(ctx)
	if err != nil {
		return nil, fmt.Errorf("list domain group links: %w", err)
	}
	links := make([]DomainGroupLink, 0, len(rows))
	for _, row := range rows {
		links = append(links, DomainGroupLink{
			ID:              row.ID,
			DomainGroupID:   row.DomainGroupID,
			DomainGroupName: row.DomainGroupName,
			LocalGroupID:    row.LocalGroupID,
			LocalGroupName:  row.LocalGroupName,
			LocalGroupOrgID: uuidPtr(row.LocalGroupOrgID),
			CreatedBy:       uuidPtr(row.CreatedBy),
			CreatedAt:       row.CreatedAt.Time.UTC(),
		})
	}
	return links, nil
}

// CreateLink связывает доменную группу с локальной.
func (r *PostgresRepository) CreateLink(ctx context.Context, params LinkParams) (DomainGroupLink, error) {
	row, err := r.queries.CreateDomainGroupLink(ctx, store.CreateDomainGroupLinkParams{
		DomainGroupID: params.DomainGroupID,
		LocalGroupID:  params.LocalGroupID,
		CreatedBy:     pgUUID(params.CreatedBy),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DomainGroupLink{}, domain.Conflict("domain_group_already_linked", "domain group is already linked")
		}
		return DomainGroupLink{}, fmt.Errorf("create domain group link: %w", err)
	}
	return DomainGroupLink{
		ID:            row.ID,
		DomainGroupID: row.DomainGroupID,
		LocalGroupID:  row.LocalGroupID,
		CreatedBy:     uuidPtr(row.CreatedBy),
		CreatedAt:     row.CreatedAt.Time.UTC(),
	}, nil
}

// DeleteLink удаляет связь доменной и локальной групп.
func (r *PostgresRepository) DeleteLink(ctx context.Context, localGroupID, domainGroupID uuid.UUID) error {
	removed, err := r.queries.DeleteDomainGroupLink(ctx, store.DeleteDomainGroupLinkParams{
		LocalGroupID:  localGroupID,
		DomainGroupID: domainGroupID,
	})
	if err != nil {
		return fmt.Errorf("delete domain group link: %w", err)
	}
	if removed == 0 {
		return domain.NotFound("domain_group_link_not_found", "domain group link not found")
	}
	return nil
}

// Organization возвращает организацию по id.
func (r *PostgresRepository) Organization(ctx context.Context, id uuid.UUID) (store.Organization, error) {
	org, err := r.queries.GetOrganization(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return store.Organization{}, fmt.Errorf("get organization: %w", err)
	}
	return org, nil
}

// Team возвращает команду по id.
func (r *PostgresRepository) Team(ctx context.Context, id uuid.UUID) (store.Team, error) {
	team, err := r.queries.GetTeamByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("get team: %w", err)
	}
	return team, nil
}

// localGroupFromRow конвертирует строку sqlc в доменную группу.
func localGroupFromRow(row store.ListLocalGroupsRow) LocalGroup {
	group := LocalGroup{
		ID:               row.ID,
		OrgID:            uuidPtr(row.OrgID),
		Name:             row.Name,
		Description:      row.Description,
		CreatedBy:        uuidPtr(row.CreatedBy),
		CreatedAt:        row.CreatedAt.Time.UTC(),
		UpdatedAt:        row.UpdatedAt.Time.UTC(),
		DomainGroupCount: row.DomainGroupCount,
		UserCount:        row.UserCount,
	}
	if row.OrgName != nil {
		group.OrgName = *row.OrgName
	}
	return group
}

// localGroupFromModel конвертирует модель sqlc в доменную группу.
func localGroupFromModel(row store.LocalGroup) LocalGroup {
	return LocalGroup{
		ID:          row.ID,
		OrgID:       uuidPtr(row.OrgID),
		Name:        row.Name,
		Description: row.Description,
		CreatedBy:   uuidPtr(row.CreatedBy),
		CreatedAt:   row.CreatedAt.Time.UTC(),
		UpdatedAt:   row.UpdatedAt.Time.UTC(),
	}
}

// grantFromRow конвертирует строку sqlc в грант.
func grantFromRow(row store.ListLocalGroupGrantsRow) Grant {
	grant := Grant{
		ID:           row.ID,
		LocalGroupID: row.LocalGroupID,
		Scope:        Scope(row.Scope),
		OrgID:        uuidPtr(row.OrgID),
		TeamID:       uuidPtr(row.TeamID),
		Role:         rbac.Role(row.Role),
		CreatedAt:    row.CreatedAt.Time.UTC(),
	}
	if row.OrgName != nil {
		grant.OrgName = *row.OrgName
	}
	if row.TeamName != nil {
		grant.TeamName = *row.TeamName
	}
	return grant
}

// pgUUID конвертирует необязательный UUID в pgtype.UUID.
func pgUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: [16]byte(*id), Valid: true}
}

// uuidPtr конвертирует pgtype.UUID в необязательный UUID.
func uuidPtr(id pgtype.UUID) *uuid.UUID {
	if !id.Valid {
		return nil
	}
	value := uuid.UUID(id.Bytes)
	return &value
}

// mapWriteError превращает нарушение уникальности в доменный конфликт.
func mapWriteError(err error, code, message string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return domain.Conflict(code, message)
	}
	return err
}
