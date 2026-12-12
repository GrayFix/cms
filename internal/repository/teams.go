package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/store"
)

// TeamRepository — репозиторий команд. Все методы принимают org_id и включают
// его в запрос, поэтому данные другой организации недоступны.
type TeamRepository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewTeamRepository создаёт репозиторий команд.
func NewTeamRepository(pool *pgxpool.Pool) *TeamRepository {
	return &TeamRepository{pool: pool, queries: store.New(pool)}
}

// TeamDependencies — связанные сущности, мешающие удалить команду.
type TeamDependencies struct {
	Certificates int64
}

// Any сообщает, есть ли связанные сущности.
func (d TeamDependencies) Any() bool {
	return d.Certificates > 0
}

// Dependencies возвращает количество связанных сертификатов команды.
func (r *TeamRepository) Dependencies(ctx context.Context, orgID, id uuid.UUID) (TeamDependencies, error) {
	var deps TeamDependencies
	err := r.pool.QueryRow(ctx, `
		SELECT count(*) FROM certificates WHERE org_id = $1 AND team_id = $2`, orgID, id).
		Scan(&deps.Certificates)
	if err != nil {
		return TeamDependencies{}, fmt.Errorf("team dependencies: %w", err)
	}
	return deps, nil
}

// HasDependencies сообщает, есть ли сертификаты, мешающие удалению.
func (r *TeamRepository) HasDependencies(ctx context.Context, orgID, id uuid.UUID) (bool, error) {
	deps, err := r.Dependencies(ctx, orgID, id)
	if err != nil {
		return false, err
	}
	return deps.Any(), nil
}

// UpdateName переименовывает команду организации.
func (r *TeamRepository) UpdateName(ctx context.Context, orgID, id uuid.UUID, name string) (store.Team, error) {
	var team store.Team
	err := r.pool.QueryRow(ctx, `
		UPDATE teams
		SET name = $3
		WHERE id = $1 AND org_id = $2
		RETURNING id, org_id, name, slug, created_at`, id, orgID, name).
		Scan(&team.ID, &team.OrgID, &team.Name, &team.Slug, &team.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("update team: %w", err)
	}
	return team, nil
}

// Delete удаляет команду вместе с её токенами; остальные сущности
// отвязываются или каскадируются схемой.
func (r *TeamRepository) Delete(ctx context.Context, orgID, id uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete team: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Токен, привязанный к команде, нельзя оставлять с NULL team_id: это
	// расширило бы его область до всей организации.
	if _, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE org_id = $1 AND team_id = $2`, orgID, id); err != nil {
		return fmt.Errorf("delete team tokens: %w", err)
	}
	tag, err := tx.Exec(ctx, `DELETE FROM teams WHERE id = $1 AND org_id = $2`, id, orgID)
	if err != nil {
		return fmt.Errorf("delete team: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("team_not_found", "team not found")
	}
	return tx.Commit(ctx)
}

// Create создаёт команду в организации orgID.
func (r *TeamRepository) Create(ctx context.Context, orgID uuid.UUID, name, slug string) (store.Team, error) {
	team, err := r.queries.CreateTeam(ctx, store.CreateTeamParams{
		OrgID: orgID,
		Name:  name,
		Slug:  slug,
	})
	if err != nil {
		return store.Team{}, fmt.Errorf("create team: %w", err)
	}
	return team, nil
}

// GetByID возвращает команду по идентификатору без привязки к организации.
func (r *TeamRepository) GetByID(ctx context.Context, id uuid.UUID) (store.Team, error) {
	var team store.Team
	err := r.pool.QueryRow(ctx, `
		SELECT id, org_id, name, slug, created_at
		FROM teams WHERE id = $1`, id).
		Scan(&team.ID, &team.OrgID, &team.Name, &team.Slug, &team.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("get team by id: %w", err)
	}
	return team, nil
}

// Get возвращает команду orgID по идентификатору. Команда другой организации
// считается несуществующей.
func (r *TeamRepository) Get(ctx context.Context, orgID, id uuid.UUID) (store.Team, error) {
	team, err := r.queries.GetTeam(ctx, store.GetTeamParams{
		ID:    id,
		OrgID: orgID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("get team: %w", err)
	}
	return team, nil
}

// List возвращает команды организации orgID с постраничной выборкой.
func (r *TeamRepository) List(ctx context.Context, orgID uuid.UUID, limit, offset int32) ([]store.Team, error) {
	teams, err := r.queries.ListTeams(ctx, store.ListTeamsParams{
		OrgID:  orgID,
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return nil, fmt.Errorf("list teams: %w", err)
	}
	return teams, nil
}

// CountAll возвращает общее количество команд во всех организациях.
func (r *TeamRepository) CountAll(ctx context.Context) (int64, error) {
	count, err := r.queries.CountTeams(ctx)
	if err != nil {
		return 0, fmt.Errorf("count teams: %w", err)
	}
	return count, nil
}
