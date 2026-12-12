package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/store"
)

// DomainRepository — репозиторий доменных шаблонов организации.
type DomainRepository struct {
	queries *store.Queries
}

// NewDomainRepository создаёт репозиторий доменов.
func NewDomainRepository(pool *pgxpool.Pool) *DomainRepository {
	return &DomainRepository{queries: store.New(pool)}
}

// List возвращает доменные шаблоны организации.
func (r *DomainRepository) List(ctx context.Context, orgID uuid.UUID) ([]store.Domain, error) {
	domains, err := r.queries.ListDomainsByOrg(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list domains: %w", err)
	}
	return domains, nil
}

// Get возвращает домен организации.
func (r *DomainRepository) Get(ctx context.Context, orgID, id uuid.UUID) (store.Domain, error) {
	domainRow, err := r.queries.GetDomainByIDForOrg(ctx, store.GetDomainByIDForOrgParams{ID: id, OrgID: orgID})
	if err != nil {
		return store.Domain{}, domainError(err)
	}
	return domainRow, nil
}

// GetByPattern возвращает домен организации по шаблону.
func (r *DomainRepository) GetByPattern(ctx context.Context, orgID uuid.UUID, pattern string) (store.Domain, error) {
	domainRow, err := r.queries.GetDomainByPattern(ctx, store.GetDomainByPatternParams{OrgID: orgID, Pattern: pattern})
	if err != nil {
		return store.Domain{}, domainError(err)
	}
	return domainRow, nil
}

// Create создаёт домен организации с необязательной привязкой учётной записи.
func (r *DomainRepository) Create(ctx context.Context, orgID, teamID uuid.UUID, pattern string, accountID *uuid.UUID) (store.Domain, error) {
	domainRow, err := r.queries.CreateDomain(ctx, store.CreateDomainParams{
		OrgID:     orgID,
		ID:        teamID,
		Pattern:   pattern,
		AccountID: optionalUUID(accountID),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Domain{}, domain.NotFound("team_not_found", "team not found in organization")
		}
		return store.Domain{}, domainError(err)
	}
	return domainRow, nil
}

// SetAccount привязывает учётную запись к домену; nil очищает привязку.
func (r *DomainRepository) SetAccount(ctx context.Context, orgID, id uuid.UUID, accountID *uuid.UUID) (store.Domain, error) {
	domainRow, err := r.queries.SetDomainAccount(ctx, store.SetDomainAccountParams{
		ID:        id,
		OrgID:     orgID,
		AccountID: optionalUUID(accountID),
	})
	if err != nil {
		return store.Domain{}, domainError(err)
	}
	return domainRow, nil
}

// domainError переводит отсутствующую строку в доменную ошибку.
func domainError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.NotFound("domain_not_found", "domain not found")
	}
	return fmt.Errorf("domain: %w", err)
}

// optionalUUID конвертирует необязательный UUID в pgtype.UUID.
func optionalUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}
