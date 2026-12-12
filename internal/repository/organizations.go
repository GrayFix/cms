// Package repository предоставляет типизированный доступ к данным CMS поверх sqlc.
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

// OrganizationRepository — репозиторий организаций.
type OrganizationRepository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewOrganizationRepository создаёт репозиторий организаций.
func NewOrganizationRepository(pool *pgxpool.Pool) *OrganizationRepository {
	return &OrganizationRepository{pool: pool, queries: store.New(pool)}
}

// OrganizationDependencies — связанные сущности, мешающие удалить организацию.
type OrganizationDependencies struct {
	Certificates int64
	Issuers      int64
	DNSAccounts  int64
}

// Any сообщает, есть ли связанные сущности.
func (d OrganizationDependencies) Any() bool {
	return d.Certificates > 0 || d.Issuers > 0 || d.DNSAccounts > 0
}

// Dependencies возвращает количество связанных сущностей организации.
func (r *OrganizationRepository) Dependencies(ctx context.Context, id uuid.UUID) (OrganizationDependencies, error) {
	var deps OrganizationDependencies
	err := r.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM certificates WHERE org_id = $1),
			(SELECT count(*) FROM issuers WHERE org_id = $1),
			(SELECT count(*) FROM dns_accounts WHERE org_id = $1)`, id).
		Scan(&deps.Certificates, &deps.Issuers, &deps.DNSAccounts)
	if err != nil {
		return OrganizationDependencies{}, fmt.Errorf("organization dependencies: %w", err)
	}
	return deps, nil
}

// HasDependencies сообщает, есть ли сущности, мешающие удалению.
func (r *OrganizationRepository) HasDependencies(ctx context.Context, id uuid.UUID) (bool, error) {
	deps, err := r.Dependencies(ctx, id)
	if err != nil {
		return false, err
	}
	return deps.Any(), nil
}

// UpdateName переименовывает организацию.
func (r *OrganizationRepository) UpdateName(ctx context.Context, id uuid.UUID, name string) (store.Organization, error) {
	var org store.Organization
	err := r.pool.QueryRow(ctx, `
		UPDATE organizations
		SET name = $2
		WHERE id = $1
		RETURNING id, name, slug, created_at`, id, name).
		Scan(&org.ID, &org.Name, &org.Slug, &org.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return store.Organization{}, fmt.Errorf("update organization: %w", err)
	}
	return org, nil
}

// Delete удаляет организацию вместе с зависимыми данными. События аудита
// сохраняются, но отвязываются от удаляемой организации.
func (r *OrganizationRepository) Delete(ctx context.Context, id uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete organization: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `UPDATE audit_events SET org_id = NULL WHERE org_id = $1`, id); err != nil {
		return fmt.Errorf("detach organization audit: %w", err)
	}
	tag, err := tx.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete organization: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("organization_not_found", "organization not found")
	}
	return tx.Commit(ctx)
}

// Create создаёт организацию с заданными именем и slug.
func (r *OrganizationRepository) Create(ctx context.Context, name, slug string) (store.Organization, error) {
	org, err := r.queries.CreateOrganization(ctx, store.CreateOrganizationParams{
		Name: name,
		Slug: slug,
	})
	if err != nil {
		return store.Organization{}, fmt.Errorf("create organization: %w", err)
	}
	return org, nil
}

// Get возвращает организацию по идентификатору.
func (r *OrganizationRepository) Get(ctx context.Context, id uuid.UUID) (store.Organization, error) {
	org, err := r.queries.GetOrganization(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return store.Organization{}, fmt.Errorf("get organization: %w", err)
	}
	return org, nil
}

// List возвращает организации с постраничной выборкой.
func (r *OrganizationRepository) List(ctx context.Context, limit, offset int32) ([]store.Organization, error) {
	orgs, err := r.queries.ListOrganizations(ctx, store.ListOrganizationsParams{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return nil, fmt.Errorf("list organizations: %w", err)
	}
	return orgs, nil
}

// Count возвращает общее количество организаций.
func (r *OrganizationRepository) Count(ctx context.Context) (int64, error) {
	count, err := r.queries.CountOrganizations(ctx)
	if err != nil {
		return 0, fmt.Errorf("count organizations: %w", err)
	}
	return count, nil
}
