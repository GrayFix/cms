package monitor

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/store"
)

// PGRepository — реализация Repository поверх PostgreSQL/sqlc.
type PGRepository struct {
	queries *store.Queries
}

// NewPGRepository создаёт репозиторий мониторинга.
func NewPGRepository(pool *pgxpool.Pool) *PGRepository {
	return &PGRepository{queries: store.New(pool)}
}

// ListExpiryCandidates возвращает active/expiring сертификаты с not_after.
func (r *PGRepository) ListExpiryCandidates(ctx context.Context, limit int32) ([]store.ListExpiryCandidatesRow, error) {
	return r.queries.ListExpiryCandidates(ctx, limit)
}

// UpdateCertificateStatus обновляет статус active/expiring сертификата.
func (r *PGRepository) UpdateCertificateStatus(ctx context.Context, id uuid.UUID, status string) error {
	return r.queries.UpdateCertificateExpiryStatus(ctx, store.UpdateCertificateExpiryStatusParams{
		ID:     id,
		Status: status,
	})
}

// ListOverdueQueuedJobs возвращает queued-задачи с наступившим run_after.
func (r *PGRepository) ListOverdueQueuedJobs(ctx context.Context, before time.Time, limit int32) ([]store.ListOverdueQueuedJobsRow, error) {
	return r.queries.ListOverdueQueuedJobs(ctx, store.ListOverdueQueuedJobsParams{
		Before:   pgtype.Timestamptz{Time: before.UTC(), Valid: true},
		RowLimit: limit,
	})
}

// CountCertificatesExpiringWithin считает сертификаты, истекающие в N дней.
func (r *PGRepository) CountCertificatesExpiringWithin(ctx context.Context, days int32) (int64, error) {
	return r.queries.CountCertificatesExpiringWithin(ctx, days)
}

// CountProbeErrors считает пробы в статусе error.
func (r *PGRepository) CountProbeErrors(ctx context.Context) (int64, error) {
	return r.queries.CountProbeErrors(ctx)
}

// ListNearestExpirations возвращает ближайшие истечения.
func (r *PGRepository) ListNearestExpirations(ctx context.Context, limit int32) ([]store.ListNearestExpirationsRow, error) {
	return r.queries.ListNearestExpirations(ctx, limit)
}
