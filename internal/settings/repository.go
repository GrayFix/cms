package settings

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/store"
)

// PGRepository — хранилище system_settings поверх sqlc.
type PGRepository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewRepository создаёт репозиторий настроек.
func NewRepository(pool *pgxpool.Pool) *PGRepository {
	return &PGRepository{pool: pool, queries: store.New(pool)}
}

// List возвращает все строки настроек.
func (r *PGRepository) List(ctx context.Context) ([]Row, error) {
	rows, err := r.queries.ListSystemSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("list system settings: %w", err)
	}
	out := make([]Row, 0, len(rows))
	for _, row := range rows {
		out = append(out, Row{Key: row.Key, ValueEnc: row.ValueEnc, IsSecret: row.IsSecret})
	}
	return out, nil
}

// Upsert сохраняет изменённые строки в одной транзакции.
func (r *PGRepository) Upsert(ctx context.Context, rows []Row, actor uuid.UUID) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin settings update: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	queries := r.queries.WithTx(tx)
	updatedBy := pgtype.UUID{}
	if actor != uuid.Nil {
		updatedBy = pgtype.UUID{Bytes: actor, Valid: true}
	}
	for _, row := range rows {
		if err := queries.UpsertSystemSetting(ctx, store.UpsertSystemSettingParams{
			Key:       row.Key,
			ValueEnc:  row.ValueEnc,
			IsSecret:  row.IsSecret,
			UpdatedBy: updatedBy,
		}); err != nil {
			return fmt.Errorf("upsert setting %s: %w", row.Key, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit settings update: %w", err)
	}
	return nil
}
