package alerts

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

// PGRepository — реализация Repository поверх PostgreSQL/sqlc.
type PGRepository struct {
	queries *store.Queries
}

// NewPGRepository создаёт репозиторий алертов.
func NewPGRepository(pool *pgxpool.Pool) *PGRepository {
	return &PGRepository{queries: store.New(pool)}
}

// Create вставляет открытый алерт, если такого dedup_key ещё нет.
func (r *PGRepository) Create(ctx context.Context, event Event) (bool, error) {
	var threshold *int32
	if event.ThresholdDays != nil {
		value := int32(*event.ThresholdDays) //nolint:gosec // пороги задаются конфигурацией и положительны.
		threshold = &value
	}
	created, err := r.queries.CreateAlert(ctx, store.CreateAlertParams{
		OrgID:         event.OrgID,
		CertificateID: nullableUUID(event.CertificateID),
		ProbeID:       nullableUUID(event.ProbeID),
		Kind:          event.Kind,
		Severity:      event.Severity,
		ThresholdDays: threshold,
		DedupKey:      event.DedupKey,
		Message:       event.Message,
	})
	if err != nil {
		return false, err
	}
	return created > 0, nil
}

// Resolve закрывает открытый алерт по dedup_key.
func (r *PGRepository) Resolve(ctx context.Context, dedupKey string) (bool, error) {
	resolved, err := r.queries.ResolveAlert(ctx, dedupKey)
	if err != nil {
		return false, err
	}
	return resolved > 0, nil
}

// ResolvePrefix закрывает открытые алерты с префиксом ключа.
func (r *PGRepository) ResolvePrefix(ctx context.Context, prefix string) (int64, error) {
	return r.queries.ResolveAlertsByPrefix(ctx, prefix)
}

// List возвращает алерты организации по фильтру.
func (r *PGRepository) List(ctx context.Context, filter ListFilter) ([]store.AlertEvent, error) {
	alerts, err := r.queries.ListAlerts(ctx, store.ListAlertsParams{
		OrgID:    filter.OrgID,
		Status:   stringPtr(filter.Status),
		Kind:     stringPtr(filter.Kind),
		RowLimit: filter.Limit,
	})
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	return alerts, nil
}

// ListAll возвращает алерты всех организаций для UI.
func (r *PGRepository) ListAll(ctx context.Context, status, kind string, limit int32) ([]store.ListAllAlertsRow, error) {
	alerts, err := r.queries.ListAllAlerts(ctx, store.ListAllAlertsParams{
		Status:   stringPtr(status),
		Kind:     stringPtr(kind),
		RowLimit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("list all alerts: %w", err)
	}
	return alerts, nil
}

// ListRecent возвращает последние алерты для дашборда.
func (r *PGRepository) ListRecent(ctx context.Context, limit int32) ([]store.ListRecentAlertsRow, error) {
	alerts, err := r.queries.ListRecentAlerts(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("list recent alerts: %w", err)
	}
	return alerts, nil
}

// GetByID возвращает алерт организации или доменную ошибку not found.
func (r *PGRepository) GetByID(ctx context.Context, orgID, id uuid.UUID) (store.AlertEvent, error) {
	alert, err := r.queries.GetAlertByIDForOrg(ctx, store.GetAlertByIDForOrgParams{ID: id, OrgID: orgID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.AlertEvent{}, domain.NotFound("alert_not_found", "alert not found")
		}
		return store.AlertEvent{}, fmt.Errorf("get alert: %w", err)
	}
	return alert, nil
}

// ResolveByID закрывает алерт организации. Возвращает true при изменении.
func (r *PGRepository) ResolveByID(ctx context.Context, orgID, id uuid.UUID) (bool, error) {
	resolved, err := r.queries.ResolveAlertByID(ctx, store.ResolveAlertByIDParams{ID: id, OrgID: orgID})
	if err != nil {
		return false, err
	}
	return resolved > 0, nil
}

// CountOpen возвращает число открытых алертов.
func (r *PGRepository) CountOpen(ctx context.Context) (int64, error) {
	return r.queries.CountOpenAlerts(ctx)
}

// CountOpenByKind возвращает число открытых алертов по видам.
func (r *PGRepository) CountOpenByKind(ctx context.Context) (map[string]int64, error) {
	rows, err := r.queries.CountOpenAlertsByKind(ctx)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int64, len(rows))
	for _, row := range rows {
		counts[row.Kind] = row.Count
	}
	return counts, nil
}

// nullableUUID конвертирует необязательный UUID в pgtype.UUID.
func nullableUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// stringPtr возвращает nil для пустой строки.
func stringPtr(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
