package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/store"
)

// emptyDetails — JSON-объект, который пишется при отсутствии или ошибке
// сериализации details.
const emptyDetails = "{}"

// Repository записывает события аудита через sqlc.
type Repository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewRepository создаёт репозиторий аудита.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool, queries: store.New(pool)}
}

// ListByResource возвращает события аудита по ресурсу (например, сертификату).
func (r *Repository) ListByResource(ctx context.Context, orgID uuid.UUID, resourceType, resourceID string, from, to time.Time, limit int32) ([]store.AuditEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id, org_id, actor_type, actor_id, action, resource_type,
		       resource_id, ip, user_agent, details, created_at
		FROM audit_events
		WHERE org_id = $1 AND resource_type = $2 AND resource_id = $3
		  AND created_at >= $4 AND created_at < $5
		ORDER BY created_at DESC, id DESC
		LIMIT $6`, orgID, resourceType, resourceID, from.UTC(), to.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	events := make([]store.AuditEvent, 0)
	for rows.Next() {
		var event store.AuditEvent
		if err := rows.Scan(&event.ID, &event.OrgID, &event.ActorType, &event.ActorID,
			&event.Action, &event.ResourceType, &event.ResourceID, &event.Ip,
			&event.UserAgent, &event.Details, &event.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return events, nil
}

// Write сохраняет событие в audit_events. Ошибка сериализации details не
// прерывает запись: вместо неё сохраняется пустой JSON-объект.
func (r *Repository) Write(ctx context.Context, e Event) error {
	if err := r.queries.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		OrgID:        pgUUID(e.OrgID),
		ActorType:    e.ActorType,
		ActorID:      e.ActorID,
		Action:       e.Action,
		ResourceType: e.ResourceType,
		ResourceID:   nullableString(e.ResourceID),
		Ip:           e.IP,
		UserAgent:    nullableString(e.UserAgent),
		Details:      marshalDetails(e.Details),
	}); err != nil {
		return fmt.Errorf("create audit event: %w", err)
	}
	return nil
}

// marshalDetails сериализует details в JSON-строку. При ошибке или отсутствии
// details возвращает пустой объект.
func marshalDetails(details map[string]any) string {
	if details == nil {
		return emptyDetails
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return emptyDetails
	}
	return string(encoded)
}

// pgUUID конвертирует необязательный UUID в pgtype.UUID.
func pgUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// nullableString возвращает nil для пустой строки, чтобы в БД писался NULL.
func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
