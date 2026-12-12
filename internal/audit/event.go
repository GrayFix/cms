// Package audit записывает значимые действия сервиса в журнал audit_events.
package audit

import (
	"context"

	"github.com/google/uuid"
)

// Event — одно событие журнала аудита. OrgID пуст для действий без
// организации (например, анонимного запроса), Details сериализуется в JSONB.
type Event struct {
	OrgID        *uuid.UUID
	ActorType    string
	ActorID      string
	Action       string
	ResourceType string
	ResourceID   string
	IP           string
	UserAgent    string
	Details      map[string]any
}

// Writer записывает события аудита. Реализация не должна ломать основной
// сценарий: ошибка записи логируется вызывающей стороной.
type Writer interface {
	Write(ctx context.Context, e Event) error
}
