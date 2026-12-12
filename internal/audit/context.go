package audit

import (
	"context"
	"sync"
)

// actionKey — неэкспортируемый ключ контекста для действия аудита.
type actionKey struct{}

// actionState — изменяемое состояние действия в рамках одного запроса.
// Audit-middleware кладёт его в контекст до вызова handler, а handler обновляет
// через WithAction; так middleware видит действие после возврата handler.
type actionState struct {
	mu           sync.RWMutex
	action       string
	resourceType string
	resourceID   string
	recorded     bool
}

// set обновляет действие.
func (s *actionState) set(action, resourceType, resourceID string) {
	s.mu.Lock()
	s.action = action
	s.resourceType = resourceType
	s.resourceID = resourceID
	s.mu.Unlock()
}

// get возвращает действие.
func (s *actionState) get() (action, resourceType, resourceID string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.action, s.resourceType, s.resourceID
}

// markRecorded помечает событие записанным handler'ом.
func (s *actionState) markRecorded() {
	s.mu.Lock()
	s.recorded = true
	s.mu.Unlock()
}

// wasRecorded сообщает, записал ли handler доменное событие.
func (s *actionState) wasRecorded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.recorded
}

// WithAction добавляет в контекст действие, тип и идентификатор ресурса.
// Если middleware аудита уже создала изменяемое состояние, оно обновляется:
// это позволяет handler'у задать действие, которое увидит middleware после
// возврата.
func WithAction(ctx context.Context, action, resourceType, resourceID string) context.Context {
	if state, ok := ctx.Value(actionKey{}).(*actionState); ok {
		state.set(action, resourceType, resourceID)
		return ctx
	}

	state := &actionState{}
	state.set(action, resourceType, resourceID)
	return context.WithValue(ctx, actionKey{}, state)
}

// ActionFromContext возвращает действие, тип и идентификатор ресурса.
// Второе значение ложно, если действие в контексте не задано.
func ActionFromContext(ctx context.Context) (action, resourceType, resourceID string, ok bool) {
	state, ok := ctx.Value(actionKey{}).(*actionState)
	if !ok {
		return "", "", "", false
	}
	action, resourceType, resourceID = state.get()
	return action, resourceType, resourceID, true
}

// MarkRecorded помечает, что handler уже записал доменное событие. Audit
// middleware читает маркер после возврата handler и не пишет generic-событие,
// чтобы одно действие не попадало в журнал дважды. Маркер мутабелен и живёт в
// рамках одного контекста запроса; состояние создаёт WithAction (в HTTP-слое
// это делает Audit middleware до вызова handler).
func MarkRecorded(ctx context.Context) {
	if state, ok := ctx.Value(actionKey{}).(*actionState); ok {
		state.markRecorded()
	}
}

// WasRecorded сообщает, записал ли handler доменное событие аудита.
func WasRecorded(ctx context.Context) bool {
	state, ok := ctx.Value(actionKey{}).(*actionState)
	return ok && state.wasRecorded()
}
