package audit_test

import (
	"context"
	"testing"

	"cms/internal/audit"
)

// TestMarkRecorded проверяет, что маркер записи виден в рамках одного контекста
// и не протекает в другой запрос.
func TestMarkRecorded(t *testing.T) {
	ctx := audit.WithAction(context.Background(), "organization.created", "organization", "org-1")
	if audit.WasRecorded(ctx) {
		t.Fatal("fresh context is already marked as recorded")
	}

	audit.MarkRecorded(ctx)
	if !audit.WasRecorded(ctx) {
		t.Fatal("WasRecorded = false after MarkRecorded")
	}

	other := audit.WithAction(context.Background(), "team.created", "team", "team-1")
	if audit.WasRecorded(other) {
		t.Fatal("marker leaked into a different context")
	}
}

// TestMarkRecordedWithoutState проверяет, что маркер без состояния не паникует
// и остаётся ложным: контекст неизменяем, состояние создаёт Audit middleware.
func TestMarkRecordedWithoutState(t *testing.T) {
	ctx := context.Background()
	audit.MarkRecorded(ctx)
	if audit.WasRecorded(ctx) {
		t.Fatal("WasRecorded = true without an audit state")
	}
}
