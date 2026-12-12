package audit_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/audit"
	"cms/internal/db"
	"cms/internal/migrate"
	"cms/internal/repository"
)

// auditTestTimeout ограничивает интеграционную проверку аудита.
const auditTestTimeout = 60 * time.Second

// TestRepositoryWrite проверяет запись события и сохранение обязательных полей.
func TestRepositoryWrite(t *testing.T) {
	pool := auditTestPool(t)
	ctx := context.Background()

	orgs := repository.NewOrganizationRepository(pool)
	suffix := auditUniqueSuffix()
	org, err := orgs.Create(ctx, "org-audit-"+suffix, "org-audit-"+suffix)
	if err != nil {
		t.Fatalf("Create organization: %v", err)
	}
	t.Cleanup(func() { cleanupAuditOrganization(t, pool, org.ID) })

	action := "test.event." + suffix
	t.Cleanup(func() { cleanupAuditEvents(t, pool, action) })

	repo := audit.NewRepository(pool)
	event := audit.Event{
		OrgID:        &org.ID,
		ActorType:    "token",
		ActorID:      uuid.NewString(),
		Action:       action,
		ResourceType: "organization",
		ResourceID:   org.ID.String(),
		IP:           "192.0.2.10",
		UserAgent:    "go-test",
		Details:      map[string]any{"domain": "example.com"},
	}
	if err := repo.Write(ctx, event); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got := readAuditEvent(t, pool, action)
	if got.orgID != org.ID.String() {
		t.Errorf("org_id = %q, want %s", got.orgID, org.ID)
	}
	if got.actorType != "token" || got.actorID != event.ActorID {
		t.Errorf("actor = %s/%s, want token/%s", got.actorType, got.actorID, event.ActorID)
	}
	if got.resourceType != "organization" || got.resourceID != org.ID.String() {
		t.Errorf("resource = %s/%s, want organization/%s", got.resourceType, got.resourceID, org.ID)
	}
	if got.ip != "192.0.2.10" {
		t.Errorf("ip = %q, want 192.0.2.10", got.ip)
	}
	if got.userAgent != "go-test" {
		t.Errorf("user_agent = %q, want go-test", got.userAgent)
	}

	var details map[string]any
	if err := json.Unmarshal([]byte(got.details), &details); err != nil {
		t.Fatalf("details is not valid JSON: %v", err)
	}
	if details["domain"] != "example.com" {
		t.Errorf("details = %v, want domain example.com", details)
	}
}

// TestRepositoryMarshalError проверяет, что ошибка сериализации details даёт {}.
func TestRepositoryMarshalError(t *testing.T) {
	pool := auditTestPool(t)
	ctx := context.Background()

	orgs := repository.NewOrganizationRepository(pool)
	suffix := auditUniqueSuffix()
	org, err := orgs.Create(ctx, "org-audit-bad-"+suffix, "org-audit-bad-"+suffix)
	if err != nil {
		t.Fatalf("Create organization: %v", err)
	}
	t.Cleanup(func() { cleanupAuditOrganization(t, pool, org.ID) })

	action := "test.bad-details." + suffix
	t.Cleanup(func() { cleanupAuditEvents(t, pool, action) })

	repo := audit.NewRepository(pool)
	err = repo.Write(ctx, audit.Event{
		OrgID:        &org.ID,
		ActorType:    "token",
		ActorID:      "actor",
		Action:       action,
		ResourceType: "test",
		Details:      map[string]any{"bad": make(chan int)},
	})
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	got := readAuditEvent(t, pool, action)
	if got.details != "{}" {
		t.Errorf("details = %q, want {}", got.details)
	}
}

// auditEventRow — прочитанное из БД событие.
type auditEventRow struct {
	orgID        string
	actorType    string
	actorID      string
	resourceType string
	resourceID   string
	ip           string
	userAgent    string
	details      string
}

// readAuditEvent читает событие по уникальному action.
func readAuditEvent(t *testing.T, pool *pgxpool.Pool, action string) auditEventRow {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var row auditEventRow
	err := pool.QueryRow(ctx, `
		SELECT org_id::text, actor_type, actor_id, resource_type,
		       COALESCE(resource_id, ''), COALESCE(host(ip), ''), COALESCE(user_agent, ''), details::text
		FROM audit_events
		WHERE action = $1`, action).Scan(
		&row.orgID,
		&row.actorType,
		&row.actorID,
		&row.resourceType,
		&row.resourceID,
		&row.ip,
		&row.userAgent,
		&row.details,
	)
	if err != nil {
		t.Fatalf("read audit event: %v", err)
	}
	return row
}

// auditTestPool подготавливает схему и пул для интеграционных тестов аудита.
func auditTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), auditTestTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate up: %v", err)
	}

	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// auditUniqueSuffix возвращает короткий уникальный суффикс.
func auditUniqueSuffix() string {
	return strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
}

// cleanupAuditEvents удаляет события теста.
func cleanupAuditEvents(t *testing.T, pool *pgxpool.Pool, action string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := pool.Exec(ctx, `DELETE FROM audit_events WHERE action = $1`, action); err != nil {
		t.Errorf("cleanup audit event %s: %v", action, err)
	}
}

// cleanupAuditOrganization удаляет организацию теста.
func cleanupAuditOrganization(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := pool.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, id); err != nil {
		t.Errorf("cleanup organization %s: %v", id, err)
	}
}
