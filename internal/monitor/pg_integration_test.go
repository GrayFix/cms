package monitor

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/db"
	"cms/internal/migrate"
	"cms/internal/store"
)

// TestMonitorPGIntegration проверяет выборку сроков, обновление статуса и
// статистику дашборда на реальной БД. Изменения откатываются транзакцией.
func TestMonitorPGIntegration(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := store.New(tx)

	suffix := uuid.NewString()[:8]
	org, err := queries.CreateOrganization(ctx, store.CreateOrganizationParams{
		Name: "monitor-int-" + suffix,
		Slug: "monitor-int-" + suffix,
	})
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	team, err := queries.CreateTeam(ctx, store.CreateTeamParams{
		OrgID: org.ID, Name: "team-" + suffix, Slug: "team-" + suffix,
	})
	if err != nil {
		t.Fatalf("create team: %v", err)
	}
	notAfter := time.Now().UTC().Add(10 * 24 * time.Hour)
	certificate, err := queries.CreateImportedCertificate(ctx, store.CreateImportedCertificateParams{
		OrgID:         org.ID,
		TeamID:        team.ID,
		PrimaryDomain: "monitor-" + suffix + ".example.com",
		Sans:          []string{"monitor-" + suffix + ".example.com"},
		NotBefore:     pgtype.Timestamptz{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
		NotAfter:      pgtype.Timestamptz{Time: notAfter, Valid: true},
		NextRenewalAt: pgtype.Timestamptz{Time: notAfter.Add(-30 * 24 * time.Hour), Valid: true},
	})
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	alerter := &monitorAlerterStub{}
	service := NewService(Deps{
		Repo:       &PGRepository{queries: queries},
		Alerts:     alerter,
		Thresholds: []int{30, 14, 7, 3, 1},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := service.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(alerter.expiry) != 2 {
		t.Fatalf("expiry alerts = %d, want 2", len(alerter.expiry))
	}
	updated, err := queries.GetCertificateByID(ctx, certificate.ID)
	if err != nil {
		t.Fatalf("get certificate: %v", err)
	}
	if updated.Status != "expiring" {
		t.Fatalf("status = %q, want expiring", updated.Status)
	}

	stats, err := service.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Expiring30 < 1 {
		t.Fatalf("Expiring30 = %d, want at least 1", stats.Expiring30)
	}
	if len(stats.Nearest) == 0 {
		t.Fatal("Nearest is empty")
	}
}
