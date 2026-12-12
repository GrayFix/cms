package alerts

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

// TestPGRepositoryIntegration проверяет дедупликацию, resolve и выборку на
// реальной БД. Все изменения откатываются транзакцией.
func TestPGRepositoryIntegration(t *testing.T) {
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
		Name: "alerts-int-" + suffix,
		Slug: "alerts-int-" + suffix,
	})
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	probe, err := queries.CreateProbe(ctx, store.CreateProbeParams{
		OrgID:       org.ID,
		Host:        "example.com",
		Port:        443,
		IntervalSec: 3600,
	})
	if err != nil {
		t.Fatalf("create probe: %v", err)
	}

	service := NewService(&PGRepository{queries: queries}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	event := Event{
		OrgID:    org.ID,
		ProbeID:  &probe.ID,
		Kind:     KindProbeError,
		Severity: SeverityWarning,
		DedupKey: ProbeErrorKey(probe.ID),
		Message:  "probe failed",
	}
	if err := service.Open(ctx, event); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := service.Open(ctx, event); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	open, err := service.CountOpen(ctx)
	if err != nil {
		t.Fatalf("CountOpen: %v", err)
	}
	if open != 1 {
		t.Fatalf("open alerts = %d, want 1", open)
	}

	if err := service.Resolve(ctx, event.DedupKey); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := service.Resolve(ctx, event.DedupKey); err != nil {
		t.Fatalf("second Resolve: %v", err)
	}
	resolved, err := service.List(ctx, ListFilter{OrgID: org.ID, Status: StatusResolved, Limit: 10})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(resolved) != 1 || resolved[0].ResolvedAt.Time.IsZero() {
		t.Fatalf("resolved alerts = %+v", resolved)
	}

	// После закрытия тот же dedup_key снова может открыть алерт.
	if err := service.Open(ctx, event); err != nil {
		t.Fatalf("Open after resolve: %v", err)
	}
	open, err = service.CountOpen(ctx)
	if err != nil {
		t.Fatalf("CountOpen after reopen: %v", err)
	}
	if open != 1 {
		t.Fatalf("open alerts after reopen = %d, want 1", open)
	}
}

// TestPGRepositoryCertificateAlert проверяет алерт с certificate_id и его
// закрытие по префиксу expiry.
func TestPGRepositoryCertificateAlert(t *testing.T) {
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
		Name: "alerts-cert-" + suffix,
		Slug: "alerts-cert-" + suffix,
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
		PrimaryDomain: "example.com",
		Sans:          []string{"example.com"},
		NotBefore:     pgtype.Timestamptz{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
		NotAfter:      pgtype.Timestamptz{Time: notAfter, Valid: true},
		NextRenewalAt: pgtype.Timestamptz{Time: notAfter.Add(-30 * 24 * time.Hour), Valid: true},
	})
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	service := NewService(&PGRepository{queries: queries}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := service.OpenExpiry(ctx, org.ID, certificate.ID, "example.com", 10, 30); err != nil {
		t.Fatalf("OpenExpiry: %v", err)
	}
	if err := service.OpenExpiry(ctx, org.ID, certificate.ID, "example.com", 10, 7); err != nil {
		t.Fatalf("OpenExpiry 7: %v", err)
	}
	open, err := service.CountOpen(ctx)
	if err != nil {
		t.Fatalf("CountOpen: %v", err)
	}
	if open != 2 {
		t.Fatalf("open alerts = %d, want 2", open)
	}

	if err := service.ResolveExpiry(ctx, certificate.ID); err != nil {
		t.Fatalf("ResolveExpiry: %v", err)
	}
	open, err = service.CountOpen(ctx)
	if err != nil {
		t.Fatalf("CountOpen after resolve: %v", err)
	}
	if open != 0 {
		t.Fatalf("open alerts after resolve = %d, want 0", open)
	}
}
