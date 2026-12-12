package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/alerts"
	"cms/internal/db"
	"cms/internal/migrate"
	"cms/internal/store"
)

// TestRunnerPGIntegration проверяет ClaimDueProbes/UpdateProbeResult на реальной
// БД и открытие mismatch-алерта. Изменения откатываются транзакцией.
func TestRunnerPGIntegration(t *testing.T) {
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
		Name: "probe-int-" + suffix,
		Slug: "probe-int-" + suffix,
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
	notAfter := time.Now().UTC().Add(90 * 24 * time.Hour)
	otherFingerprint := strings.Repeat("ab", 32)
	certificate, err := queries.CreateImportedCertificate(ctx, store.CreateImportedCertificateParams{
		OrgID:             org.ID,
		TeamID:            team.ID,
		PrimaryDomain:     "probe-" + suffix + ".example.com",
		Sans:              []string{"probe-" + suffix + ".example.com"},
		NotBefore:         pgtype.Timestamptz{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
		NotAfter:          pgtype.Timestamptz{Time: notAfter, Valid: true},
		FingerprintSha256: &otherFingerprint,
		NextRenewalAt:     pgtype.Timestamptz{Time: notAfter.Add(-30 * 24 * time.Hour), Valid: true},
	})
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer server.Close()
	target := serverTarget(t, server)
	probe, err := queries.CreateProbe(ctx, store.CreateProbeParams{
		OrgID:         org.ID,
		CertificateID: pgtype.UUID{Bytes: certificate.ID, Valid: true},
		Host:          target.Host,
		Port:          int32(target.Port), //nolint:gosec // тестовый порт.
		IntervalSec:   60,
	})
	if err != nil {
		t.Fatalf("create probe: %v", err)
	}

	claimed, err := queries.ClaimDueProbes(ctx, 1000)
	if err != nil {
		t.Fatalf("claim due probes: %v", err)
	}
	var row *store.ClaimDueProbesRow
	for i := range claimed {
		if claimed[i].ID == probe.ID {
			row = &claimed[i]
			break
		}
	}
	if row == nil {
		t.Fatal("created probe was not claimed")
	}

	alerter := &alerterStub{}
	runner := NewRunner(&PGRepository{queries: queries}, &TLSProber{Timeout: 2 * time.Second, AllowPrivate: true}, testLogger())
	runner.SetConcurrency(1)
	runner.SetAlerter(alerter)
	runner.checkOne(ctx, *row)

	updated, err := queries.GetProbeByID(ctx, probe.ID)
	if err != nil {
		t.Fatalf("get probe: %v", err)
	}
	if updated.Status == nil || *updated.Status != StatusMismatch {
		t.Fatalf("status = %v, want mismatch", updated.Status)
	}
	if updated.LastFingerprint == nil || len(*updated.LastFingerprint) != 64 {
		t.Fatalf("last_fingerprint = %v", updated.LastFingerprint)
	}
	if !updated.LastCheckedAt.Valid || !updated.LastNotAfter.Valid {
		t.Fatalf("timestamps are not set: %+v", updated)
	}
	if len(alerter.opened) != 1 || alerter.opened[0].Kind != alerts.KindMismatch {
		t.Fatalf("opened alerts = %+v, want one mismatch", alerter.opened)
	}
}
