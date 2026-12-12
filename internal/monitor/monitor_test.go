package monitor

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/alerts"
	"cms/internal/schedule"
	"cms/internal/store"
)

// monitorRepoStub — фейковый Repository.
type monitorRepoStub struct {
	certs       []store.ListExpiryCandidatesRow
	jobs        []store.ListOverdueQueuedJobsRow
	updates     map[uuid.UUID]string
	expiring30  int64
	expiring7   int64
	probeErrors int64
	nearest     []store.ListNearestExpirationsRow
	countedDays []int32
}

func newMonitorRepo() *monitorRepoStub {
	return &monitorRepoStub{updates: make(map[uuid.UUID]string)}
}

func (f *monitorRepoStub) ListExpiryCandidates(context.Context, int32) ([]store.ListExpiryCandidatesRow, error) {
	return f.certs, nil
}

func (f *monitorRepoStub) UpdateCertificateStatus(_ context.Context, id uuid.UUID, status string) error {
	f.updates[id] = status
	return nil
}

func (f *monitorRepoStub) ListOverdueQueuedJobs(context.Context, time.Time, int32) ([]store.ListOverdueQueuedJobsRow, error) {
	return f.jobs, nil
}

func (f *monitorRepoStub) CountCertificatesExpiringWithin(_ context.Context, days int32) (int64, error) {
	f.countedDays = append(f.countedDays, days)
	if days == 7 {
		return f.expiring7, nil
	}
	return f.expiring30, nil
}

func (f *monitorRepoStub) CountProbeErrors(context.Context) (int64, error) {
	return f.probeErrors, nil
}

func (f *monitorRepoStub) ListNearestExpirations(context.Context, int32) ([]store.ListNearestExpirationsRow, error) {
	return f.nearest, nil
}

// monitorAlerterStub запоминает вызовы алертов.
type monitorAlerterStub struct {
	expiry []struct {
		certificateID uuid.UUID
		days          int
		threshold     int
	}
	events []alerts.Event
	open   int64
	recent []store.ListRecentAlertsRow
}

func (f *monitorAlerterStub) OpenExpiry(_ context.Context, _, certificateID uuid.UUID, _ string, days, threshold int) error {
	f.expiry = append(f.expiry, struct {
		certificateID uuid.UUID
		days          int
		threshold     int
	}{certificateID, days, threshold})
	return nil
}

func (f *monitorAlerterStub) Open(_ context.Context, event alerts.Event) error {
	f.events = append(f.events, event)
	return nil
}

func (f *monitorAlerterStub) CountOpen(context.Context) (int64, error) {
	return f.open, nil
}

func (f *monitorAlerterStub) ListRecent(context.Context, int32) ([]store.ListRecentAlertsRow, error) {
	return f.recent, nil
}

// TestRunOnceThresholds проверяет пороги 30/14/7/3/1 и статус expiring.
func TestRunOnceThresholds(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	certificateID := uuid.New()
	repo := newMonitorRepo()
	repo.certs = []store.ListExpiryCandidatesRow{{
		ID:            certificateID,
		OrgID:         uuid.New(),
		PrimaryDomain: "example.com",
		NotAfter:      pgtype.Timestamptz{Time: now.Add(10 * 24 * time.Hour), Valid: true},
		Status:        "active",
	}}
	alerter := &monitorAlerterStub{}
	service := NewService(Deps{
		Repo:       repo,
		Alerts:     alerter,
		Thresholds: []int{30, 14, 7, 3, 1},
		Now:        func() time.Time { return now },
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	if err := service.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(alerter.expiry) != 2 {
		t.Fatalf("expiry alerts = %d, want 2 (30 and 14)", len(alerter.expiry))
	}
	if alerter.expiry[0].threshold != 30 || alerter.expiry[1].threshold != 14 {
		t.Fatalf("thresholds = %d/%d, want 30/14", alerter.expiry[0].threshold, alerter.expiry[1].threshold)
	}
	if got := repo.updates[certificateID]; got != "expiring" {
		t.Fatalf("status = %q, want expiring", got)
	}
}

// TestRunOnceExpired проверяет expired и все пороги.
func TestRunOnceExpired(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	certificateID := uuid.New()
	repo := newMonitorRepo()
	repo.certs = []store.ListExpiryCandidatesRow{{
		ID: certificateID, OrgID: uuid.New(), PrimaryDomain: "expired.example.com",
		NotAfter: pgtype.Timestamptz{Time: now.Add(-2 * 24 * time.Hour), Valid: true},
		Status:   "expiring",
	}}
	alerter := &monitorAlerterStub{}
	service := NewService(Deps{
		Repo: repo, Alerts: alerter, Thresholds: []int{30, 14, 7, 3, 1},
		Now: func() time.Time { return now },
	})

	if err := service.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(alerter.expiry) != 5 {
		t.Fatalf("expiry alerts = %d, want 5", len(alerter.expiry))
	}
	if got := repo.updates[certificateID]; got != "expired" {
		t.Fatalf("status = %q, want expired", got)
	}
}

// TestRunOnceActiveNoAlerts проверяет, что дальний сертификат не алертит.
func TestRunOnceActiveNoAlerts(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	certificateID := uuid.New()
	repo := newMonitorRepo()
	repo.certs = []store.ListExpiryCandidatesRow{{
		ID: certificateID, OrgID: uuid.New(), PrimaryDomain: "ok.example.com",
		NotAfter: pgtype.Timestamptz{Time: now.Add(60 * 24 * time.Hour), Valid: true},
		Status:   "expiring",
	}}
	alerter := &monitorAlerterStub{}
	service := NewService(Deps{
		Repo: repo, Alerts: alerter, Thresholds: []int{30, 14, 7, 3, 1},
		Now: func() time.Time { return now },
	})

	if err := service.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(alerter.expiry) != 0 {
		t.Fatalf("expiry alerts = %d, want 0", len(alerter.expiry))
	}
	if got := repo.updates[certificateID]; got != "active" {
		t.Fatalf("status = %q, want active", got)
	}
}

// TestWindowMissed проверяет алерт для run_after вне окна.
func TestWindowMissed(t *testing.T) {
	location, err := time.LoadLocation("Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("load location: %v", err)
	}
	window, err := schedule.ParseWindow("02:00-04:00", "Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("ParseWindow: %v", err)
	}
	now := time.Date(2026, 12, 8, 6, 0, 0, 0, location)
	jobID, certificateID := uuid.New(), uuid.New()
	repo := newMonitorRepo()
	repo.jobs = []store.ListOverdueQueuedJobsRow{{
		ID: jobID, OrgID: uuid.New(), CertificateID: certificateID,
		RunAfter: pgtype.Timestamptz{Time: time.Date(2026, 12, 8, 5, 0, 0, 0, location), Valid: true},
	}}
	alerter := &monitorAlerterStub{}
	service := NewService(Deps{
		Repo: repo, Alerts: alerter, Window: window, Thresholds: []int{30},
		Now: func() time.Time { return now },
	})

	if err := service.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(alerter.events) != 1 || alerter.events[0].Kind != alerts.KindWindowMissed {
		t.Fatalf("events = %+v, want one window_missed", alerter.events)
	}
	if got := alerter.events[0].DedupKey; got != alerts.WindowMissedKey(jobID) {
		t.Fatalf("dedup_key = %q", got)
	}
}

// TestStats проверяет карточки и списки дашборда.
func TestStats(t *testing.T) {
	repo := newMonitorRepo()
	repo.expiring30 = 4
	repo.expiring7 = 2
	repo.probeErrors = 1
	repo.nearest = []store.ListNearestExpirationsRow{{ID: uuid.New(), PrimaryDomain: "a.example.com", OrgName: "org"}}
	alerter := &monitorAlerterStub{open: 3, recent: []store.ListRecentAlertsRow{{Kind: alerts.KindExpiry}}}
	service := NewService(Deps{Repo: repo, Alerts: alerter, Thresholds: []int{30}})

	stats, err := service.Stats(context.Background())
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Expiring30 != 4 || stats.Expiring7 != 2 || stats.ProbeErrors != 1 || stats.OpenAlerts != 3 {
		t.Fatalf("stats = %+v", stats)
	}
	if len(stats.Nearest) != 1 || len(stats.RecentAlerts) != 1 {
		t.Fatalf("lists = %d/%d, want 1/1", len(stats.Nearest), len(stats.RecentAlerts))
	}
}

// TestDaysUntil проверяет округление вниз и отрицательные значения.
func TestDaysUntil(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		notAfter time.Time
		want     int
	}{
		{now.Add(30 * 24 * time.Hour), 30},
		{now.Add(30*24*time.Hour - time.Minute), 29},
		{now.Add(-time.Minute), -1},
		{now, 0},
	}
	for _, test := range tests {
		if got := daysUntil(test.notAfter, now); got != test.want {
			t.Errorf("daysUntil(%s) = %d, want %d", test.notAfter, got, test.want)
		}
	}
}
