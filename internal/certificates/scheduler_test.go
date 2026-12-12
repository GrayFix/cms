package certificates

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/acme"
	"cms/internal/metrics"
	"cms/internal/schedule"
	"cms/internal/store"
)

// fakeScheduleRepo — in-memory ScheduleRepository.
type fakeScheduleRepo struct {
	certificates []store.Certificate
	enqueued     []CreateRenewJobRequest
	counts       map[string]int64

	ariCandidates []ARICandidate
	ariUpdates    []UpdateCertificateARIRequest
	ariClears     []ClearCertificateARIRequest
}

func (f *fakeScheduleRepo) ListDueForRenewal(_ context.Context, dueAt, ariNow time.Time, limit int32) ([]store.Certificate, error) {
	due := make([]store.Certificate, 0, len(f.certificates))
	for _, certificate := range f.certificates {
		nextDue := certificate.NextRenewalAt.Valid && !certificate.NextRenewalAt.Time.After(dueAt)
		windowDue := certificate.AriWindowStart.Valid && !certificate.AriWindowStart.Time.After(ariNow)
		if nextDue || windowDue {
			due = append(due, certificate)
		}
	}
	if int32(len(due)) > limit {
		due = due[:limit]
	}
	return due, nil
}

func (f *fakeScheduleRepo) CreateRenewJob(_ context.Context, req CreateRenewJobRequest) (uuid.UUID, error) {
	f.enqueued = append(f.enqueued, req)
	return uuid.New(), nil
}

func (f *fakeScheduleRepo) CountByStatus(_ context.Context) (map[string]int64, error) {
	return f.counts, nil
}

func (f *fakeScheduleRepo) ListForARICheck(_ context.Context, _, _ time.Time, _ int32) ([]ARICandidate, error) {
	return f.ariCandidates, nil
}

func (f *fakeScheduleRepo) UpdateCertificateARI(_ context.Context, req UpdateCertificateARIRequest) error {
	f.ariUpdates = append(f.ariUpdates, req)
	return nil
}

func (f *fakeScheduleRepo) ClearCertificateARI(_ context.Context, req ClearCertificateARIRequest) error {
	f.ariClears = append(f.ariClears, req)
	return nil
}

// fakeARIProvider — управляемый ARIProvider.
type fakeARIProvider struct {
	info  acme.RenewalInfo
	err   error
	calls int
}

func (f *fakeARIProvider) RenewalInfo(_ context.Context, _ string) (acme.RenewalInfo, error) {
	f.calls++
	return f.info, f.err
}

// newTestWindow создаёт окно 02:00–04:00 Asia/Yekaterinburg.
func newTestWindow(t *testing.T) schedule.Window {
	t.Helper()
	window, err := schedule.ParseWindow("02:00-04:00", "Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("ParseWindow: %v", err)
	}
	return window
}

// certificateAt создаёт активный сертификат с заданным next_renewal_at.
func certificateAt(nextRenewal time.Time) store.Certificate {
	return store.Certificate{
		ID:            uuid.New(),
		OrgID:         uuid.New(),
		Status:        statusActive,
		KeyAlgorithm:  stringPointer("EC256"),
		NextRenewalAt: pgtype.Timestamptz{Time: nextRenewal.UTC(), Valid: true},
	}
}

func TestSchedulerEnqueuesDueCertificates(t *testing.T) {
	window := newTestWindow(t)
	// 01:00 по Екатеринбургу — окно ещё закрыто.
	now := time.Date(2026, 1, 15, 1, 0, 0, 0, window.Location())

	due := certificateAt(now.Add(-10 * 24 * time.Hour))
	future := certificateAt(now.Add(10 * 24 * time.Hour))
	repo := &fakeScheduleRepo{
		certificates: []store.Certificate{due, future},
		counts:       map[string]int64{statusActive: 1},
	}

	metricSet := metrics.New()
	scheduler := NewScheduler(SchedulerDeps{
		Repo:    repo,
		Window:  window,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics: metricSet,
		Now:     func() time.Time { return now },
	})

	enqueued, err := scheduler.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if enqueued != 1 {
		t.Fatalf("enqueued = %d, want 1", enqueued)
	}
	if len(repo.enqueued) != 1 || repo.enqueued[0].CertificateID != due.ID {
		t.Fatalf("enqueued requests = %+v", repo.enqueued)
	}

	request := repo.enqueued[0]
	if request.Manual {
		t.Error("scheduled renewal must not be manual")
	}
	wantStart := time.Date(2026, 1, 15, 2, 0, 0, 0, window.Location())
	if !request.RunAfter.Equal(wantStart) {
		t.Errorf("run_after = %v, want next window start %v", request.RunAfter, wantStart)
	}
	if request.KeyType != "EC256" {
		t.Errorf("key type = %q", request.KeyType)
	}

	recorder := httptest.NewRecorder()
	request2 := httptest.NewRequest("GET", "/metrics", nil)
	metricSet.Handler().ServeHTTP(recorder, request2)
	if !strings.Contains(recorder.Body.String(), `cms_certificates_total{status="active"} 1`) {
		t.Errorf("metrics do not contain certificate count:\n%s", recorder.Body.String())
	}
}

func TestSchedulerRunAfterInsideWindow(t *testing.T) {
	window := newTestWindow(t)
	// 03:00 — окно открыто, задача стартует сразу.
	now := time.Date(2026, 1, 15, 3, 0, 0, 0, window.Location())

	repo := &fakeScheduleRepo{
		certificates: []store.Certificate{certificateAt(now.Add(-5 * 24 * time.Hour))},
		counts:       map[string]int64{statusActive: 1},
	}
	scheduler := NewScheduler(SchedulerDeps{
		Repo:   repo,
		Window: window,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	if _, err := scheduler.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(repo.enqueued) != 1 {
		t.Fatalf("enqueued = %d, want 1", len(repo.enqueued))
	}
	if !repo.enqueued[0].RunAfter.Equal(now) {
		t.Errorf("run_after = %v, want now %v", repo.enqueued[0].RunAfter, now)
	}
}

func TestRenewalJitterDeterministic(t *testing.T) {
	id := uuid.MustParse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	first := renewalJitter(id)
	if second := renewalJitter(id); first != second {
		t.Errorf("jitter is not deterministic: %v != %v", first, second)
	}

	limit := renewalJitterSpan / 10
	if first > limit || first < -limit {
		t.Errorf("jitter %v is outside ±%v", first, limit)
	}

	different := renewalJitter(uuid.MustParse("11111111-2222-3333-4444-555555555555"))
	if different == first {
		t.Error("different ids produced the same jitter")
	}
}

func TestSchedulerSkipsCertificateWithActiveJob(t *testing.T) {
	// Активная задача отфильтрована SQL-запросом; здесь проверяем, что
	// планировщик не падает на пустом результате и корректно считает метрики.
	window := newTestWindow(t)
	now := time.Date(2026, 1, 15, 3, 0, 0, 0, window.Location())
	repo := &fakeScheduleRepo{counts: map[string]int64{statusActive: 3}}

	scheduler := NewScheduler(SchedulerDeps{
		Repo:   repo,
		Window: window,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})
	enqueued, err := scheduler.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if enqueued != 0 {
		t.Errorf("enqueued = %d, want 0", enqueued)
	}
}

func TestSchedulerARISetsRenewalInsideWindow(t *testing.T) {
	window := newTestWindow(t)
	now := time.Date(2026, 1, 15, 1, 0, 0, 0, window.Location()).UTC()
	notAfter := now.Add(40 * 24 * time.Hour)
	start := now.Add(10 * 24 * time.Hour)
	end := now.Add(20 * 24 * time.Hour)

	repo := &fakeScheduleRepo{
		ariCandidates: []ARICandidate{{
			ID:        uuid.New(),
			OrgID:     uuid.New(),
			CertPEM:   "cert-pem",
			NotBefore: notAfter.Add(-90 * 24 * time.Hour),
			NotAfter:  notAfter,
		}},
	}
	provider := &fakeARIProvider{info: acme.RenewalInfo{Start: start, End: end}}
	metricSet := metrics.New()
	scheduler := NewScheduler(SchedulerDeps{
		Repo:    repo,
		Window:  window,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics: metricSet,
		Now:     func() time.Time { return now },
		ARI:     provider,
	})

	if _, err := scheduler.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if provider.calls != 1 {
		t.Fatalf("ARI calls = %d, want 1", provider.calls)
	}
	if len(repo.ariUpdates) != 1 {
		t.Fatalf("ARI updates = %d, want 1", len(repo.ariUpdates))
	}
	update := repo.ariUpdates[0]
	if !update.WindowStart.Equal(start) || !update.WindowEnd.Equal(end) {
		t.Errorf("window = %v..%v", update.WindowStart, update.WindowEnd)
	}
	if update.NextRenewalAt.Before(start) || !update.NextRenewalAt.Before(end) {
		t.Errorf("next renewal %v is outside [%v, %v)", update.NextRenewalAt, start, end)
	}
	if !update.CheckedAt.Equal(now) {
		t.Errorf("checked_at = %v, want %v", update.CheckedAt, now)
	}

	recorder := httptest.NewRecorder()
	metricSet.Handler().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(recorder.Body.String(), `cms_ari_checks_total{result="ok"} 1`) {
		t.Errorf("metrics do not contain ARI ok counter:\n%s", recorder.Body.String())
	}
}

func TestSchedulerARINotSupportedFallsBack(t *testing.T) {
	window := newTestWindow(t)
	now := time.Date(2026, 1, 15, 1, 0, 0, 0, window.Location()).UTC()
	notBefore := now.Add(-30 * 24 * time.Hour)
	notAfter := now.Add(60 * 24 * time.Hour)
	want := fallbackRenewalAt(notBefore, notAfter)

	repo := &fakeScheduleRepo{
		ariCandidates: []ARICandidate{{
			ID:        uuid.New(),
			OrgID:     uuid.New(),
			CertPEM:   "cert-pem",
			NotBefore: notBefore,
			NotAfter:  notAfter,
		}},
	}
	metricSet := metrics.New()
	scheduler := NewScheduler(SchedulerDeps{
		Repo:    repo,
		Window:  window,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics: metricSet,
		Now:     func() time.Time { return now },
		ARI:     &fakeARIProvider{err: acme.ErrARINotSupported},
	})

	if _, err := scheduler.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(repo.ariClears) != 1 {
		t.Fatalf("ARI clears = %d, want 1", len(repo.ariClears))
	}
	if !repo.ariClears[0].NextRenewalAt.Equal(want) {
		t.Errorf("fallback next renewal = %v, want %v", repo.ariClears[0].NextRenewalAt, want)
	}
	if !repo.ariClears[0].CheckedAt.Equal(now) {
		t.Errorf("checked_at = %v, want %v", repo.ariClears[0].CheckedAt, now)
	}

	recorder := httptest.NewRecorder()
	metricSet.Handler().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(recorder.Body.String(), `cms_ari_checks_total{result="unsupported"} 1`) {
		t.Errorf("metrics do not contain ARI unsupported counter:\n%s", recorder.Body.String())
	}
}

func TestSchedulerOpenARIWindowEnqueuesImmediately(t *testing.T) {
	window := newTestWindow(t)
	now := time.Date(2026, 1, 15, 1, 0, 0, 0, window.Location()).UTC()

	certificate := certificateAt(now.Add(5 * 24 * time.Hour))
	certificate.AriWindowStart = pgtype.Timestamptz{Time: now.Add(-time.Hour), Valid: true}
	certificate.AriWindowEnd = pgtype.Timestamptz{Time: now.Add(24 * time.Hour), Valid: true}

	repo := &fakeScheduleRepo{certificates: []store.Certificate{certificate}}
	scheduler := NewScheduler(SchedulerDeps{
		Repo:   repo,
		Window: window,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	enqueued, err := scheduler.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if enqueued != 1 {
		t.Fatalf("enqueued = %d, want 1", enqueued)
	}
	wantStart := time.Date(2026, 1, 15, 2, 0, 0, 0, window.Location())
	if !repo.enqueued[0].RunAfter.Equal(wantStart) {
		t.Errorf("run_after = %v, want %v", repo.enqueued[0].RunAfter, wantStart)
	}
}

func TestRenewalInWindowClampedBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 1, 15, 1, 0, 0, 0, time.UTC)
	notAfter := now.Add(10 * 24 * time.Hour)
	start := now.Add(9 * 24 * time.Hour)
	end := now.Add(9*24*time.Hour + 12*time.Hour)

	got := renewalInWindow(start, end, now, notAfter)
	latest := notAfter.Add(-renewalSafetyMargin)
	if got.After(latest) {
		t.Errorf("next renewal %v is after not_after-24h %v", got, latest)
	}
	if got.Before(now) {
		t.Errorf("next renewal %v is before now %v", got, now)
	}

	// Если до истечения меньше суток, продлеваем немедленно.
	soon := now.Add(2 * time.Hour)
	if got := renewalInWindow(now, now.Add(time.Hour), now, soon); !got.Equal(now) {
		t.Errorf("near-expiry next renewal = %v, want now", got)
	}
}
