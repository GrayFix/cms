package alerts

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/domain"
	"cms/internal/notify"
	"cms/internal/store"
)

// memoryRepo — in-memory Repository с той же семантикой дедупликации, что и
// частичный уникальный индекс alert_events_open_uniq.
type memoryRepo struct {
	byKey map[string]store.AlertEvent
	order []uuid.UUID
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{byKey: make(map[string]store.AlertEvent)}
}

func (r *memoryRepo) Create(_ context.Context, event Event) (bool, error) {
	if existing, ok := r.byKey[event.DedupKey]; ok && existing.Status == StatusOpen {
		return false, nil
	}
	alert := store.AlertEvent{
		ID:        uuid.New(),
		OrgID:     event.OrgID,
		Kind:      event.Kind,
		Severity:  event.Severity,
		DedupKey:  event.DedupKey,
		Status:    StatusOpen,
		Message:   event.Message,
		CreatedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}
	if event.CertificateID != nil {
		alert.CertificateID = pgtype.UUID{Bytes: *event.CertificateID, Valid: true}
	}
	if event.ProbeID != nil {
		alert.ProbeID = pgtype.UUID{Bytes: *event.ProbeID, Valid: true}
	}
	if event.ThresholdDays != nil {
		value := int32(*event.ThresholdDays)
		alert.ThresholdDays = &value
	}
	r.byKey[event.DedupKey] = alert
	return true, nil
}

func (r *memoryRepo) Resolve(_ context.Context, dedupKey string) (bool, error) {
	alert, ok := r.byKey[dedupKey]
	if !ok || alert.Status != StatusOpen {
		return false, nil
	}
	alert.Status = StatusResolved
	alert.ResolvedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
	r.byKey[dedupKey] = alert
	return true, nil
}

func (r *memoryRepo) ResolvePrefix(_ context.Context, prefix string) (int64, error) {
	var count int64
	for key, alert := range r.byKey {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix && alert.Status == StatusOpen {
			alert.Status = StatusResolved
			alert.ResolvedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
			r.byKey[key] = alert
			count++
		}
	}
	return count, nil
}

func (r *memoryRepo) List(_ context.Context, filter ListFilter) ([]store.AlertEvent, error) {
	out := make([]store.AlertEvent, 0)
	for _, alert := range r.byKey {
		if alert.OrgID != filter.OrgID {
			continue
		}
		if filter.Status != "" && alert.Status != filter.Status {
			continue
		}
		if filter.Kind != "" && alert.Kind != filter.Kind {
			continue
		}
		out = append(out, alert)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Time.After(out[j].CreatedAt.Time) })
	if filter.Limit > 0 && len(out) > int(filter.Limit) {
		out = out[:filter.Limit]
	}
	return out, nil
}

func (r *memoryRepo) ListAll(_ context.Context, status, kind string, limit int32) ([]store.ListAllAlertsRow, error) {
	out := make([]store.ListAllAlertsRow, 0)
	for _, alert := range r.byKey {
		if status != "" && alert.Status != status {
			continue
		}
		if kind != "" && alert.Kind != kind {
			continue
		}
		out = append(out, store.ListAllAlertsRow{
			ID: alert.ID, OrgID: alert.OrgID, Kind: alert.Kind, Severity: alert.Severity,
			DedupKey: alert.DedupKey, Status: alert.Status, Message: alert.Message,
			CreatedAt: alert.CreatedAt, OrgName: "org",
		})
	}
	if limit > 0 && len(out) > int(limit) {
		out = out[:limit]
	}
	return out, nil
}

func (r *memoryRepo) ListRecent(_ context.Context, limit int32) ([]store.ListRecentAlertsRow, error) {
	out := make([]store.ListRecentAlertsRow, 0, len(r.byKey))
	for _, alert := range r.byKey {
		out = append(out, store.ListRecentAlertsRow{
			ID: alert.ID, OrgID: alert.OrgID, Kind: alert.Kind, Severity: alert.Severity,
			DedupKey: alert.DedupKey, Status: alert.Status, Message: alert.Message,
			CreatedAt: alert.CreatedAt, OrgName: "org",
		})
	}
	if limit > 0 && len(out) > int(limit) {
		out = out[:limit]
	}
	return out, nil
}

func (r *memoryRepo) GetByID(_ context.Context, orgID, id uuid.UUID) (store.AlertEvent, error) {
	for _, alert := range r.byKey {
		if alert.ID == id && alert.OrgID == orgID {
			return alert, nil
		}
	}
	return store.AlertEvent{}, domain.NotFound("alert_not_found", "alert not found")
}

func (r *memoryRepo) ResolveByID(_ context.Context, orgID, id uuid.UUID) (bool, error) {
	for key, alert := range r.byKey {
		if alert.ID == id && alert.OrgID == orgID && alert.Status == StatusOpen {
			alert.Status = StatusResolved
			alert.ResolvedAt = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
			r.byKey[key] = alert
			return true, nil
		}
	}
	return false, nil
}

func (r *memoryRepo) CountOpen(context.Context) (int64, error) {
	var count int64
	for _, alert := range r.byKey {
		if alert.Status == StatusOpen {
			count++
		}
	}
	return count, nil
}

func (r *memoryRepo) CountOpenByKind(context.Context) (map[string]int64, error) {
	counts := make(map[string]int64)
	for _, alert := range r.byKey {
		if alert.Status == StatusOpen {
			counts[alert.Kind]++
		}
	}
	return counts, nil
}

// notifierStub запоминает уведомления и может вернуть ошибку.
type notifierStub struct {
	messages []notify.Message
	err      error
}

func (f *notifierStub) Send(_ context.Context, message notify.Message) error {
	f.messages = append(f.messages, message)
	return f.err
}

// testService собирает сервис с in-memory репозиторием.
func testService(t *testing.T, notifier Notifier) (*Service, *memoryRepo) {
	t.Helper()
	repo := newMemoryRepo()
	return NewService(repo, notifier, slog.New(slog.NewTextHandler(io.Discard, nil))), repo
}

// TestOpenDeduplicatesAndResolve проверяет дедупликацию и повторный resolve.
func TestOpenDeduplicatesAndResolve(t *testing.T) {
	notifier := &notifierStub{}
	service, _ := testService(t, notifier)
	service.SetEmailTo([]string{"ops@example.com"})
	orgID, certificateID := uuid.New(), uuid.New()
	event := Event{
		OrgID: orgID, CertificateID: &certificateID, Kind: KindExpiry,
		DedupKey: ExpiryKey(certificateID, 30), Message: "expires soon",
	}

	if err := service.Open(context.Background(), event); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := service.Open(context.Background(), event); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if len(notifier.messages) != 1 {
		t.Fatalf("notifications = %d, want 1", len(notifier.messages))
	}
	if got := notifier.messages[0].To; len(got) != 1 || got[0] != "ops@example.com" {
		t.Errorf("alert recipients = %v", got)
	}

	if err := service.Resolve(context.Background(), event.DedupKey); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := service.Resolve(context.Background(), event.DedupKey); err != nil {
		t.Fatalf("second Resolve: %v", err)
	}
	if err := service.Open(context.Background(), event); err != nil {
		t.Fatalf("Open after resolve: %v", err)
	}
	if len(notifier.messages) != 2 {
		t.Fatalf("notifications after resolve+open = %d, want 2", len(notifier.messages))
	}
}

// TestNotifierErrorDoesNotCancelAlert проверяет, что сбой канала не отменяет
// сохранённый алерт.
func TestNotifierErrorDoesNotCancelAlert(t *testing.T) {
	notifier := &notifierStub{err: errors.New("smtp: connection failed")}
	service, repo := testService(t, notifier)
	orgID, probeID := uuid.New(), uuid.New()

	err := service.Open(context.Background(), Event{
		OrgID: orgID, ProbeID: &probeID, Kind: KindProbeError,
		DedupKey: ProbeErrorKey(probeID), Message: "probe failed",
	})
	if err != nil {
		t.Fatalf("Open returned error: %v", err)
	}
	if len(notifier.messages) != 1 {
		t.Fatalf("notification attempts = %d, want 1", len(notifier.messages))
	}
	if len(repo.byKey) != 1 {
		t.Fatalf("alerts = %d, want 1", len(repo.byKey))
	}
}

// TestOpenForOrg проверяет выборку открытых алертов организации.
func TestOpenForOrg(t *testing.T) {
	service, repo := testService(t, nil)
	orgID, certificateID := uuid.New(), uuid.New()

	_, _ = repo.Create(context.Background(), Event{
		OrgID: orgID, CertificateID: &certificateID, Kind: KindRenewalFailed,
		DedupKey: RenewalFailedKey(certificateID), Severity: SeverityCritical,
	})
	_, _ = repo.Create(context.Background(), Event{
		OrgID: uuid.New(), CertificateID: &certificateID, Kind: KindExpiry,
		DedupKey: ExpiryKey(certificateID, 7),
	})

	events, err := service.OpenForOrg(context.Background(), orgID)
	if err != nil {
		t.Fatalf("OpenForOrg: %v", err)
	}
	if len(events) != 1 || events[0].Kind != KindRenewalFailed {
		t.Fatalf("events = %+v, want one renewal_failed", events)
	}
}

// TestOpenRejectsInvalidEvent проверяет обязательные поля.
func TestOpenRejectsInvalidEvent(t *testing.T) {
	service, _ := testService(t, nil)
	cases := []Event{
		{Kind: KindExpiry, DedupKey: "x"},
		{OrgID: uuid.New(), Kind: "unknown", DedupKey: "x"},
		{OrgID: uuid.New(), Kind: KindExpiry},
	}
	for _, event := range cases {
		if err := service.Open(context.Background(), event); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("event %+v: error = %v, want validation", event, err)
		}
	}
}

// TestResolveExpiryPrefix закрывает только expiry-алерты сертификата.
func TestResolveExpiryPrefix(t *testing.T) {
	service, repo := testService(t, nil)
	orgID, certificateID := uuid.New(), uuid.New()
	for _, threshold := range []int{30, 7} {
		_, _ = repo.Create(context.Background(), Event{
			OrgID: orgID, CertificateID: &certificateID, Kind: KindExpiry,
			DedupKey: ExpiryKey(certificateID, threshold),
		})
	}
	_, _ = repo.Create(context.Background(), Event{
		OrgID: orgID, CertificateID: &certificateID, Kind: KindRenewalFailed,
		DedupKey: RenewalFailedKey(certificateID),
	})

	if err := service.ResolveExpiry(context.Background(), certificateID); err != nil {
		t.Fatalf("ResolveExpiry: %v", err)
	}
	counts, _ := repo.CountOpenByKind(context.Background())
	if got := counts[KindExpiry]; got != 0 {
		t.Fatalf("open expiry alerts = %d, want 0", got)
	}
	if got := counts[KindRenewalFailed]; got != 1 {
		t.Fatalf("open renewal_failed alerts = %d, want 1", got)
	}
}

// TestCountOpenByKind пустой репозиторий не падает.
func TestCountOpenByKind(t *testing.T) {
	service, _ := testService(t, nil)
	counts, err := service.CountOpenByKind(context.Background())
	if err != nil {
		t.Fatalf("CountOpenByKind: %v", err)
	}
	if len(counts) != 0 {
		t.Fatalf("counts = %v, want empty", counts)
	}
}
