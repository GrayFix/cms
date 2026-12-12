package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/alerts"
	"cms/internal/domain"
	"cms/internal/store"
)

// testLogger возвращает тихий логгер.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// serverTarget строит Target по адресу httptest-сервера.
func serverTarget(t *testing.T, server *httptest.Server) Target {
	t.Helper()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	host, port, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatalf("split host: %v", err)
	}
	return Target{
		ID:       uuid.New(),
		OrgID:    uuid.New(),
		Host:     host,
		Port:     parsePort(t, port),
		Interval: time.Hour,
	}
}

// x509Pool собирает пул корней с одним сертификатом.
func x509Pool(cert *x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

// parsePort переводит строку порта в int.
func parsePort(t *testing.T, raw string) int {
	t.Helper()
	value, err := net.LookupPort("tcp", raw)
	if err != nil {
		t.Fatalf("lookup port %q: %v", raw, err)
	}
	return value
}

// TestTLSProberReadsCertificate проверяет успешный handshake и отпечаток.
func TestTLSProberReadsCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	prober := NewTLSProber(2 * time.Second)
	prober.AllowPrivate = true
	result := prober.Check(context.Background(), serverTarget(t, server))

	if result.Error != "" {
		t.Fatalf("Check error = %q, want success: %v", result.Error, result.Error)
	}
	if len(result.Fingerprint) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex chars", result.Fingerprint)
	}
	if result.NotAfter.IsZero() {
		t.Fatal("NotAfter is zero")
	}
	if result.Verified {
		t.Fatal("self-signed certificate must not verify against system roots")
	}
}

// TestTLSProberVerifiedWithRoots проверяет Verified при доверенном корне.
func TestTLSProberVerifiedWithRoots(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer server.Close()

	roots := x509Pool(server.Certificate())
	prober := NewTLSProber(2 * time.Second)
	prober.AllowPrivate = true
	prober.Roots = roots
	result := prober.Check(context.Background(), serverTarget(t, server))

	if result.Error != "" {
		t.Fatalf("Check error = %q", result.Error)
	}
	if !result.Verified {
		t.Fatal("Verified = false with the server certificate as root")
	}
}

// TestTLSProberConnectionError проверяет классификацию connect.
func TestTLSProberConnectionError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	address := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()

	prober := NewTLSProber(2 * time.Second)
	prober.AllowPrivate = true
	result := prober.Check(context.Background(), Target{
		Host: "127.0.0.1", Port: address.Port, Interval: time.Minute,
	})

	if result.Error == "" {
		t.Fatal("expected an error for a closed port")
	}
	if result.Reason != ReasonConnect {
		t.Fatalf("Reason = %q, want %q (error: %s)", result.Reason, ReasonConnect, result.Error)
	}
}

// TestTLSProberTimeout проверяет классификацию timeout.
func TestTLSProberTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	// Соединение принимается backlog'ом, но handshake не начинается.
	port := listener.Addr().(*net.TCPAddr).Port

	prober := NewTLSProber(150 * time.Millisecond)
	prober.AllowPrivate = true
	result := prober.Check(context.Background(), Target{
		Host: "127.0.0.1", Port: port, Interval: time.Minute,
	})

	if result.Error == "" {
		t.Fatal("expected a timeout")
	}
	if result.Reason != ReasonTimeout {
		t.Fatalf("Reason = %q, want %q (error: %s)", result.Reason, ReasonTimeout, result.Error)
	}
}

// TestTLSProberRejectsPrivateByDefault проверяет SSRF-защиту.
func TestTLSProberRejectsPrivateByDefault(t *testing.T) {
	prober := NewTLSProber(time.Second)
	result := prober.Check(context.Background(), Target{Host: "127.0.0.1", Port: 443})
	if result.Error == "" {
		t.Fatal("probe of 127.0.0.1 must fail without AllowPrivate")
	}
}

// TestEvaluateStatus проверяет приоритеты статусов.
func TestEvaluateStatus(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	soon := now.Add(10 * 24 * time.Hour)
	far := now.Add(90 * 24 * time.Hour)
	fingerprint := "aa"

	tests := []struct {
		name   string
		result Result
		row    store.ClaimDueProbesRow
		want   string
	}{
		{"error wins", Result{Error: "boom", Fingerprint: "bb"}, store.ClaimDueProbesRow{CertificateFingerprint: &fingerprint}, StatusError},
		{"mismatch", Result{Fingerprint: "bb", NotAfter: far}, store.ClaimDueProbesRow{CertificateFingerprint: &fingerprint}, StatusMismatch},
		{"expiring", Result{Fingerprint: "aa", NotAfter: soon}, store.ClaimDueProbesRow{CertificateFingerprint: &fingerprint}, StatusExpiring},
		{"ok", Result{Fingerprint: "aa", NotAfter: far}, store.ClaimDueProbesRow{CertificateFingerprint: &fingerprint}, StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := evaluateStatus(test.result, test.row, now, 30); got != test.want {
				t.Fatalf("status = %q, want %q", got, test.want)
			}
		})
	}
}

// runnerRepoStub — фейковый RunnerRepository.
type runnerRepoStub struct {
	rows    []store.ClaimDueProbesRow
	updates []UpdateResult
}

func (f *runnerRepoStub) ClaimDue(_ context.Context, _ int32) ([]store.ClaimDueProbesRow, error) {
	return f.rows, nil
}

func (f *runnerRepoStub) UpdateResult(_ context.Context, result UpdateResult) error {
	f.updates = append(f.updates, result)
	return nil
}

// proberStub возвращает заранее заданный результат.
type proberStub struct {
	result Result
}

func (f *proberStub) Check(_ context.Context, _ Target) Result {
	return f.result
}

// alerterStub запоминает открытые и закрытые алерты.
type alerterStub struct {
	opened   []alerts.Event
	resolved []string
}

func (f *alerterStub) Open(_ context.Context, event alerts.Event) error {
	f.opened = append(f.opened, event)
	return nil
}

func (f *alerterStub) Resolve(_ context.Context, dedupKey string) error {
	f.resolved = append(f.resolved, dedupKey)
	return nil
}

// TestRunnerMismatch проверяет статус mismatch и алерт.
func TestRunnerMismatch(t *testing.T) {
	now := time.Now().UTC()
	certificateID := uuid.New()
	fingerprint := "aa"
	repo := &runnerRepoStub{rows: []store.ClaimDueProbesRow{{
		ID:                     uuid.New(),
		OrgID:                  uuid.New(),
		CertificateID:          pgtype.UUID{Bytes: certificateID, Valid: true},
		Host:                   "example.com",
		Port:                   443,
		IntervalSec:            3600,
		CertificateFingerprint: &fingerprint,
	}}}
	runner := NewRunner(repo, &proberStub{result: Result{
		CheckedAt:   now,
		NotAfter:    now.Add(90 * 24 * time.Hour),
		Fingerprint: "bb",
	}}, testLogger())
	alerter := &alerterStub{}
	runner.SetAlerter(alerter)
	runner.SetConcurrency(1)

	if _, err := runner.processBatch(context.Background(), 10); err != nil {
		t.Fatalf("processBatch: %v", err)
	}
	if len(repo.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(repo.updates))
	}
	if repo.updates[0].Status != StatusMismatch {
		t.Fatalf("status = %q, want %q", repo.updates[0].Status, StatusMismatch)
	}
	if len(alerter.opened) != 1 || alerter.opened[0].Kind != alerts.KindMismatch {
		t.Fatalf("opened = %+v, want one mismatch alert", alerter.opened)
	}
}

// TestRunnerDowntime проверяет накопление downtime и алерты ошибки/downtime.
func TestRunnerDowntime(t *testing.T) {
	now := time.Now().UTC()
	repo := &runnerRepoStub{rows: []store.ClaimDueProbesRow{{
		ID:                      uuid.New(),
		OrgID:                   uuid.New(),
		Host:                    "example.com",
		Port:                    443,
		IntervalSec:             60,
		PreviousCheckedAt:       pgtype.Timestamptz{Time: now.Add(-5 * time.Minute), Valid: true},
		PreviousDowntimeSeconds: 600,
	}}}
	runner := NewRunner(repo, &proberStub{result: Result{
		CheckedAt: now,
		Error:     "dial tcp: connection refused",
		Reason:    ReasonConnect,
	}}, testLogger())
	alerter := &alerterStub{}
	runner.SetAlerter(alerter)
	runner.SetConcurrency(1)
	runner.SetMaxDowntime(10 * time.Minute)

	if _, err := runner.processBatch(context.Background(), 10); err != nil {
		t.Fatalf("processBatch: %v", err)
	}
	if len(repo.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(repo.updates))
	}
	if got := repo.updates[0].DowntimeSeconds; got != 900 {
		t.Fatalf("downtime = %d, want 900", got)
	}
	if repo.updates[0].Status != StatusError {
		t.Fatalf("status = %q, want error", repo.updates[0].Status)
	}
	if len(alerter.opened) != 2 {
		t.Fatalf("opened = %d alerts, want probe_error and downtime", len(alerter.opened))
	}
}

// TestRunnerSuccessResolvesAlerts проверяет закрытие алертов после успеха.
func TestRunnerSuccessResolvesAlerts(t *testing.T) {
	now := time.Now().UTC()
	repo := &runnerRepoStub{rows: []store.ClaimDueProbesRow{{
		ID: uuid.New(), OrgID: uuid.New(), Host: "example.com", Port: 443, IntervalSec: 60,
	}}}
	runner := NewRunner(repo, &proberStub{result: Result{
		CheckedAt:   now,
		NotAfter:    now.Add(90 * 24 * time.Hour),
		Fingerprint: "aa",
	}}, testLogger())
	alerter := &alerterStub{}
	runner.SetAlerter(alerter)
	runner.SetConcurrency(1)

	if _, err := runner.processBatch(context.Background(), 10); err != nil {
		t.Fatalf("processBatch: %v", err)
	}
	if repo.updates[0].Status != StatusOK {
		t.Fatalf("status = %q, want ok", repo.updates[0].Status)
	}
	joined := strings.Join(alerter.resolved, ",")
	for _, key := range []string{"probe_error:", "mismatch:", "downtime:"} {
		if !strings.Contains(joined, key) {
			t.Errorf("resolved keys %v do not contain %s", alerter.resolved, key)
		}
	}
}

// crudRepoStub — фейковый CRUDRepository.
type crudRepoStub struct {
	created   CreateRequest
	certOrg   map[uuid.UUID]uuid.UUID
	createErr error
}

func (f *crudRepoStub) CreateProbe(_ context.Context, req CreateRequest) (store.Probe, error) {
	f.created = req
	if f.createErr != nil {
		return store.Probe{}, f.createErr
	}
	return store.Probe{
		ID: uuid.New(), OrgID: req.OrgID, Host: req.Host, Port: int32(req.Port),
		IntervalSec: int32(req.IntervalSec),
	}, nil
}

func (f *crudRepoStub) GetProbe(context.Context, uuid.UUID, uuid.UUID) (store.Probe, error) {
	return store.Probe{}, nil
}

func (f *crudRepoStub) ListProbes(context.Context, uuid.UUID, *uuid.UUID) ([]store.ListProbesRow, error) {
	return nil, nil
}

func (f *crudRepoStub) ListAllProbes(context.Context, int32) ([]store.ListAllProbesRow, error) {
	return nil, nil
}

func (f *crudRepoStub) DeleteProbe(context.Context, uuid.UUID, uuid.UUID) (bool, error) {
	return true, nil
}

func (f *crudRepoStub) CountProbeErrors(context.Context) (int64, error) { return 0, nil }

func (f *crudRepoStub) CertificateOrg(_ context.Context, id uuid.UUID) (uuid.UUID, error) {
	if orgID, ok := f.certOrg[id]; ok {
		return orgID, nil
	}
	return uuid.Nil, domain.NotFound("certificate_not_found", "certificate not found")
}

// TestServiceCreateDefaultsAndValidation проверяет валидацию и значения по умолчанию.
func TestServiceCreateDefaultsAndValidation(t *testing.T) {
	orgID := uuid.New()
	repo := &crudRepoStub{}
	service := NewService(repo)

	created, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, Host: "Example.COM", IntervalSec: 0,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if repo.created.Host != "example.com" || repo.created.Port != 443 || repo.created.IntervalSec != 3600 {
		t.Fatalf("created request = %+v, want normalized defaults", repo.created)
	}
	if created.OrgID != orgID {
		t.Fatalf("OrgID = %s, want %s", created.OrgID, orgID)
	}

	for _, host := range []string{"https://example.com", "example.com/path", "127.0.0.1", "localhost"} {
		if _, err := service.Create(context.Background(), CreateRequest{OrgID: orgID, Host: host}); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("host %q: error = %v, want validation", host, err)
		}
	}

	service.SetAllowPrivate(true)
	if _, err := service.Create(context.Background(), CreateRequest{OrgID: orgID, Host: "127.0.0.1"}); err != nil {
		t.Fatalf("private host with AllowPrivate: %v", err)
	}
}

// TestServiceCreateChecksCertificateOrg проверяет изоляцию организаций.
func TestServiceCreateChecksCertificateOrg(t *testing.T) {
	orgID, otherOrg := uuid.New(), uuid.New()
	certificateID := uuid.New()
	repo := &crudRepoStub{certOrg: map[uuid.UUID]uuid.UUID{certificateID: otherOrg}}
	service := NewService(repo)

	_, err := service.Create(context.Background(), CreateRequest{
		OrgID: orgID, CertificateID: &certificateID, Host: "example.com",
	})
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("error = %v, want not found", err)
	}
}
