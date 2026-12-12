package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/db"
	"cms/internal/migrate"
	"cms/internal/store"
)

// jobsTestTimeout ограничивает интеграционную проверку очереди.
const jobsTestTimeout = 60 * time.Second

func TestBackoff(t *testing.T) {
	tests := []struct {
		attempt int32
		want    time.Duration
	}{
		{0, time.Minute},
		{1, time.Minute},
		{2, 5 * time.Minute},
		{3, 15 * time.Minute},
		{4, 60 * time.Minute},
		{5, 60 * time.Minute},
	}
	for _, tt := range tests {
		if got := Backoff(tt.attempt); got != tt.want {
			t.Errorf("Backoff(%d) = %v, want %v", tt.attempt, got, tt.want)
		}
	}
}

func TestRunnerSucceeds(t *testing.T) {
	pool := jobsTestPool(t)
	q := store.New(pool)
	_, job := createQueuedJob(t, pool, "issue", 5, time.Now().Add(-time.Second))

	handled := make(chan Job, 1)
	r := NewRunner(pool, testLogger(), 1)
	r.pollInterval = 20 * time.Millisecond
	r.Register("issue", HandlerFunc(func(_ context.Context, got Job) error {
		select {
		case handled <- got:
		default:
		}
		return nil
	}))

	cancel, errCh := startRunner(t, r)
	t.Cleanup(func() { stopRunner(t, cancel, errCh) })

	select {
	case got := <-handled:
		if got.ID != job.ID {
			t.Errorf("job id = %s, want %s", got.ID, job.ID)
		}
		var payload map[string]string
		if err := json.Unmarshal(got.Payload, &payload); err != nil {
			t.Errorf("unmarshal payload: %v", err)
		}
		if payload["key_type"] != "ec256" {
			t.Errorf("payload = %s", got.Payload)
		}
		if got.Attempt != 1 {
			t.Errorf("attempt = %d, want 1", got.Attempt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler was not called")
	}

	finished := waitJob(t, q, job.ID, "succeeded", func(current store.CertificateJob) bool {
		return current.Status == statusSucceeded
	})
	if finished.LockedAt.Valid {
		t.Error("locked_at is set for finished job")
	}
}

func TestRunnerRetriesThenFails(t *testing.T) {
	pool := jobsTestPool(t)
	q := store.New(pool)
	_, job := createQueuedJob(t, pool, "renew", 2, time.Now().Add(-time.Second))

	var calls atomic.Int32
	r := NewRunner(pool, testLogger(), 1)
	r.pollInterval = 20 * time.Millisecond
	r.Register("renew", HandlerFunc(func(_ context.Context, _ Job) error {
		calls.Add(1)
		return errors.New("acme obtain failed")
	}))

	cancel, errCh := startRunner(t, r)
	t.Cleanup(func() { stopRunner(t, cancel, errCh) })

	first := waitJob(t, q, job.ID, "queued after first failure", func(current store.CertificateJob) bool {
		return current.Status == statusQueued && current.Attempts == 1 && current.LastError != nil
	})
	if !strings.Contains(*first.LastError, "acme obtain failed") {
		t.Errorf("last_error = %q", *first.LastError)
	}
	if first.LockedAt.Valid {
		t.Error("locked_at is set for queued job")
	}
	delay := time.Until(first.RunAfter.Time)
	if delay < 30*time.Second || delay > 2*time.Minute {
		t.Errorf("run_after delay = %v, want about 1m", delay)
	}

	// Возвращаем задачу в очередь немедленно, чтобы не ждать backoff.
	if _, err := pool.Exec(context.Background(), `UPDATE certificate_jobs SET run_after = now() WHERE id = $1`, job.ID); err != nil {
		t.Fatalf("force run_after: %v", err)
	}

	failed := waitJob(t, q, job.ID, "failed", func(current store.CertificateJob) bool {
		return current.Status == statusFailed
	})
	if failed.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", failed.Attempts)
	}
	if failed.LastError == nil || !strings.Contains(*failed.LastError, "acme obtain failed") {
		t.Errorf("last_error = %v", failed.LastError)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("handler calls = %d, want 2", got)
	}
}

func TestClaimJobsSkipsLockedRows(t *testing.T) {
	pool := jobsTestPool(t)
	q := store.New(pool)
	_, job := createQueuedJob(t, pool, "issue", 5, time.Now().Add(-time.Second))
	ctx := context.Background()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var lockedID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM certificate_jobs WHERE id = $1 FOR UPDATE`, job.ID).Scan(&lockedID); err != nil {
		t.Fatalf("lock job: %v", err)
	}

	claimed, err := q.ClaimJobs(ctx, store.ClaimJobsParams{Types: []string{"issue"}, BatchSize: 1})
	if err != nil {
		t.Fatalf("claim locked job: %v", err)
	}
	if len(claimed) != 0 {
		t.Fatalf("claimed %d locked jobs, want 0", len(claimed))
	}

	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}

	claimed, err = q.ClaimJobs(ctx, store.ClaimJobsParams{Types: []string{"issue"}, BatchSize: 1})
	if err != nil {
		t.Fatalf("claim job: %v", err)
	}
	if len(claimed) != 1 || claimed[0].ID != job.ID {
		t.Fatalf("claimed = %v, want job %s", claimed, job.ID)
	}
	if claimed[0].Status != "running" || claimed[0].Attempts != 1 || !claimed[0].LockedAt.Valid {
		t.Errorf("claimed job = status %s, attempts %d, locked_at %v",
			claimed[0].Status, claimed[0].Attempts, claimed[0].LockedAt)
	}
}

func TestRunnerRequeuesOnShutdown(t *testing.T) {
	pool := jobsTestPool(t)
	q := store.New(pool)
	_, job := createQueuedJob(t, pool, "issue", 5, time.Now().Add(-time.Second))

	started := make(chan struct{})
	var once sync.Once
	r := NewRunner(pool, testLogger(), 1)
	r.pollInterval = 20 * time.Millisecond
	r.Register("issue", HandlerFunc(func(ctx context.Context, _ Job) error {
		once.Do(func() { close(started) })
		<-ctx.Done()
		return ctx.Err()
	}))

	cancel, errCh := startRunner(t, r)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("handler was not called")
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runner did not stop")
	}

	released, err := q.GetJobByID(context.Background(), job.ID)
	if err != nil {
		t.Fatalf("GetJobByID: %v", err)
	}
	if released.Status != statusQueued {
		t.Errorf("status = %s, want queued", released.Status)
	}
	if released.Attempts != 0 {
		t.Errorf("attempts = %d, want 0 (attempt is not consumed)", released.Attempts)
	}
	if released.LockedAt.Valid {
		t.Error("locked_at is set after release")
	}
}

func TestRunnerDefersJobWithoutAttempt(t *testing.T) {
	pool := jobsTestPool(t)
	q := store.New(pool)
	_, job := createQueuedJob(t, pool, "renew", 3, time.Now().Add(-time.Second))

	deferredUntil := time.Now().UTC().Add(2 * time.Hour)
	r := NewRunner(pool, testLogger(), 1)
	r.pollInterval = 20 * time.Millisecond
	r.Register("renew", HandlerFunc(func(_ context.Context, _ Job) error {
		return &Deferral{RunAfter: deferredUntil}
	}))

	cancel, errCh := startRunner(t, r)
	t.Cleanup(func() { stopRunner(t, cancel, errCh) })

	deferred := waitJob(t, q, job.ID, "deferred", func(current store.CertificateJob) bool {
		return current.Status == statusQueued &&
			!current.LockedAt.Valid &&
			current.RunAfter.Time.After(time.Now().Add(time.Hour))
	})
	if deferred.Attempts != 0 {
		t.Errorf("attempts = %d, want 0 (deferral must not consume attempt)", deferred.Attempts)
	}
	if deferred.LastError != nil {
		t.Errorf("last_error = %v, want nil", *deferred.LastError)
	}
	if delta := deferred.RunAfter.Time.Sub(deferredUntil); delta > time.Second || delta < -time.Second {
		t.Errorf("run_after = %v, want %v", deferred.RunAfter.Time, deferredUntil)
	}
}

// jobsTestPool подготавливает схему и пул для интеграционных тестов.
func jobsTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), jobsTestTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)

	// Подчищаем фикстуры прерванных прогонов: иначе воркер захватит чужую
	// задачу и тест станет недетерминированным.
	if _, err := pool.Exec(ctx, `DELETE FROM organizations WHERE slug LIKE 'jobs-org-%'`); err != nil {
		t.Fatalf("clean stale job fixtures: %v", err)
	}
	return pool
}

// createQueuedJob создаёт организацию, команду, сертификат и задачу.
func createQueuedJob(t *testing.T, pool *pgxpool.Pool, jobType string, maxAttempts int32, runAfter time.Time) (uuid.UUID, store.CertificateJob) {
	t.Helper()

	ctx := context.Background()
	q := store.New(pool)
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]

	org, err := q.CreateOrganization(ctx, store.CreateOrganizationParams{
		Name: "jobs-org-" + suffix,
		Slug: "jobs-org-" + suffix,
	})
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := pool.Exec(cleanupCtx, `DELETE FROM organizations WHERE id = $1`, org.ID); err != nil {
			t.Errorf("cleanup organization %s: %v", org.ID, err)
		}
	})

	team, err := q.CreateTeam(ctx, store.CreateTeamParams{
		OrgID: org.ID,
		Name:  "jobs-team-" + suffix,
		Slug:  "jobs-team-" + suffix,
	})
	if err != nil {
		t.Fatalf("CreateTeam: %v", err)
	}

	var certificateID uuid.UUID
	if err := pool.QueryRow(ctx,
		`INSERT INTO certificates (org_id, team_id, primary_domain, sans, source, status)
		 VALUES ($1, $2, 'example.com', ARRAY['example.com'], 'acme', 'pending')
		 RETURNING id`,
		org.ID, team.ID,
	).Scan(&certificateID); err != nil {
		t.Fatalf("insert certificate: %v", err)
	}

	job, err := q.CreateJob(ctx, store.CreateJobParams{
		OrgID:         org.ID,
		CertificateID: certificateID,
		Type:          jobType,
		Payload:       []byte(`{"key_type":"ec256"}`),
		RunAfter:      pgtype.Timestamptz{Time: runAfter.UTC(), Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	// max_attempts по умолчанию — 5 из схемы; тесту нужен свой предел.
	if maxAttempts > 0 {
		if _, err := pool.Exec(ctx, `UPDATE certificate_jobs SET max_attempts = $2 WHERE id = $1`, job.ID, maxAttempts); err != nil {
			t.Fatalf("set max_attempts: %v", err)
		}
		job.MaxAttempts = maxAttempts
	}
	return org.ID, job
}

// waitJob ждёт выполнения условия по задаче.
func waitJob(t *testing.T, q *store.Queries, id uuid.UUID, what string, cond func(store.CertificateJob) bool) store.CertificateJob {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for {
		job, err := q.GetJobByID(context.Background(), id)
		if err != nil {
			t.Fatalf("GetJobByID: %v", err)
		}
		if cond(job) {
			return job
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s did not reach %s: status=%s attempts=%d",
				id, what, job.Status, job.Attempts)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// startRunner запускает воркер в горутине.
func startRunner(t *testing.T, r *Runner) (context.CancelFunc, <-chan error) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- r.Run(ctx) }()
	return cancel, errCh
}

// stopRunner останавливает воркер и проверяет отсутствие ошибки.
func stopRunner(t *testing.T, cancel context.CancelFunc, errCh <-chan error) {
	t.Helper()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runner did not stop")
	}
}

// testLogger пишет логи в io.Discard.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
