package jobs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/metrics"
	"cms/internal/store"
)

// TestTwoInstancesRunJobOnce проверяет горизонтальное масштабирование воркера:
// лидерство не используется, ClaimJobs (FOR UPDATE SKIP LOCKED) отдаёт задачу
// ровно одному экземпляру.
func TestTwoInstancesRunJobOnce(t *testing.T) {
	poolA := jobsTestPool(t)
	poolB := jobsTestPool(t)
	q := store.New(poolA)
	_, job := createQueuedJob(t, poolA, "issue", 5, time.Now().Add(-time.Second))

	var calls atomic.Int32
	// Тестовая БД общая с другими пакетами: чужую задачу не выполняем, а
	// переносим без расхода попытки, чтобы не мешать параллельным тестам.
	handler := HandlerFunc(func(_ context.Context, current Job) error {
		if current.ID != job.ID {
			return &Deferral{RunAfter: time.Now().Add(24 * time.Hour)}
		}
		calls.Add(1)
		return nil
	})

	runnerA := NewRunner(poolA, testLogger(), 2)
	runnerA.pollInterval = 20 * time.Millisecond
	runnerA.Register("issue", handler)
	runnerB := NewRunner(poolB, testLogger(), 2)
	runnerB.pollInterval = 20 * time.Millisecond
	runnerB.Register("issue", handler)

	cancelA, errA := startRunner(t, runnerA)
	t.Cleanup(func() { stopRunner(t, cancelA, errA) })
	cancelB, errB := startRunner(t, runnerB)
	t.Cleanup(func() { stopRunner(t, cancelB, errB) })

	finished := waitJob(t, q, job.ID, "succeeded", func(current store.CertificateJob) bool {
		return current.Status == statusSucceeded
	})
	if finished.Attempts != 1 {
		t.Errorf("attempts = %d, want 1 (job must be claimed once)", finished.Attempts)
	}
	// Даём обоим воркерам время на повторный захват, если он возможен.
	time.Sleep(200 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("handler calls = %d, want 1 (job must run on one instance only)", got)
	}
}

// TestRequeueStaleJobs проверяет восстановление задач, зависших в running после
// падения экземпляра: stale возвращается в queued без расхода попытки и без
// потери last_error, свежая задача не трогается.
func TestRequeueStaleJobs(t *testing.T) {
	pool := jobsTestPool(t)
	q := store.New(pool)
	ctx := context.Background()

	stale := claimJob(t, pool, q)
	if _, err := pool.Exec(ctx, `UPDATE certificate_jobs
		SET locked_at = now() - interval '31 minutes', last_error = 'previous failure'
		WHERE id = $1`, stale.ID); err != nil {
		t.Fatalf("age job: %v", err)
	}
	fresh := claimJob(t, pool, q)

	metricSet := metrics.New()
	runner := NewRunner(pool, testLogger(), 1)
	runner.SetMetrics(metricSet)
	runner.requeueStale(ctx, []string{"issue"})

	staleJob, err := q.GetJobByID(ctx, stale.ID)
	if err != nil {
		t.Fatalf("GetJobByID stale: %v", err)
	}
	if staleJob.Status != statusQueued {
		t.Errorf("stale job status = %s, want queued", staleJob.Status)
	}
	if staleJob.Attempts != 0 {
		t.Errorf("stale job attempts = %d, want 0 (attempt is not consumed)", staleJob.Attempts)
	}
	if staleJob.LockedAt.Valid {
		t.Error("stale job locked_at is set after requeue")
	}
	if staleJob.LastError == nil || *staleJob.LastError != "previous failure" {
		t.Errorf("stale job last_error = %v, want previous failure", staleJob.LastError)
	}

	freshJob, err := q.GetJobByID(ctx, fresh.ID)
	if err != nil {
		t.Fatalf("GetJobByID fresh: %v", err)
	}
	if freshJob.Status != "running" || !freshJob.LockedAt.Valid {
		t.Errorf("fresh job = status %s, locked_at %v; running job must not be touched",
			freshJob.Status, freshJob.LockedAt)
	}

	body := scrapeMetrics(t, metricSet)
	if got := metricValue(body, `cms_jobs_requeued_total{reason="stale"}`); got < 1 {
		t.Errorf("cms_jobs_requeued_total{reason=stale} = %v, want at least 1", got)
	}
}

// claimJob создаёт задачу и захватывает её так же, как это сделал бы экземпляр
// перед выполнением (attempts +1, locked_at = now).
func claimJob(t *testing.T, pool *pgxpool.Pool, q *store.Queries) store.CertificateJob {
	t.Helper()

	_, job := createQueuedJob(t, pool, "issue", 5, time.Now().Add(-time.Second))

	for attempt := 0; attempt < 5; attempt++ {
		claimed, err := q.ClaimJobs(context.Background(), store.ClaimJobsParams{
			Types:     []string{"issue"},
			BatchSize: 1,
		})
		if err != nil {
			t.Fatalf("ClaimJobs: %v", err)
		}
		for _, record := range claimed {
			if record.ID == job.ID {
				return record
			}
		}
	}
	t.Fatalf("job %s was not claimed", job.ID)
	return store.CertificateJob{}
}

// metricValue возвращает значение серии метрики по её имени и меткам.
func metricValue(body, series string) float64 {
	for _, line := range strings.Split(body, "\n") {
		rest, ok := strings.CutPrefix(line, series+" ")
		if !ok {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
		if err != nil {
			return 0
		}
		return value
	}
	return 0
}

// scrapeMetrics читает /metrics собственного реестра.
func scrapeMetrics(t *testing.T, metricSet *metrics.Metrics) string {
	t.Helper()

	rec := httptest.NewRecorder()
	metricSet.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape metrics: status %d", rec.Code)
	}
	return rec.Body.String()
}
