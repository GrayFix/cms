package leader

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/db"
	"cms/internal/metrics"
)

// electorTestTimeout ограничивает интеграционную проверку выборов.
const electorTestTimeout = 60 * time.Second

func TestLockKeyStable(t *testing.T) {
	if got, want := LockKey(NameScheduler), LockKey("cms:scheduler"); got != want {
		t.Errorf("LockKey(%q) = %d, want %d", NameScheduler, got, want)
	}
	if LockKey(NameScheduler) == LockKey(NameProbes) {
		t.Error("different leader names must give different lock keys")
	}
}

func TestRetryDelayWithinBounds(t *testing.T) {
	e := New(nil, NameScheduler, testLogger())
	if e.retryMin != 5*time.Second || e.retryMax != 15*time.Second {
		t.Fatalf("retry bounds = %v..%v, want 5s..15s", e.retryMin, e.retryMax)
	}
	for range 100 {
		if delay := e.retryDelay(); delay < e.retryMin || delay >= e.retryMax {
			t.Fatalf("retryDelay = %v, want within [%v, %v)", delay, e.retryMin, e.retryMax)
		}
	}
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	if err := New(nil, "cms:test", testLogger()).Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil callback")
	}
	if err := New(nil, "cms:test", testLogger()).Run(context.Background(), func(context.Context) {}); err == nil {
		t.Fatal("expected error for nil pool")
	}
}

// TestSingleLeaderAndFailover проверяет, что лидер ровно один, что после
// остановки лидера второй экземпляр берёт блокировку (≤ 30s) и что остановка
// освобождает блокировку полностью.
func TestSingleLeaderAndFailover(t *testing.T) {
	name := "cms:test-" + uuid.NewString()
	poolA, poolB := testPool(t), testPool(t)
	a, b := New(poolA, name, testLogger()), New(poolB, name, testLogger())
	metricsA, metricsB := metrics.New(), metrics.New()
	a.SetMetrics(metricsA)
	b.SetMetrics(metricsB)
	fastRetry(a)
	fastRetry(b)

	ctx, cancel := context.WithTimeout(context.Background(), electorTestTimeout)
	defer cancel()

	aCtx, aCancel := context.WithCancel(ctx)
	defer aCancel()
	aErr := startElector(t, aCtx, a)
	bCtx, bCancel := context.WithCancel(ctx)
	defer bCancel()
	bErr := startElector(t, bCtx, b)

	waitFor(t, "ровно один лидер", 10*time.Second, func() bool {
		return a.IsLeader() != b.IsLeader()
	})

	leader, follower := a, b
	leaderCancel, leaderErr := aCancel, aErr
	followerCancel, followerErr := bCancel, bErr
	leaderMetrics, followerMetrics := metricsA, metricsB
	if b.IsLeader() {
		leader, follower = b, a
		leaderCancel, leaderErr = bCancel, bErr
		followerCancel, followerErr = aCancel, aErr
		leaderMetrics, followerMetrics = metricsB, metricsA
	}
	if follower.IsLeader() {
		t.Fatal("both instances are leaders")
	}
	// cms_leader{name}: 1 у лидера и 0 у второй реплики.
	if body := scrapeMetrics(t, leaderMetrics); !strings.Contains(body, `cms_leader{name="`+name+`"} 1`) {
		t.Error("leader cms_leader{name} = 1 is missing")
	}
	if body := scrapeMetrics(t, followerMetrics); !strings.Contains(body, `cms_leader{name="`+name+`"} 0`) {
		t.Error("follower cms_leader{name} = 0 is missing")
	}

	// Остановка лидера: блокировка отпускается, второй экземпляр избирается.
	leaderCancel()
	waitElector(t, leaderErr)
	if leader.IsLeader() {
		t.Error("stopped elector still reports leadership")
	}
	waitFor(t, "второй экземпляр избрался", 30*time.Second, follower.IsLeader)
	if leader.IsLeader() {
		t.Error("two leaders after failover")
	}

	// Отмена контекста лидера: через Close не проходим, проверяем сам Run.
	followerCancel()
	waitElector(t, followerErr)
	if follower.IsLeader() {
		t.Error("elector still leader after context cancellation")
	}
	assertLockFree(t, poolA, name)
}

// TestCloseReleasesLock проверяет graceful shutdown: Close останавливает Run,
// снимает сессионную блокировку и возвращает соединение в пул.
func TestCloseReleasesLock(t *testing.T) {
	name := "cms:test-" + uuid.NewString()
	pool := testPool(t)
	e := New(pool, name, testLogger())
	fastRetry(e)

	ctx, cancel := context.WithTimeout(context.Background(), electorTestTimeout)
	defer cancel()
	errCh := startElector(t, ctx, e)
	waitFor(t, "экземпляр стал лидером", 10*time.Second, e.IsLeader)

	e.Close()
	waitElector(t, errCh)
	if e.IsLeader() {
		t.Error("closed elector still reports leadership")
	}
	assertLockFree(t, pool, name)
}

// TestLeaderLostOnConnectionDrop проверяет обнаружение разрыва выделенного
// соединения (ping): экземпляр перестаёт считать себя лидером и после
// переизбрания держит блокировку уже другой сессией.
func TestLeaderLostOnConnectionDrop(t *testing.T) {
	name := "cms:test-" + uuid.NewString()
	pool := testPool(t)
	e := New(pool, name, testLogger())
	fastRetry(e)

	ctx, cancel := context.WithTimeout(context.Background(), electorTestTimeout)
	defer cancel()

	var starts atomic.Int32
	errCh := startElectorFunc(t, ctx, e, func(callbackCtx context.Context) {
		starts.Add(1)
		<-callbackCtx.Done()
	})
	waitFor(t, "экземпляр стал лидером", 10*time.Second, e.IsLeader)

	firstPID := lockHolderPID(t, pool, name)
	if firstPID == 0 {
		t.Fatal("leader lock holder is not visible in pg_locks")
	}
	if _, err := pool.Exec(ctx, `SELECT pg_terminate_backend($1)`, firstPID); err != nil {
		t.Fatalf("terminate leader backend: %v", err)
	}

	waitFor(t, "переизбрание после разрыва соединения", 10*time.Second, func() bool {
		return starts.Load() >= 2 && e.IsLeader()
	})
	secondPID := lockHolderPID(t, pool, name)
	if secondPID == 0 || secondPID == firstPID {
		t.Fatalf("lock holder after re-election = %d, want new session (first %d)", secondPID, firstPID)
	}

	e.Close()
	waitElector(t, errCh)
	assertLockFree(t, pool, name)
}

// TestLeaderMetrics проверяет публикацию cms_leader и cms_leader_changes_total.
func TestLeaderMetrics(t *testing.T) {
	name := "cms:test-" + uuid.NewString()
	pool := testPool(t)
	metricSet := metrics.New()
	e := New(pool, name, testLogger())
	e.SetMetrics(metricSet)
	fastRetry(e)

	ctx, cancel := context.WithTimeout(context.Background(), electorTestTimeout)
	defer cancel()
	errCh := startElector(t, ctx, e)
	waitFor(t, "экземпляр стал лидером", 10*time.Second, e.IsLeader)

	body := scrapeMetrics(t, metricSet)
	for _, want := range []string{
		`cms_leader{name="` + name + `"} 1`,
		`cms_leader_changes_total{name="` + name + `"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics do not contain %q", want)
		}
	}

	e.Close()
	waitElector(t, errCh)
}

// testPool открывает отдельный пул: экземпляры в тестах должны быть разными
// сессиями PostgreSQL.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// fastRetry сокращает паузы выборов, чтобы тест не ждал секунды.
func fastRetry(e *Elector) {
	e.retryMin = 10 * time.Millisecond
	e.retryMax = 30 * time.Millisecond
	e.healthInterval = 100 * time.Millisecond
	e.callbackTimeout = 5 * time.Second
}

// lockHolderPID возвращает pid сессии, держащей сессионную блокировку имени.
// pg_locks хранит int64-ключ как classid (старшие 32 бита) и objid (младшие).
func lockHolderPID(t *testing.T, pool *pgxpool.Pool, name string) int32 {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var pid int32
	err := pool.QueryRow(ctx, `
		SELECT pid
		FROM pg_locks
		WHERE locktype = 'advisory'
		  AND classid = (($1::bigint >> 32) & 4294967295)::oid
		  AND objid = ($1::bigint & 4294967295)::oid`,
		LockKey(name),
	).Scan(&pid)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0
	}
	if err != nil {
		t.Fatalf("query lock holder: %v", err)
	}
	return pid
}

// startElector запускает Run в горутине; callback живёт до отмены лидерства.
func startElector(t *testing.T, ctx context.Context, e *Elector) <-chan error {
	t.Helper()

	return startElectorFunc(t, ctx, e, func(callbackCtx context.Context) { <-callbackCtx.Done() })
}

// startElectorFunc запускает Run с произвольным callback.
func startElectorFunc(t *testing.T, ctx context.Context, e *Elector, onLeader func(context.Context)) <-chan error {
	t.Helper()

	errCh := make(chan error, 1)
	go func() { errCh <- e.Run(ctx, onLeader) }()
	return errCh
}

// waitElector ждёт завершения Run и проверяет отсутствие ошибки.
func waitElector(t *testing.T, errCh <-chan error) {
	t.Helper()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("elector did not stop")
	}
}

// waitFor ждёт выполнения условия.
func waitFor(t *testing.T, what string, timeout time.Duration, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("not reached in %s: %s", timeout, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertLockFree проверяет отдельной сессией, что блокировка лидера снята.
func assertLockFree(t *testing.T, pool *pgxpool.Pool, name string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire connection: %v", err)
	}
	defer conn.Release()

	var acquired bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, LockKey(name)).Scan(&acquired); err != nil {
		t.Fatalf("try advisory lock: %v", err)
	}
	if !acquired {
		t.Fatal("leader lock is still held")
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, LockKey(name)); err != nil {
		t.Fatalf("release advisory lock: %v", err)
	}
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

// testLogger пишет логи в io.Discard.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
