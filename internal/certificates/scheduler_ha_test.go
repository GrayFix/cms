package certificates

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/leader"
	"cms/internal/store"
)

// countingRepo считает задачи продления, поставленные одним экземпляром.
type countingRepo struct {
	*fakeScheduleRepo
	created atomic.Int32
}

// CreateRenewJob считает постановку задачи вместо записи в БД.
func (r *countingRepo) CreateRenewJob(_ context.Context, _ CreateRenewJobRequest) (uuid.UUID, error) {
	r.created.Add(1)
	return uuid.New(), nil
}

// TestSchedulerOnlyOnLeader проверяет, что при двух экземплярах задачи
// продления ставит только лидер, поэтому дублей renew нет.
func TestSchedulerOnlyOnLeader(t *testing.T) {
	pools := []*pgxpool.Pool{certTestPool(t), certTestPool(t)}

	window := newTestWindow(t)
	now := time.Now().UTC()
	name := "cms:test-scheduler-" + certSuffix()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	electors := make([]*leader.Elector, 0, len(pools))
	schedulers := make([]*Scheduler, 0, len(pools))
	repos := make([]*countingRepo, 0, len(pools))
	for _, pool := range pools {
		repo := &countingRepo{fakeScheduleRepo: &fakeScheduleRepo{
			certificates: []store.Certificate{certificateAt(now.Add(-24 * time.Hour))},
		}}
		repos = append(repos, repo)
		schedulers = append(schedulers, NewScheduler(SchedulerDeps{
			Repo:   repo,
			Window: window,
			Logger: logger,
			Now:    func() time.Time { return now },
		}))
		electors = append(electors, leader.New(pool, name, logger))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for i := range electors {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = electors[i].Run(ctx, func(runCtx context.Context) {
				_ = schedulers[i].Run(runCtx)
			})
		}(i)
	}
	defer func() {
		cancel()
		wg.Wait()
	}()

	waitForCondition(t, "один лидер из двух", 10*time.Second, func() bool {
		return electors[0].IsLeader() != electors[1].IsLeader()
	})
	waitForCondition(t, "лидер поставил задачу продления", 10*time.Second, func() bool {
		return repos[0].created.Load()+repos[1].created.Load() == 1
	})

	// Второй прогон планировщика — только через час: дублей быть не может.
	if total := repos[0].created.Load() + repos[1].created.Load(); total != 1 {
		t.Fatalf("renewal jobs created = %d, want 1 (only leader enqueues)", total)
	}
}

// waitForCondition ждёт выполнения условия или падает по таймауту.
func waitForCondition(t *testing.T, what string, timeout time.Duration, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("not reached in %s: %s", timeout, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
