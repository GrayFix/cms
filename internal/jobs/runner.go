// Package jobs реализует interim-очередь фоновых задач на PostgreSQL.
//
// Очередь намеренно построена на таблице certificate_jobs, а не на River:
// транзакционная постановка задач появится вместе с River при переходе к HA
// (см. docs/adr/0003-db-queue.md). Воркер запускается на всех экземплярах:
// ClaimJobs использует FOR UPDATE SKIP LOCKED, поэтому одна задача достаётся
// ровно одному экземпляру, а лидерство для очереди не нужно. Задачи,
// зависшие в running после падения экземпляра, возвращаются в очередь по
// stale recovery (см. docs/adr/0006-ha.md).
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/metrics"
	"cms/internal/store"
)

const (
	// defaultConcurrency — число параллельных обработчиков по умолчанию.
	defaultConcurrency = 2
	// defaultPollInterval — пауза между попытками захвата задачи.
	defaultPollInterval = time.Second
	// finishTimeout ограничивает запись итогового статуса задачи: она должна
	// завершиться даже при отменённом контексте обработчика.
	finishTimeout = 5 * time.Second
	// maxErrorLen ограничивает текст ошибки в last_error и логах.
	maxErrorLen = 1024
	// staleJobThreshold — сколько задача может оставаться в running, прежде чем
	// её вернут в очередь: захвативший её экземпляр считается упавшим. Порог
	// должен быть заметно больше самой долгой легитимной задачи.
	staleJobThreshold = 30 * time.Minute
	// defaultRequeueInterval — период фонового восстановления зависших задач.
	defaultRequeueInterval = 5 * time.Minute
	// shutdownTimeout ограничивает ожидание текущих задач при остановке.
	shutdownTimeout = 30 * time.Second
)

// Причины возврата задачи в очередь для cms_jobs_requeued_total{reason}.
const (
	requeueStale    = "stale"
	requeueShutdown = "shutdown"
)

// Статусы задачи для метрик. Они совпадают со значениями в БД.
const (
	statusQueued    = "queued"
	statusSucceeded = "succeeded"
	statusFailed    = "failed"
)

// backoffSchedule — задержки повторных попыток после неудачи.
var backoffSchedule = []time.Duration{
	time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	60 * time.Minute,
}

// Backoff возвращает задержку перед следующей попыткой. attempt — номер
// текущей попытки (1 для первой). После четвёртой попытки задержка — 60 минут.
func Backoff(attempt int32) time.Duration {
	index := int(attempt) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(backoffSchedule) {
		index = len(backoffSchedule) - 1
	}
	return backoffSchedule[index]
}

// Job — задача, переданная обработчику. Payload — исходный JSON из БД.
type Job struct {
	ID            uuid.UUID
	OrgID         uuid.UUID
	CertificateID uuid.UUID
	Type          string
	Payload       json.RawMessage
	Attempt       int32
	MaxAttempts   int32
}

// Handler обрабатывает задачу. Возвращённая ошибка означает неудачу: задача
// будет повторена с backoff, пока не исчерпаны попытки.
type Handler interface {
	Handle(ctx context.Context, job Job) error
}

// HandlerFunc адаптирует функцию к интерфейсу Handler.
type HandlerFunc func(ctx context.Context, job Job) error

// Handle вызывает f.
func (f HandlerFunc) Handle(ctx context.Context, job Job) error {
	return f(ctx, job)
}

// Deferral возвращается обработчиком, чтобы перенести задачу на указанный
// момент без расхода попытки: например, когда окно обслуживания закрыто.
type Deferral struct {
	RunAfter time.Time
}

// Error реализует error.
func (d *Deferral) Error() string {
	return "job deferred until " + d.RunAfter.UTC().Format(time.RFC3339)
}

// Runner выбирает задачи из очереди и выполняет их.
type Runner struct {
	pool            *pgxpool.Pool
	queries         *store.Queries
	logger          *slog.Logger
	concurrency     int
	pollInterval    time.Duration
	requeueInterval time.Duration
	metrics         *metrics.Metrics

	mu          sync.RWMutex
	handlers    map[string]Handler
	failureHook func(ctx context.Context, job Job, cause error)
}

// NewRunner создаёт воркер очереди. concurrency <= 0 означает 2 обработчика.
// Обработчики типов задач добавляются через Register до вызова Run. Все логи
// идут через logger: экземпляр (CMS_INSTANCE_ID) попадает в них атрибутом
// переданного логгера.
func NewRunner(pool *pgxpool.Pool, logger *slog.Logger, concurrency int) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	r := &Runner{
		pool:            pool,
		logger:          logger,
		concurrency:     concurrency,
		pollInterval:    defaultPollInterval,
		requeueInterval: defaultRequeueInterval,
		handlers:        make(map[string]Handler),
	}
	if pool != nil {
		r.queries = store.New(pool)
	}
	return r
}

// SetMetrics подключает метрики задач. Nil допустим.
func (r *Runner) SetMetrics(m *metrics.Metrics) {
	r.metrics = m
}

// SetFailureHook задаёт обработчик окончательно проваленной задачи (после
// исчерпания попыток). Hook вызывается без отмены основного контекста и не
// влияет на статус задачи. Nil отключает hook.
func (r *Runner) SetFailureHook(hook func(ctx context.Context, job Job, cause error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failureHook = hook
}

// Register добавляет обработчик типа задачи. Повторная регистрация заменяет
// предыдущий обработчик; пустой тип и nil-обработчик игнорируются с записью в
// лог, чтобы ошибка конфигурации была заметна при старте.
func (r *Runner) Register(jobType string, handler Handler) {
	jobType = strings.TrimSpace(jobType)
	if jobType == "" || handler == nil {
		r.logger.Warn("ignore invalid job handler registration",
			slog.String("type", jobType),
		)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[jobType] = handler
}

// Run запускает воркер до отмены ctx. Воркер работает на всех экземплярах:
// лидерство не нужно, потому что ClaimJobs захватывает задачи через
// FOR UPDATE SKIP LOCKED, и каждая задача достаётся ровно одному экземпляру.
// При отмене контекста воркер перестаёт захватывать задачи, дожидается текущих
// (не дольше shutdownTimeout) и возвращает свои незавершённые задачи в queued.
func (r *Runner) Run(ctx context.Context) error {
	if r.pool == nil {
		return errors.New("jobs: runner requires a database pool")
	}

	types := r.jobTypes()
	if len(types) == 0 {
		r.logger.Warn("job worker has no registered handlers, idling until shutdown")
		<-ctx.Done()
		return nil
	}

	r.logger.Info("job worker started",
		slog.Int("concurrency", r.concurrency),
		slog.Int("types", len(types)),
	)

	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Восстановление задач, зависших после падения экземпляра: сразу при
	// старте и далее периодически.
	var requeue sync.WaitGroup
	requeue.Add(1)
	go func() {
		defer requeue.Done()
		r.requeueLoop(workerCtx, types)
	}()

	var workers sync.WaitGroup
	for i := 0; i < r.concurrency; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			r.worker(workerCtx)
		}()
	}

	<-ctx.Done()
	cancel()

	stopped := make(chan struct{})
	go func() {
		workers.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(shutdownTimeout):
		// Задача могла не успеть корректно завершиться: её вернёт в очередь
		// stale recovery после restart, когда истечёт staleJobThreshold.
		r.logger.Error("job workers did not stop in time; unfinished jobs are left to stale recovery",
			slog.Duration("timeout", shutdownTimeout))
	}
	requeue.Wait()
	r.logger.Info("job worker stopped")
	return nil
}

// requeueLoop возвращает в очередь зависшие задачи: сразу при старте и далее
// раз в requeueInterval.
func (r *Runner) requeueLoop(ctx context.Context, types []string) {
	r.requeueStale(ctx, types)

	ticker := time.NewTicker(r.requeueInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.requeueStale(ctx, types)
		}
	}
}

// requeueStale возвращает в очередь задачи, оставшиеся в running дольше
// staleJobThreshold: их захватил экземпляр, который упал или потерял БД.
// Попытка не расходуется, last_error не затирается: он остаётся контекстом
// предыдущей ошибки для следующего исполнителя.
func (r *Runner) requeueStale(ctx context.Context, types []string) {
	cutoff := time.Now().UTC().Add(-staleJobThreshold)
	requeued, err := r.queries.RequeueStaleJobs(ctx, store.RequeueStaleJobsParams{
		Cutoff: pgTimestamptz(cutoff),
		Types:  types,
	})
	if err != nil {
		if ctx.Err() == nil {
			r.logger.Error("requeue stale jobs", slog.String("error", err.Error()))
		}
		return
	}
	for _, jobID := range requeued {
		r.logger.Info("job requeued",
			slog.String("job_id", jobID.String()),
			slog.String("reason", requeueStale),
			slog.Time("cutoff", cutoff),
		)
	}
	if r.metrics != nil {
		r.metrics.AddJobRequeued(requeueStale, int64(len(requeued)))
	}
}

// worker по одной задаче выбирает и выполняет задачи.
func (r *Runner) worker(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		claimed, err := r.claim(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.logger.Error("claim jobs", slog.String("error", err.Error()))
			timer.Reset(r.pollInterval)
			continue
		}
		if len(claimed) == 0 {
			timer.Reset(r.pollInterval)
			continue
		}

		for _, record := range claimed {
			if ctx.Err() != nil {
				r.release(record)
				return
			}
			r.execute(ctx, record)
		}
		timer.Reset(0)
	}
}

// claim захватывает одну задачу с подходящим зарегистрированным типом.
func (r *Runner) claim(ctx context.Context) ([]store.CertificateJob, error) {
	types := r.jobTypes()
	if len(types) == 0 {
		return nil, nil
	}
	return r.queries.ClaimJobs(ctx, store.ClaimJobsParams{Types: types, BatchSize: 1})
}

// execute выполняет задачу и фиксирует результат.
func (r *Runner) execute(ctx context.Context, record store.CertificateJob) {
	handler, ok := r.handler(record.Type)
	if !ok {
		status := r.finishFailure(record, errors.New("no handler registered for job type"))
		r.observe(record.Type, status, 0)
		return
	}

	started := time.Now()
	err := handler.Handle(ctx, toJob(record))
	duration := time.Since(started)

	if err == nil {
		finishCtx, cancel := context.WithTimeout(context.Background(), finishTimeout)
		defer cancel()
		if markErr := r.queries.MarkJobSucceeded(finishCtx, record.ID); markErr != nil {
			r.logger.Error("mark job succeeded",
				slog.String("job_id", record.ID.String()),
				slog.String("error", markErr.Error()),
			)
		}
		r.observe(record.Type, statusSucceeded, duration)
		return
	}

	// Отмена контекста — это остановка воркера, а не неудача задачи: она
	// возвращается в очередь без расхода попытки.
	if ctx.Err() != nil {
		r.release(record)
		return
	}

	var deferral *Deferral
	if errors.As(err, &deferral) {
		r.deferJob(record, deferral)
		r.observe(record.Type, statusQueued, duration)
		return
	}

	status := r.finishFailure(record, err)
	r.observe(record.Type, status, duration)
}

// deferJob переносит задачу на новое время, не расходуя попытку.
func (r *Runner) deferJob(record store.CertificateJob, deferral *Deferral) {
	ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
	defer cancel()

	if err := r.queries.DeferJob(ctx, store.DeferJobParams{
		ID:       record.ID,
		RunAfter: pgTimestamptz(deferral.RunAfter),
	}); err != nil {
		r.logger.Error("defer job",
			slog.String("job_id", record.ID.String()),
			slog.String("error", err.Error()),
		)
		return
	}
	r.logger.Info("job deferred",
		slog.String("job_id", record.ID.String()),
		slog.String("type", record.Type),
		slog.Time("run_after", deferral.RunAfter.UTC()),
	)
}

// finishFailure переводит задачу в queued с backoff или в failed после
// исчерпания попыток. Возвращает итоговый статус для метрик.
func (r *Runner) finishFailure(record store.CertificateJob, cause error) string {
	message := truncateError(cause)

	finishCtx, cancel := context.WithTimeout(context.Background(), finishTimeout)
	defer cancel()

	if record.Attempts >= record.MaxAttempts {
		if err := r.queries.MarkJobFailed(finishCtx, store.MarkJobFailedParams{
			ID:        record.ID,
			LastError: &message,
		}); err != nil {
			r.logger.Error("mark job failed",
				slog.String("job_id", record.ID.String()),
				slog.String("error", err.Error()),
			)
		}
		r.logger.Error("job failed permanently",
			slog.String("job_id", record.ID.String()),
			slog.String("type", record.Type),
			slog.Int("attempts", int(record.Attempts)),
			slog.String("error", message),
		)
		r.runFailureHook(record, cause)
		return statusFailed
	}

	runAfter := time.Now().UTC().Add(Backoff(record.Attempts))
	if err := r.queries.RescheduleJob(finishCtx, store.RescheduleJobParams{
		ID:        record.ID,
		RunAfter:  pgTimestamptz(runAfter),
		LastError: &message,
	}); err != nil {
		r.logger.Error("reschedule job",
			slog.String("job_id", record.ID.String()),
			slog.String("error", err.Error()),
		)
		return statusQueued
	}
	r.logger.Warn("job failed, retry scheduled",
		slog.String("job_id", record.ID.String()),
		slog.String("type", record.Type),
		slog.Int("attempts", int(record.Attempts)),
		slog.Time("run_after", runAfter),
		slog.String("error", message),
	)
	return statusQueued
}

// runFailureHook вызывает hook окончательной неудачи, не задерживая воркер
// дольше finishTimeout. Паника hook не должна ронять обработчик.
func (r *Runner) runFailureHook(record store.CertificateJob, cause error) {
	r.mu.RLock()
	hook := r.failureHook
	r.mu.RUnlock()
	if hook == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
	defer cancel()
	defer func() {
		if recovered := recover(); recovered != nil {
			r.logger.Error("job failure hook panicked",
				slog.String("job_id", record.ID.String()),
				slog.Any("panic", recovered),
			)
		}
	}()
	hook(ctx, toJob(record), cause)
}

// release возвращает задачу в очередь без расхода попытки.
func (r *Runner) release(record store.CertificateJob) {
	ctx, cancel := context.WithTimeout(context.Background(), finishTimeout)
	defer cancel()

	if err := r.queries.ReleaseJob(ctx, record.ID); err != nil {
		r.logger.Error("release job",
			slog.String("job_id", record.ID.String()),
			slog.String("error", err.Error()),
		)
		return
	}
	if r.metrics != nil {
		r.metrics.AddJobRequeued(requeueShutdown, 1)
	}
	r.logger.Info("job returned to queue on shutdown",
		slog.String("job_id", record.ID.String()),
		slog.String("type", record.Type),
		slog.String("reason", requeueShutdown),
	)
}

// observe записывает метрики выполнения: счётчик по статусу и длительность.
func (r *Runner) observe(jobType, status string, duration time.Duration) {
	if r.metrics == nil {
		return
	}
	r.metrics.JobFinished(jobType, status, duration)
}

// jobTypes возвращает отсортированный список зарегистрированных типов.
func (r *Runner) jobTypes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	types := make([]string, 0, len(r.handlers))
	for jobType := range r.handlers {
		types = append(types, jobType)
	}
	sort.Strings(types)
	return types
}

// handler возвращает обработчик типа.
func (r *Runner) handler(jobType string) (Handler, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	handler, ok := r.handlers[jobType]
	return handler, ok
}

// toJob конвертирует запись БД в задачу обработчика. Payload копируется,
// чтобы обработчик не мог изменить запись.
func toJob(record store.CertificateJob) Job {
	payload := make(json.RawMessage, len(record.Payload))
	copy(payload, record.Payload)
	return Job{
		ID:            record.ID,
		OrgID:         record.OrgID,
		CertificateID: record.CertificateID,
		Type:          record.Type,
		Payload:       payload,
		Attempt:       record.Attempts,
		MaxAttempts:   record.MaxAttempts,
	}
}

// truncateError готовит текст ошибки для last_error.
func truncateError(err error) string {
	message := err.Error()
	if len(message) <= maxErrorLen {
		return message
	}
	return message[:maxErrorLen]
}

// pgTimestamptz конвертирует время в pgtype.Timestamptz.
func pgTimestamptz(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
