// Package leader реализует выборы лидера на сессионных advisory lock PostgreSQL.
//
// Лидер держит сессионную блокировку `pg_try_advisory_lock` на выделенном
// соединении пула и выполняет singleton-компонент (планировщик продления,
// пробы, алерты). Остальные экземпляры блокировку не берут и периодически
// пробуют её снова. Сессионная блокировка снимается сервером при разрыве
// соединения, поэтому потеря лидера обнаруживается ping'ом выделенного
// соединения, а callback получает отмену контекста и завершает текущую итерацию.
//
// Блокирующий `pg_advisory_lock` не используется: он занял бы соединение пула
// на неопределённое время и не дал бы отменить ожидание.
//
// Решение и обоснование — docs/adr/0006-ha.md.
package leader

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/metrics"
)

// Имена singleton-компонентов. Имя — единственный источник ключа advisory
// lock (см. LockKey), поэтому переименование меняет ключ.
const (
	NameScheduler = "cms:scheduler"
	NameProbes    = "cms:probes"
	NameAlerts    = "cms:alerts"
)

const (
	// defaultRetryMin, defaultRetryMax — границы паузы между попытками
	// выборов: экземпляры не должны биться за блокировку синхронно.
	defaultRetryMin = 5 * time.Second
	defaultRetryMax = 15 * time.Second
	// defaultHealthInterval — период проверки живости выделенного соединения.
	// Больше интервала ping не нужен: разрыв сети PostgreSQL обнаруживает сам,
	// а лишний трафик впустую не расходуется.
	defaultHealthInterval = 15 * time.Second
	// opTimeout ограничивает acquire, взятие и снятие блокировки, ping.
	opTimeout = 5 * time.Second
	// defaultCallbackTimeout — предел ожидания остановки callback при потере
	// лидерства и при Close: зависший callback не должен держать выключение.
	defaultCallbackTimeout = 30 * time.Second
)

// Elector — выборы лидера для одного имени. Run, IsLeader и Close безопасны
// для конкурентного вызова; SetMetrics вызывается до Run.
type Elector struct {
	pool    *pgxpool.Pool
	name    string
	key     int64
	logger  *slog.Logger
	metrics *metrics.Metrics

	retryMin        time.Duration
	retryMax        time.Duration
	healthInterval  time.Duration
	callbackTimeout time.Duration

	isLeader atomic.Bool

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	closed bool
}

// New создаёт выборы лидера для имени name. logger используется для событий
// лидерства; экземпляр (CMS_INSTANCE_ID) попадает в логи через атрибуты
// переданного логгера.
func New(pool *pgxpool.Pool, name string, logger *slog.Logger) *Elector {
	if logger == nil {
		logger = slog.Default()
	}
	return &Elector{
		pool:            pool,
		name:            name,
		key:             LockKey(name),
		logger:          logger.With(slog.String("name", name)),
		retryMin:        defaultRetryMin,
		retryMax:        defaultRetryMax,
		healthInterval:  defaultHealthInterval,
		callbackTimeout: defaultCallbackTimeout,
	}
}

// LockKey возвращает стабильный ключ advisory lock для имени лидера. Одинаковое
// имя на всех экземплярах даёт одинаковый ключ, разные имена — разные ключи.
func LockKey(name string) int64 {
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(name))
	return int64(hash.Sum64()) //nolint:gosec // ключ блокировки: допустим любой int64.
}

// SetMetrics подключает метрики лидерства. Nil допустим.
func (e *Elector) SetMetrics(m *metrics.Metrics) {
	e.metrics = m
}

// IsLeader сообщает, удерживает ли экземпляр блокировку прямо сейчас.
func (e *Elector) IsLeader() bool {
	return e.isLeader.Load()
}

// Run участвует в выборах до отмены ctx. Пока экземпляр лидер, onLeader
// выполняется в отдельной goroutine; при потере блокировки или соединения его
// контекст отменяется, и Run пытается переизбраться с паузой 5–15 секунд.
// Run возвращает ошибку только при неверной конфигурации: недоступность БД и
// потеря лидерства — штатные ситуации, они ретраятся.
func (e *Elector) Run(ctx context.Context, onLeader func(context.Context)) error {
	if onLeader == nil {
		return errors.New("leader: onLeader callback is required")
	}
	if e.pool == nil {
		return errors.New("leader: elector requires a database pool")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan struct{})
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return fmt.Errorf("leader: elector %q is closed", e.name)
	}
	e.cancel = cancel
	e.done = done
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		e.cancel = nil
		e.mu.Unlock()
		close(done)
	}()

	e.logger.Info("leader election started", slog.Int64("lock_key", e.key))

	// Публикуем cms_leader{name}=0 до первых выборов: у не-лидера серия тоже
	// должна быть видна, иначе «0» неотличимо от отсутствия метрики.
	e.setLeader(false)

	for runCtx.Err() == nil {
		conn, acquired, err := e.tryAcquire(runCtx)
		switch {
		case err != nil:
			if runCtx.Err() != nil {
				return nil
			}
			e.logger.Warn("leader lock attempt failed", slog.String("error", err.Error()))
		case !acquired:
			// Блокировку держит другой экземпляр: ждём и пробуем снова.
		default:
			if !e.lead(runCtx, conn, onLeader) {
				// Контекст отменён: лидерство снято, блокировка отпущена.
				return nil
			}
		}
		if !e.wait(runCtx) {
			return nil
		}
	}
	return nil
}

// Close останавливает выборы: отменяет контекст callback, дожидается его
// завершения, снимает блокировку и возвращает соединение в пул. Close
// идемпотентен и безопасен, если Run ещё не запускался.
func (e *Elector) Close() {
	e.mu.Lock()
	e.closed = true
	cancel := e.cancel
	done := e.done
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(e.callbackTimeout + opTimeout):
		e.logger.Error("leader elector did not stop in time")
	}
}

// lead удерживает лидерство, пока живёт контекст и выделенное соединение.
// Возвращает true, если лидерство потеряно и нужна повторная попытка выборов.
func (e *Elector) lead(ctx context.Context, conn *pgxpool.Conn, onLeader func(context.Context)) bool {
	leaderCtx, cancelCallback := context.WithCancel(ctx)
	defer cancelCallback()

	callbackDone := make(chan struct{})
	go func() {
		defer close(callbackDone)
		onLeader(leaderCtx)
	}()

	e.setLeader(true)
	e.logger.Info("leader acquired")

	ticker := time.NewTicker(e.healthInterval)
	defer ticker.Stop()

	stopReason := ""
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-callbackDone:
			// callback завершился сам (ошибка компонента): переизбираемся,
			// чтобы компонент перезапустился.
			stopReason = "callback returned"
			break loop
		case <-ticker.C:
			if err := e.ping(conn); err != nil {
				stopReason = "connection lost: " + err.Error()
				break loop
			}
		}
	}

	e.setLeader(false)
	cancelCallback()
	// Ждём текущую итерацию callback: иначе после переизбрания компонент
	// работал бы в двух экземплярах одновременно.
	select {
	case <-callbackDone:
	case <-time.After(e.callbackTimeout):
		e.logger.Error("leader callback did not stop in time")
	}
	e.unlock(conn)

	if stopReason == "" {
		e.logger.Info("leader released")
		return false
	}
	e.logger.Warn("leader lost", slog.String("reason", stopReason))
	return true
}

// tryAcquire берёт выделенное соединение и пробует сессионную блокировку.
// Возвращает acquired=false (без ошибки), если блокировку держит другой
// экземпляр; соединение в этом случае сразу возвращается в пул.
func (e *Elector) tryAcquire(ctx context.Context) (*pgxpool.Conn, bool, error) {
	acquireCtx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	conn, err := e.pool.Acquire(acquireCtx)
	if err != nil {
		return nil, false, fmt.Errorf("acquire connection: %w", err)
	}

	var acquired bool
	if err := conn.QueryRow(acquireCtx, `SELECT pg_try_advisory_lock($1)`, e.key).Scan(&acquired); err != nil {
		conn.Release()
		return nil, false, fmt.Errorf("acquire leader lock: %w", err)
	}
	if !acquired {
		conn.Release()
		return nil, false, nil
	}
	return conn, true, nil
}

// ping проверяет живость выделенного соединения: после разрыва экземпляр не
// должен считать себя лидером.
func (e *Elector) ping(conn *pgxpool.Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	if err := conn.Ping(ctx); err != nil {
		return fmt.Errorf("ping leader connection: %w", err)
	}
	return nil
}

// unlock снимает блокировку и возвращает соединение в пул. Если снять не
// удалось, соединение физически закрывается: сессионная блокировка не должна
// остаться в пуле «занятой» и заблокировать переизбрание.
func (e *Elector) unlock(conn *pgxpool.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, e.key); err != nil {
		e.logger.Error("release leader lock", slog.String("error", err.Error()))
		if raw := conn.Hijack(); raw != nil {
			_ = raw.Close(context.Background())
		}
		return
	}
	conn.Release()
}

// wait выдерживает паузу перед следующей попыткой выборов. Возвращает false,
// если контекст отменён.
func (e *Elector) wait(ctx context.Context) bool {
	timer := time.NewTimer(e.retryDelay())
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// retryDelay возвращает случайную паузу в [retryMin, retryMax).
func (e *Elector) retryDelay() time.Duration {
	if e.retryMax <= e.retryMin {
		return e.retryMin
	}
	return e.retryMin + rand.N(e.retryMax-e.retryMin) //nolint:gosec // jitter, не криптография.
}

// setLeader публикует состояние лидерства в atomic-флаг и метрики.
func (e *Elector) setLeader(leader bool) {
	e.isLeader.Store(leader)
	if e.metrics == nil {
		return
	}
	e.metrics.SetLeader(e.name, leader)
	if leader {
		e.metrics.IncLeaderChange(e.name)
	}
}
