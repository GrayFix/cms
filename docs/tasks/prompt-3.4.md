# Промпт 3.4 — HA: несколько экземпляров и leader election

Скопировать целиком в DeepSeek. Выполнять после 3.3. Фаза 3.5 (PAT UI)
не блокирует 3.4. Отдельный PR; после него остановись.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни **фазу 3.4** — горизонтальное масштабирование API и singleton-фоновых
компонентов. Отдельный PR; после него остановись.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/architecture.md`, `docs/adr/0003-db-queue.md`.
- `../TZ-cert-service.md` — D5, N14.
- `cmd/cms/main.go` — запуск `serve`, scheduler, worker, probes, alerts.
- `internal/jobs/runner.go` — текущая очередь и advisory lock воркера.
- `internal/certificates/scheduler.go`.
- `internal/probe/runner.go`, `internal/monitor/monitor.go`.
- `internal/deploy/job.go` — push-доставка уже реализована (3.3), её не ломать.
- `internal/db/` — pgxpool.
- `internal/metrics/`, `internal/audit/`.

## Что уже есть

- Один экземпляр API; сессии и PAT хранятся в PostgreSQL.
- 3.3 завершена: push-доставка (`ssh`, `s3`, `webhook`) и job `deploy` уже есть.
- `jobs.Runner` использует **leader advisory lock**: задачи выполняет только
  один экземпляр, хотя `ClaimJobs` уже использует `FOR UPDATE SKIP LOCKED`.
- Планировщик продления, probe runner и expiry monitor запускаются в каждом
  процессе без лидерства.
- Scheduler создаёт задачи renew; при двух экземплярах возможны дубли.
- `/readyz` проверяет БД/миграции; `/healthz` — процесс.

## Цель

1. API stateless — N реплик за LB без sticky sessions.
2. Scheduler, probes, alerts — только лидер.
3. Worker задач — **на всех** экземплярах, без leader lock.
4. Корректная потеря/переизбрание лидера и graceful shutdown.
5. Восстановление задач, зависших в `running` после падения экземпляра.

## 1. Пакет `internal/leader`

```go
type Elector struct { ... }

func New(pool *pgxpool.Pool, name string, logger *slog.Logger) *Elector
func (e *Elector) Run(ctx context.Context, onLeader func(context.Context)) error
func (e *Elector) IsLeader() bool
```

- PostgreSQL session-level advisory lock: `pg_try_advisory_lock(key)` на
  **выделенном соединении** (`pool.Acquire`); соединение держать, пока лидер.
- Ключ — стабильный int64 из имени (`hash/fnv`).
- Имена: `cms:scheduler`, `cms:probes`, `cms:alerts`.
- Лидер запускает `onLeader` в отдельной goroutine; при потере соединения:
  отменяет контекст callback, освобождает lock, пытается переизбраться с
  backoff 5–15s.
- Не лидер периодически пробует lock.
- `Close`: отменить callback, `pg_advisory_unlock`, вернуть соединение.
- Не использовать блокирующий `pg_advisory_lock` в основном пуле.
- Проверять живость выделенного соединения (ping/таймаут), чтобы не считать
  себя лидером после разрыва.
- `IsLeader` — атомарный флаг для метрик/health.

## 2. Интеграция в `cmd/cms`

- `CMS_INSTANCE_ID` (по умолчанию hostname) — в логах и метриках.
- Scheduler renew — под `cms:scheduler`.
- Probe runner — под `cms:probes`.
- Expiry monitor/alert — под `cms:alerts`.
- `hooks`/push-доставка из 3.3 — под своим лидером, если она запускается
  фоновым циклом; иначе jobs.
- Worker очереди — **всегда на всех экземплярах**, без `cms:*` lock.
- Лидер не обязателен для API: без лидера API работает, фоновые циклы ждут.
- Если компонент выключен конфигом (`CMS_WORKER_ENABLED`,
  `CMS_MONITORING_ENABLED`) — leader не создаётся.
- Graceful shutdown:
  - перестать быть лидером, отменить callback;
  - дождаться текущей итерации scheduler/probe/monitor;
  - worker: перестать брать новые задачи, дождаться running (таймаут 30s),
    вернуть незавершённые в `queued`;
  - затем закрыть pool.
- `/healthz` — процесс жив; `/readyz` — БД + миграции, **без требования
  лидерства**.
- Sticky sessions не нужны: cookie-сессия в БД.

## 3. Worker без leader lock

- Удалить `acquireLeader`/`releaseLeader` из `jobs.Runner`; оставить один
  путь `Run`, который сразу запускает воркеры.
- `ClaimJobs` уже использует `FOR UPDATE SKIP LOCKED`; проверить, что
  транзакция захвата коммитится до выполнения handler.
- Добавить восстановление зависших задач:
  - при старте и периодически (например, раз в 5 минут)
    `UPDATE certificate_jobs SET status='queued', locked_at=NULL
     WHERE status='running' AND locked_at < now() - interval '30 minutes'`;
  - попытку не расходовать, `last_error` не затирать;
  - логировать `job requeued` с `job_id`/`instance_id`;
  - не трогать задачи, которые ещё выполняются; порог вынести в константу.
- При shutdown возвращать только свои незавершённые задачи в `queued`.
- Убедиться, что два экземпляра не выполняют одну задачу.

## 4. Метрики и логи

- `cms_leader{name}` gauge 1/0.
- `cms_leader_changes_total{name}` counter.
- Логи `leader acquired`/`leader lost` с `instance_id`, `name`.
- `cms_jobs_requeued_total{reason}` (stale/shutdown) — опционально.
- Без высокой кардинальности.

## 5. Тесты

- Два пула/два `Elector` на одной БД: лидер ровно один.
- Освобождение lock → второй становится лидером ≤ 30s.
- Отмена контекста лидера → lock освобождён.
- Scheduler под лидером не создаёт дубли renew при двух экземплярах.
- Worker на двух экземплярах: задача выполняется один раз (`SKIP LOCKED`).
- Stale `running` возвращается в `queued`; fresh `running` не трогается.
- Graceful shutdown не оставляет lock и возвращает задачи.
- `/readyz` 200 без лидера; API доступен на обеих репликах.
- Интеграционные с `CMS_TEST_DB_DSN`.

## 6. Документация

- `docs/adr/0006-ha.md`: advisory locks, почему без Redis; worker lock
  удалён, stale recovery.
- `docs/tasks/stage-3.md`: 3.4.
- `README.md`/`deploy/`: compose/systemd с 2 репликами и LB.
- `docs/dev-setup.md`: запуск двух экземпляров локально, проверка failover.

## Ограничения

- Новых зависимостей нет.
- Миграций нет; последняя — 00018. `deployments`/`certificate_jobs` не менять.
- Не менять бизнес-логику scheduler/worker сверх лидерства и stale recovery;
  push-доставку (3.3) не ломать.
- Один PR ≤ 400 строк; если не влезает — 3.4a (Elector+тесты) и
  3.4b (интеграция+доки), остановись после 3.4a.

## Проверка

```bash
go build ./...
go test ./...
go test -race ./...
go vet ./...
gofmt -l .
```

Ручной сценарий: два процесса `cms serve`; в логах лидер один; убить
лидера — второй берёт lock; renew не дублируется; задача, захваченная
убитым процессом, возвращается в очередь.

## Формат ответа

1. План (5–7 пунктов).
2. Файлы.
3. Код/дифф.
4. Вывод проверок.
5. Риски: потеря lock, долгие задачи, закрытие pool, stale threshold.
