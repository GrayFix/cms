# Промпт: задача 1.2 — API выпуска, очередь, автопродление и UI сертификатов

Скопировать целиком в DeepSeek. Выполнять после 1.0 и 1.1.
Если 1.0/1.1 ещё не готовы — остановись и сообщи.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.2**: асинхронный выпуск через API, очередь заданий,
автопродление в окне обслуживания и страницы сертификатов в UI.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/architecture.md`, `docs/domain.md` — потоки выпуска/продления.
- `../TZ-cert-service.md` — F1, F2, F5, N14–N16.
- `api/openapi.yaml` — контракт (сертификаты, jobs).
- `migrations/`, `schema/schema.sql`, `sqlc.yaml`.
- `internal/certificates/`, `internal/acme/`, `internal/keystore/`,
  `internal/httpapi/`, `internal/web/`, `internal/repository/`.

## Что уже есть (после 1.0–1.1)

- `internal/certificates.Service.Issue` — синхронный выпуск, сохранение версии,
  шифрование ключа, аудит.
- CLI `cms issuer init`, `cms cert issue`.
- UI: вход, организации, команды; API: организации/команды.
- Очереди и автопродления нет; API сертификатов и UI-страниц нет.

## Границы

В 1.2 входят: очередь заданий, API выдачи/чтения/продления, воркер,
автопродление в окне 02:00–04:00, UI-страницы сертификатов, скачивание PEM.
PFX/JKS, отзыв, алерты и SIEM — 1.3.

## 1. Миграция 00005

Не менять 00001–00004.

```sql
-- +goose Up
CREATE TABLE certificate_jobs (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    type           text NOT NULL CHECK (type IN ('issue', 'renew')),
    payload        jsonb NOT NULL DEFAULT '{}',
    status         text NOT NULL DEFAULT 'queued'
                   CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
    run_after      timestamptz NOT NULL DEFAULT now(),
    attempts       integer NOT NULL DEFAULT 0,
    max_attempts   integer NOT NULL DEFAULT 5,
    last_error     text,
    locked_at      timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX certificate_jobs_claim_idx
    ON certificate_jobs (status, run_after)
    WHERE status = 'queued';

CREATE UNIQUE INDEX certificate_jobs_active_uniq
    ON certificate_jobs (certificate_id, type)
    WHERE status IN ('queued', 'running');

CREATE TABLE idempotency_keys (
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    key            text NOT NULL,
    request_hash   text NOT NULL,
    certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, key)
);

-- +goose Down
DROP TABLE IF EXISTS idempotency_keys;
DROP TABLE IF EXISTS certificate_jobs;
```

Обновить `schema/schema.sql`, `sqlc generate`.
Добавить триггер `updated_at` для `certificate_jobs` (как у certificates).

## 2. Сервис сертификатов

Разделить синхронный `Issue` на:

```go
func (s *Service) Request(ctx context.Context, req Request) (RequestResult, error)
func (s *Service) ProcessIssue(ctx context.Context, certificateID uuid.UUID, keyType string) error
func (s *Service) ProcessRenew(ctx context.Context, certificateID uuid.UUID, keyType string) error
```

- `Request`:
  - нормализация доменов, проверка прав (org/team/domains);
  - создание `certificates` со `status=pending`, `source=acme`, `issuer_id`,
    `sans`, `primary_domain`;
  - создание `certificate_jobs` (`type=issue`, `payload={"key_type":...}`);
  - идемпотентность по `Idempotency-Key`: тот же ключ + тот же hash →
    вернуть существующий `certificate_id`; другой hash → 409;
  - возвращает `certificate_id`, `job_id`.
- `ProcessIssue`: ACME-выпуск для существующей pending-записи, запись
  `private_keys`/`certificate_versions`, `status=active`,
  `next_renewal_at = not_after - lifetime/3`, аудит `certificate.issued`.
- `ProcessRenew`: новый выпуск для существующего сертификата; старая версия
  `is_current=false`, новая `true`; обновление сроков и `next_renewal_at`;
  аудит `certificate.renewed`.
- Синхронный CLI `cms cert issue` может остаться, но должен использовать общий код.

## 3. Очередь и воркер — `internal/jobs`

```go
type Runner struct { ... }
func NewRunner(pool *pgxpool.Pool, logger *slog.Logger, concurrency int) *Runner
func (r *Runner) Register(jobType string, handler Handler)
func (r *Runner) Run(ctx context.Context) error
```

- claim:
  ```sql
  SELECT ... FROM certificate_jobs
  WHERE status = 'queued' AND run_after <= now()
  ORDER BY run_after
  FOR UPDATE SKIP LOCKED
  LIMIT $1;
  ```
- при захвате: `status=running`, `locked_at=now()`, `attempts=attempts+1`;
- успех: `status=succeeded`;
- ошибка: `status=queued`, `last_error`, `run_after = now() + backoff`
  (1, 5, 15, 60 минут), пока `attempts < max_attempts`, иначе `failed`;
- graceful shutdown: перестать захватывать, дождаться текущих, вернуть их в
  `queued` при отмене;
- singleton: `pg_try_advisory_lock` на фиксированный ключ; без лидера — ждать;
- `CMS_WORKER_ENABLED` (по умолчанию true), `CMS_WORKER_CONCURRENCY` (2).

## 4. Автопродление и окно обслуживания

- `internal/schedule`:
  ```go
  type Window struct { ... }
  func ParseWindow(raw, tz string) (Window, error)
  func (w Window) Contains(t time.Time) bool
  func (w Window) NextStart(t time.Time) time.Time
  ```
- планировщик раз в час:
  - выбрать `certificates` со `status IN ('active','expiring')`,
    `next_renewal_at <= now() + jitter`, без активного job;
  - создать `renew` job с `run_after = max(now(), NextStart(now()))`;
  - jitter ±10% (детерминированный от id — для тестов).
- воркер перед renew проверяет окно: вне окна переносит `run_after` на
  следующий старт (не тратит попытку).
- ручной выпуск (`issue`) окном не ограничен.

## 5. API — `internal/httpapi/certificates.go` (chi)

| Метод | Путь | Scope | Ответ |
|---|---|---|---|
| POST | `/api/v1/certificates` | `cert:issue` | 202 `{certificate_id, job_id}` |
| GET | `/api/v1/certificates` | `cert:read` | 200 `{items, next_cursor}` |
| GET | `/api/v1/certificates/{id}` | `cert:read` | 200 карточка |
| POST | `/api/v1/certificates/{id}/renew` | `cert:issue` | 202 `{job_id}` |
| GET | `/api/v1/certificates/{id}/download` | `cert:download` | zip: cert.pem, chain.pem, key.pem |
| GET | `/api/v1/jobs/{id}` | `cert:read` | 200 статус job |

Правила:

- `Idempotency-Key` обязателен для POST; иначе 400 (`idempotency_key_required`);
- `team_id` из тела, `org_id` — из principal; чужая команда → 404;
- фильтры списка: `team_id`, `status`, `domain`; cursor — `(created_at,id)`;
- download: `Cache-Control: no-store`, расшифровка ключа только в памяти,
  аудит `certificate.downloaded`; zip собирается `archive/zip` в память;
- ошибки — `WriteError` (RFC 9457), коды `validation_failed`,
  `certificate_not_found`, `issue_in_progress`, `idempotency_conflict`;
- OpenAPI: обновить `api/openapi.yaml`, если добавлены поля (`job_id`,
  `certificate_id` в Job).

## 6. UI — `internal/web`

Страницы (только platform admin, как в 1.0):

- `GET /certificates` — таблица: домены, статус, not_after, команда, действия;
- `GET /certificates/{id}` — карточка: сроки, версии, issuer, кнопки Renew/Download;
- `GET /certificates/new` — форма: организация, команда, домены (textarea),
  issuer, ключ; `POST /certificates` создаёт заявку и редиректит на карточку;
- `POST /certificates/{id}/renew` — создаёт renew job;
- `GET /certificates/{id}/download` — zip (сессия + CSRF не нужен для GET,
  но проверять права);
- навигация: пункт «Сертификаты».

Ошибки форм — рендер с сообщением; пароли/ключи не логировать.

## 7. Метрики и аудит

- метрики: `cms_jobs_total{type,status}`, `cms_jobs_duration_seconds{type}`,
  `cms_certificates_total{status}`;
- аудит: `certificate.requested`, `certificate.issued`, `certificate.renewed`,
  `certificate.downloaded`; actor — token/user, org/team, resource id.

## 8. Тесты

- `internal/jobs/runner_test.go` (test DB, `CMS_TEST_DB_DSN`):
  - успешный job → succeeded;
  - ошибка → retry с backoff, после max_attempts → failed;
  - `FOR UPDATE SKIP LOCKED` не отдаёт один job двум воркерам;
  - отмена контекста возвращает job в queued.
- `internal/schedule/window_test.go`: Contains/NextStart, переход через полночь
  (окно 02:00–04:00), разные TZ.
- `internal/httpapi/certificates_test.go` (стабы сервиса, httptest):
  - 202 + job; идемпотентность (тот же ключ → тот же id, другой hash → 409);
  - 401 без токена, 403 без scope, 404 чужая команда;
  - list фильтры; download `no-store` и zip содержит 3 файла.
- `internal/web/certificates_test.go` (фейковые сервисы): список/карточка/форма.
- Интеграционный: pending → worker → active (фейковый ACME-клиент).

## 9. Документация

- `docs/tasks/stage-1.md`: добавить 1.2.
- `README.md`: API-примеры `curl` (issue/list/download), UI-страницы.
- `docs/dev-setup.md`: `CMS_WORKER_*`, окно, как проверить очередь.
- `docs/adr/0003-db-queue.md`: почему interim-очередь на Postgres вместо River,
  и когда перейдём на River (при HA/этапе 3).

## Ограничения

- Новые зависимости: нет (pgx, uuid, zip — stdlib).
- Не менять миграции 00001–00004; только 00005.
- Не реализовывать PFX/JKS, отзыв, алерты, SIEM — 1.3.
- Не менять поведение CLI `cms cert issue` (может использовать общий код).
- Один PR ≤ 400 строк. Разбей:
  - 1.2a: миграция + jobs + воркер;
  - 1.2b: API + идемпотентность + download;
  - 1.2c: автопродление + UI + тесты.
- Если не влезает — остановись после 1.2a и сообщи.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
```

Плюс ручной сценарий: создать организацию/команду, `POST /certificates`
(или форма), дождаться `active`, скачать zip, проверить, что ключ расшифровывается.

## Формат ответа

1. План (7–9 пунктов).
2. Файлы и миграция 00005.
3. Код/дифф, SQL, сгенерированный sqlc.
4. Вывод проверок и ручного сценария.
5. Риски: что осталось (PFX/JKS, revoke, алерты, очередь River).
