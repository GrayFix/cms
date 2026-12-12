# Промпт: задача 1.5 — мониторинг, пробы и алерты

Скопировать целиком в DeepSeek. Выполнять после 1.4 (и 1.3.1/1.4.1).

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.5**: мониторинг сроков, пробы фактических TLS-эндпоинтов,
алерты и метрики. Раздача (pull/push) — задача 1.6.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/domain.md`, `docs/architecture.md`.
- `../TZ-cert-service.md` — F3, F5, N6, N14–N16.
- `migrations/` (до 00008), `schema/schema.sql`.
- `internal/config/` — SMTP/MAX/webhook/thresholds уже есть.
- `internal/metrics/`, `internal/jobs/`, `internal/schedule/`, `internal/web/`.
- `internal/notify/` пока нет.

## Что уже есть

- Сертификаты, версии, `next_renewal_at`, очередь `certificate_jobs`.
- Воркер задач и окно обслуживания `schedule.Window`.
- Метрики HTTP и jobs; таблицы `deployments`, `probes`, `notifications`.
- Алертов, проб и уведомлений нет.

## Цель

1. Пробы TLS: периодическая проверка эндпоинтов, отпечаток/срок, статус.
2. Мониторинг сроков сертификатов и неудачных продлений.
3. Алерты с дедупликацией и разрешением; каналы e-mail, webhook, MAX.
4. Метрики Prometheus и страницы UI (дашборд, пробы, алерты).
5. Учёт окна 02:00–04:00 и допустимого downtime 10 минут.

## 1. Миграция 00009

```sql
-- +goose Up
ALTER TABLE probes ADD COLUMN certificate_id uuid
    REFERENCES certificates(id) ON DELETE SET NULL;
ALTER TABLE probes ADD COLUMN last_error text;
ALTER TABLE probes ADD COLUMN last_downtime_seconds integer NOT NULL DEFAULT 0;

CREATE INDEX probes_due_idx ON probes (last_checked_at);
CREATE INDEX probes_certificate_idx ON probes (certificate_id);

CREATE TABLE alert_events (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    certificate_id uuid REFERENCES certificates(id) ON DELETE CASCADE,
    probe_id       uuid REFERENCES probes(id) ON DELETE CASCADE,
    kind           text NOT NULL
                   CHECK (kind IN ('expiry', 'renewal_failed', 'mismatch',
                                   'probe_error', 'downtime', 'window_missed')),
    severity       text NOT NULL DEFAULT 'warning'
                   CHECK (severity IN ('info', 'warning', 'critical')),
    threshold_days integer,
    dedup_key      text NOT NULL,
    status         text NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'resolved')),
    message        text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    resolved_at    timestamptz,
    CHECK (certificate_id IS NOT NULL OR probe_id IS NOT NULL)
);

CREATE UNIQUE INDEX alert_events_open_uniq
    ON alert_events (dedup_key)
    WHERE status = 'open';

CREATE INDEX alert_events_org_status_idx
    ON alert_events (org_id, status, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS alert_events;
DROP INDEX IF EXISTS probes_certificate_idx;
DROP INDEX IF EXISTS probes_due_idx;
ALTER TABLE probes DROP COLUMN IF EXISTS last_downtime_seconds;
ALTER TABLE probes DROP COLUMN IF EXISTS last_error;
ALTER TABLE probes DROP COLUMN IF EXISTS certificate_id;
```

Обновить `schema/schema.sql`, `sqlc generate`.

`dedup_key` — стабильная строка, например:
`expiry:<certID>:30`, `renewal_failed:<certID>`, `mismatch:<probeID>`,
`downtime:<probeID>`, `window_missed:<jobID>`.

## 2. Пробы — `internal/probe`

```go
type Target struct {
    ID           uuid.UUID
    OrgID        uuid.UUID
    CertificateID *uuid.UUID
    Host         string
    Port         int
    ServerName   string
    Interval     time.Duration
}

type Result struct {
    CheckedAt    time.Time
    NotAfter     time.Time
    Fingerprint  string
    Verified     bool
    Error        string
    Downtime     time.Duration
}

type Prober interface {
    Check(ctx context.Context, t Target) Result
}

type Runner struct { ... }
func NewRunner(repo Repository, prober Prober, logger *slog.Logger) *Runner
func (r *Runner) Run(ctx context.Context) error
```

- `Prober` — `tls.DialWithDialer` с `InsecureSkipVerify: true` (сертификат
  читаем даже при недоверенной цепочке), `ServerName`, таймаут;
  `Verified` — результат `x509.Verify` с системными корнями;
- `Runner` раз в `CMS_PROBE_INTERVAL` (1m) выбирает due-пробы:
  `last_checked_at IS NULL OR last_checked_at + interval_sec <= now()`,
  захват `FOR UPDATE SKIP LOCKED`, конкурентность 4;
- результат: `last_checked_at`, `last_not_after`, `last_fingerprint`,
  `last_error`, `last_downtime_seconds`, `status`:
  `ok`, `expiring` (≤30 дней), `mismatch` (отпечаток ≠ текущей версии
  сертификата), `error`;
- при ошибке соединения: `status=error`, `last_error`, `downtime` растёт от
  последнего успешного `last_checked_at`;
- graceful shutdown по контексту.

## 3. Алерты — `internal/alerts`

```go
type Event struct {
    OrgID         uuid.UUID
    CertificateID *uuid.UUID
    ProbeID       *uuid.UUID
    Kind          string
    Severity      string
    ThresholdDays *int
    DedupKey      string
    Message       string
}

type Service struct { ... }
func NewService(repo Repository, notifier Notifier, logger *slog.Logger) *Service
func (s *Service) Open(ctx context.Context, e Event) error
func (s *Service) Resolve(ctx context.Context, dedupKey string) error
func (s *Service) OpenForOrg(ctx context.Context, orgID uuid.UUID) ([]Event, error)
```

- `Open`: `INSERT ... ON CONFLICT (dedup_key) WHERE status='open' DO NOTHING`;
  если вставка произошла — отправить уведомление;
- `Resolve`: `status=resolved`, `resolved_at=now()`; повторный resolve — no-op;
- ошибка уведомления не отменяет алерт (лог + метрика).

### Notifier — `internal/notify`

```go
type Message struct { Subject, Body string }
type Notifier interface { Send(ctx context.Context, m Message) error }
type Multi struct { ... } // рассылает по всем настроенным каналам
```

- каналы из env:
  - e-mail: `CMS_SMTP_ADDR`, `CMS_SMTP_USER`, `CMS_SMTP_PASSWORD`,
    `CMS_SMTP_FROM` (net/smtp);
  - webhook: `CMS_ALERT_WEBHOOK_URL` (JSON POST, timeout, HTTPS);
  - MAX: `CMS_MAX_WEBHOOK_URL` (POST JSON, timeout, HTTPS);
- пустой URL/адрес — канал отключён;
- webhook/MAX: не более 3 попыток, экспоненциальная задержка;
- секреты не логировать; URL не выводить в сообщения.

`notifications` таблица пока не используется; per-org настройки — позже.
Каналы глобальные из env.

## 4. Мониторинг сроков — `internal/monitor`

Раз в час (и при старте):

- выбрать `certificates` со `status IN ('active','expiring')`;
- для каждого: `days = floor(not_after - now)`;
- для каждого порога из `CMS_ALERT_THRESHOLDS` (30,14,7,3,1), если
  `days <= threshold` — `alerts.Open` с `dedup_key=expiry:<id>:<threshold>`;
- обновить статус: `expiring`, если ≤30; `expired`, если <0;
- при продлении/новом сертификате — `alerts.Resolve` всех `expiry:<id>:*`;
- метрика `cms_cert_expiry_days{org,domain}`;
- `renewal_failed`: воркер при `failed` job вызывает
  `alerts.Open(kind=renewal_failed, dedup=renewal_failed:<certID>)`;
  при успехе — `Resolve`;
- `mismatch`: проба сравнивает `last_fingerprint` с текущей версией;
- `downtime`: если `last_downtime_seconds > CMS_MAX_RELOAD_DOWNTIME` (10m);
- `window_missed`: job, чей `run_after` вышел за окно 04:00, — алерт.

## 5. Метрики — расширить `internal/metrics`

- `cms_cert_expiry_days{org,domain}` — gauge;
- `cms_renewal_failures_total{org}` — counter;
- `cms_probe_failures_total{reason}` — counter (`connect`, `tls`, `timeout`);
- `cms_probe_downtime_seconds{probe}` — gauge;
- `cms_alerts_open{kind}` — gauge;
- методы `SetCertExpiry`, `IncRenewalFailure`, `IncProbeFailure`,
  `SetProbeDowntime`, `SetOpenAlerts`;
- метки `org`/`domain` — из БД; не использовать сырые URL.

## 6. API

| Метод | Путь | Права | Примечание |
|---|---|---|---|
| GET | `/api/v1/probes` | `cert:read` | фильтр по org/team |
| POST | `/api/v1/probes` | `admin` | `{certificate_id?, host, port, servername, interval_sec}` |
| GET | `/api/v1/probes/{id}` | `cert:read` | |
| DELETE | `/api/v1/probes/{id}` | `admin` | 204 |
| GET | `/api/v1/alerts` | `cert:read` | `status=open|resolved`, `kind` |
| POST | `/api/v1/alerts/{id}/resolve` | `admin` | 200 |

- `org_id` из principal;
- probe: `certificate_id` опционален; если задан — проверять организацию;
- OpenAPI обновить.

## 7. UI — `internal/web`

- `/probes` — список (host, port, certificate, status, last checked, downtime),
  форма создания (certificate select, host, port, servername, interval),
  удаление;
- `/alerts` — открытые/закрытые, фильтр по kind, кнопка Resolve;
- дашборд:
  - карточки «истекают ≤30», «≤7», «ошибки проб», «открытые алерты»;
  - список ближайших истечений и последних алертов;
- навигация: «Пробы», «Алерты».

## 8. Тесты

- `internal/probe`: `httptest.NewTLSServer` — успешная проба, отпечаток,
  `mismatch`, ошибка соединения/таймаут, downtime;
- `internal/alerts`: Open дедуплицирует, Resolve, повторный resolve; ошибка
  notifier не ломает алерт;
- `internal/notify`: фейковые каналы, пустой конфиг, webhook timeout;
- `internal/monitor`: пороги 30/14/7/3/1, expired, resolve при продлении;
- `internal/metrics`: значения появляются после вызовов;
- API/UI: CRUD проб, список алертов, дашборд;
- интеграционные — `CMS_TEST_DB_DSN`, миграция 00009 up/down.

## 9. Документация

- `docs/tasks/stage-1.md`: 1.5.
- `README.md`: `/probes`, `/alerts`, env каналов.
- `docs/dev-setup.md`: SMTP/MAX/webhook, проверка проб.
- `AGENTS.md`: без изменений.

## Ограничения

- Новых зависимостей нет (net/smtp, crypto/tls, net/http — stdlib).
- Не менять миграции 00001–00008; только 00009.
- Не логировать секреты SMTP/MAX; URL не выводить в UI без необходимости.
- Раздача сертификатов (pull-агент/SSH/S3) — не входит, задача 1.6.
- Один PR ≤ 400 строк; разбей:
  - 1.5a: миграция + probes + API/UI;
  - 1.5b: alerts + notifier + expiry/renewal;
  - 1.5c: dashboard + метрики + тесты.
- Если не влезает — остановись после 1.5a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
```

Ручной сценарий: создать пробу на тестовый TLS-эндпоинт, увидеть статус и
метрики; приблизить срок сертификата — получить алерт; продлить — алерт
закрывается.

## Формат ответа

1. План (7–9 пунктов).
2. Файлы и миграция 00009.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: шум алертов, SMTP/MAX-каналы, кардинальность метрик.
