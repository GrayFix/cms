# Промпт: задача 1.7 — ARI и выгрузка аудита в SIEM

Скопировать целиком в DeepSeek. Выполнять после 1.4.1 (1.5/1.6 могут идти
параллельно).

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.7**:

1. **ARI** (ACME Renewal Information, RFC 9773) — продление по окну,
   которое предлагает CA, а не только по «1/3 срока».
2. **SIEM** — выгрузка событий аудита в syslog JSON (N13).

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/architecture.md`, `docs/domain.md`.
- `../TZ-cert-service.md` — F1.5, N6, N13.
- `migrations/` (до 00010), `schema/schema.sql`.
- `internal/acme/`, `internal/certificates/scheduler.go`,
  `internal/audit/`, `internal/config/`, `internal/metrics/`.

## Что уже есть

- Продление: `next_renewal_at = not_after - lifetime/3`, окно 02:00–04:00,
  планировщик ставит `renew`-jobs.
- `acme.Client` умеет `Obtain`/`Revoke`; ARI нет.
- Аудит пишется в `audit_events`; SIEM нет.
- Метрики HTTP/jobs/сертификатов.

## 1. Миграция 00011

```sql
-- +goose Up
ALTER TABLE certificates ADD COLUMN ari_checked_at timestamptz;
ALTER TABLE certificates ADD COLUMN ari_window_start timestamptz;
ALTER TABLE certificates ADD COLUMN ari_window_end timestamptz;

CREATE INDEX certificates_ari_idx
    ON certificates (ari_window_start)
    WHERE ari_window_start IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS certificates_ari_idx;
ALTER TABLE certificates DROP COLUMN IF EXISTS ari_window_end;
ALTER TABLE certificates DROP COLUMN IF EXISTS ari_window_start;
ALTER TABLE certificates DROP COLUMN IF EXISTS ari_checked_at;
```

Обновить `schema/schema.sql`, `sqlc generate`.

## 2. ARI-клиент — `internal/acme/ari.go`

```go
type RenewalInfo struct {
    Start          time.Time
    End            time.Time
    ExplanationURL string
    RetryAfter     time.Time
}

type ARIProvider interface {
    RenewalInfo(ctx context.Context, certPEM string) (RenewalInfo, error)
}
```

- `certID` по RFC 9773: `base64url(AKI) + "." + base64url(serial)`,
  без padding; AKI — Authority Key Identifier (2.5.29.35), serial — байты
  `x509.Certificate.SerialNumber`; сверить с RFC/LE docs;
- URL: из directory metadata `renewalInfo` (GET directory JSON, кэш на процесс);
- `GET {renewalInfo}/{certID}` с `Accept: application/json`;
- ответ: `suggestedWindow.start/end` (RFC3339), `explanationURL`;
- `Retry-After` — учитывать;
- 404/not found/нет `renewalInfo` — вернуть sentinel `ErrARINotSupported`
  (не ошибка продления);
- таймаут 10s, ошибки не логируют ключи.

## 3. Планировщик

- Раз в 6 часов (и при старте) для `status IN ('active','expiring')`:
  - если `ari_checked_at` старше 6ч — запросить ARI;
  - успех: сохранить `ari_*`, `next_renewal_at = randomTime(start, end)`
    (крипто-рандом, не `math/rand`), но не раньше `now`;
  - `ErrARINotSupported`/ошибка: fallback `not_after - lifetime/3`,
    `ari_* = NULL`, лог `warn` (без шума на каждый сертификат);
- если `ari_window_start <= now` и `next_renewal_at` ещё не наступил —
  поставить renew-job немедленно (в окне обслуживания);
- при продлении — сбросить `ari_*` и запросить ARI заново;
- `next_renewal_at` не должен уходить за `not_after - 24h`;
- метрики: `cms_ari_checks_total{result="ok|unsupported|error"}`.

## 4. SIEM — `internal/audit/siem.go`

```go
type SIEMConfig struct {
    Enabled  bool
    Network  string // tcp | udp
    Addr     string // host:514
    Facility int    // local0 = 16
    AppName  string
    Hostname string
}

func NewSIEMWriter(cfg SIEMConfig, logger *slog.Logger) (*SIEMWriter, error)
func (w *SIEMWriter) Write(ctx context.Context, e Event) error
func (w *SIEMWriter) Close() error
```

- формат: RFC 5424 `<PRI>1 <timestamp> <host> <app> <pid> <msgid> - <JSON>`;
  PRI = facility*8 + severity (`info`=6, `warning`=4, `error`=3);
- JSON: `org_id`, `actor_type`, `actor_id`, `action`, `resource_type`,
  `resource_id`, `ip`, `user_agent`, `details`, `created_at`;
- асинхронная очередь (буфер 1024), отдельная goroutine; при переполнении —
  drop + метрика `cms_siem_dropped_total`, не блокировать запрос;
- reconnect с backoff; ошибки — в `slog`, не в основной поток;
- `audit.Service`/middleware пишут и в БД, и в SIEM (composite writer);
- `Close` дожидается очереди с таймаутом.

Config:

```env
CMS_SIEM_ENABLED=false
CMS_SIEM_NETWORK=tcp
CMS_SIEM_ADDR=siem.example.com:514
CMS_SIEM_FACILITY=16
CMS_SIEM_APPNAME=cms
```

- `Enabled=false` — writer не создаётся;
- UDP — без reconnect; TCP — с backoff;
- секретов в syslog нет; `details` уже без секретов.

## 5. Интеграция

- `cmd/cms/main.go`: если SIEM включён — обернуть `audit.Writer`;
  закрывать при shutdown;
- `certificates.Service`/scheduler получают `ARIProvider` через `Deps`
  (интерфейс, в тестах — фейк);
- `LegoClient` реализует `ARIProvider`; если нет — fallback;
- UI: в карточке сертификата показать окно ARI (start/end) и источник
  (`ari`/`fallback`), если есть.

## 6. Тесты

- `internal/acme/ari_test.go`:
  - парсинг certID (AKI+serial), корректный base64url;
  - ответ с `suggestedWindow`; 404 → `ErrARINotSupported`;
  - `Retry-After`.
- `internal/certificates/scheduler_test.go` (фейковый ARI):
  - окно ARI → `next_renewal_at` внутри окна;
  - `ErrARINotSupported` → fallback 1/3;
  - ARI-start в прошлом → немедленный renew;
  - сброс ARI при продлении; `next_renewal_at` не позже `not_after-24h`.
- `internal/audit/siem_test.go`:
  - UDP-приёмник получает RFC 5424 + JSON;
  - переполнение очереди → drop-метрика, запрос не блокируется;
  - reconnect TCP (опционально).
- Интеграционные — `CMS_TEST_DB_DSN`, миграция 00011 up/down.

## 7. Документация

- `docs/tasks/stage-1.md`: 1.7.
- `README.md`: ARI, `CMS_SIEM_*`.
- `docs/dev-setup.md`: проверка ARI на staging LE, локальный syslog-приёмник.
- `AGENTS.md`: без изменений.

## Ограничения

- Новых зависимостей нет (crypto/x509, net, encoding/json — stdlib).
- Не менять миграции 00001–00010; только 00011.
- ARI не должен ломать продление: любая ошибка → fallback.
- SIEM не должен блокировать/ломать аудит и HTTP-запросы.
- Один PR ≤ 400 строк; разбей:
  - 1.7a: ARI-клиент + миграция + планировщик;
  - 1.7b: SIEM writer + интеграция + тесты;
  - 1.7c: UI/метрики/документация.
- Если не влезает — остановись после 1.7a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
```

Ручной сценарий: staging-сертификат с ARI → `next_renewal_at` в окне CA;
отключить ARI (404) → fallback; включить SIEM → событие приходит в syslog.

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00011.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: ARI на разных CA, потеря syslog при UDP, шум логов.
