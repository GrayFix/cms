# Промпт: задачи 0.10–0.11 (метрики и вертикальный срез API)

Скопировать целиком в DeepSeek. Выполнять после 0.8–0.9.
Сначала 0.10, проверка, затем 0.11.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни последовательно задачи **0.10** и **0.11** из `docs/tasks/stage-0.md`.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/tasks/stage-0.md` — задачи 0.10 и 0.11.
- `api/openapi.yaml` — контракт; эндпоинты `/organizations` и
  `/organizations/{orgId}/teams` уже описаны там.
- `migrations/`, `schema/schema.sql`, `sqlc.yaml`.
- `internal/httpapi/` — router, requestid, logging, problem, auth, audit.
- `internal/auth/`, `internal/audit/`, `internal/repository/`, `internal/store/`.

## Что уже есть

- 0.2–0.4: chi + huma, request id, логи, RFC 9457 (`WriteError`).
- 0.5–0.7: pgx, миграции в бинарнике, sqlc, репозитории организаций/команд.
- 0.8: PAT, `Principal` (`OrgID`, `TeamID`, `Scopes`), `Auth`/`RequireScope`.
- 0.9: аудит (`audit.Writer`, `Audit` middleware, `ActionFromContext`).
- Auth ещё не подключён к роутеру; CRUD-хэндлеров нет.

---

## Задача 0.10 — метрики Prometheus

### Цель

`/metrics` и базовые метрики HTTP: запросы, длительность, in-flight.

### Входит

1. Зависимость (стек утверждён):
   ```bash
   go get github.com/prometheus/client_golang@latest
   ```
2. `internal/metrics/metrics.go`:
   ```go
   type Metrics struct {
       registry *prometheus.Registry
       requests *prometheus.CounterVec   // method, route, status
       duration *prometheus.HistogramVec // method, route
       inflight prometheus.Gauge
   }

   func New() *Metrics
   func (m *Metrics) Handler() http.Handler
   func (m *Metrics) Middleware(next http.Handler) http.Handler
   ```
   - собственный `prometheus.NewRegistry()` (не глобальный);
   - `NewGoCollector` и `NewProcessCollector` — по желанию;
   - `Handler()` — `promhttp.HandlerFor(registry, ...)`;
   - `Middleware`:
     - увеличивает `inflight` на входе, уменьшает на выходе;
     - считает статус и длительность;
     - метка `route` — **шаблон** из `chi.RouteContext(ctx).RoutePattern()`,
       при пустом значении — `unmatched`; сырой `URL.Path` не использовать;
     - `/metrics` не инструментировать;
     - статус по умолчанию 200, если `WriteHeader` не вызывался.
3. `internal/metrics/metrics_test.go`:
   - после запроса `cms_http_requests_total{method="GET",route="/test",status="200"}` = 1;
   - `/metrics` отдаёт 200 и содержит `cms_http_requests_total`;
   - разные пути с одним шаблоном не создают новый label (проверить на chi-роутере).
4. Подключить в `router.go`: порядок `RequestID → Logger → Metrics → Recoverer → Timeout`.
   `/metrics` — публичный, вне `/api/v1`, без auth и audit.
5. `Makefile`/README: упомянуть `/metrics` (кратко).

### Не входит

- бизнес-метрики (`cms_cert_expiry_days` и т.п.) — вместе с ACME;
- OpenTelemetry.

---

## Задача 0.11 — вертикальный срез: организации и команды

### Цель

Сквозной сценарий API → домен → БД → аудит: создание/чтение организаций и команд,
проверка прав и изоляции.

### Важное решение по ошибкам

Эндпоинты 0.11 реализуй **chi-хэндлерами** с `httpapi.WriteError`, а не huma:
контракт уже есть в `api/openapi.yaml`, а тело ошибок должно быть нашим `Problem`.
Huma остаётся для генерации спеки; как позже свести операции с huma — опиши в ответе.

### 1. Platform admin

Сейчас роль `platform_admin` не выражена в схеме. Добавь миграцию **00002**
(00001 не менять):

```sql
-- +goose Up
ALTER TABLE api_tokens ADD COLUMN is_platform_admin boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN is_platform_admin;
```

- обновить `schema/schema.sql` (колонка в `api_tokens`);
- `sqlc generate`;
- `auth.Principal` добавить `PlatformAdmin bool`;
- `auth.Service.Authenticate` заполняет его из токена;
- `auth.Service.Create` принимает `platformAdmin bool` (обновить тесты 0.8);
- это временный механизм до RBAC (этап 3), зафиксируй это в комментарии.

### 2. Зависимости роутера

Заменить `httpapi.New(logger, pool)` на:

```go
type Deps struct {
    Logger  *slog.Logger
    Pool    *pgxpool.Pool
    Auth    Authenticator
    Audit   audit.Writer
    Metrics *metrics.Metrics
}

func New(d Deps) http.Handler
```

В `main.go` собрать реальные `auth.Service`, `audit`-репозиторий и `metrics.New()`.
Для тестов должна быть возможность подставить стабы `Authenticator` и `audit.Writer`.

### 3. Подключение auth/audit

- `Auth` применить к группе `/api/v1`, **исключив** `/api/v1/openapi.json`
  (публичная спека); health и metrics — вне группы.
- `Audit` применить к `/api/v1` после auth.
- Чтобы не было двойной записи аудита:
  - в `internal/audit` добавить мутабельный маркер в контексте:
    ```go
    func MarkRecorded(ctx context.Context)
    func WasRecorded(ctx context.Context) bool
    ```
  - `Audit` middleware: если `WasRecorded(ctx)` — не писать generic-событие;
  - хэндлеры 0.11 пишут доменное событие и вызывают `MarkRecorded(ctx)`.

### 4. Хэндлеры (`internal/httpapi/organizations.go`)

Формат ответов — как в `api/openapi.yaml` (`items`, `next_cursor` можно не заполнять).

| Метод | Путь | Права | Ответ |
|---|---|---|---|
| POST | `/api/v1/organizations` | `PlatformAdmin` | 201, организация |
| GET | `/api/v1/organizations` | `PlatformAdmin` — все; иначе только своя | 200, `{items:[...]}` |
| POST | `/api/v1/organizations/{orgId}/teams` | `PlatformAdmin` или (`OrgID==orgId` и scope `admin`) | 201, команда |
| GET | `/api/v1/organizations/{orgId}/teams` | то же | 200, `{items:[...]}` |

Правила:

- JSON-декод с `http.MaxBytesReader` (например, 1 MiB), отклонять лишние поля;
- валидация: `name` 1–128, `slug` `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`;
- ошибки — `WriteError` с кодами `validation_failed`, `forbidden`,
  `organization_not_found`, `team_not_found`;
- чужая организация — **404** (не 403), чтобы не раскрывать существование;
- `org_id` для создания команды берётся из пути и проверяется по principal;
- аудит: `organization.created`, `team.created`; поля `OrgID`, `ActorType=token`,
  `ActorID=TokenID`, `ResourceType`, `ResourceID`, `Details` (name/slug);
- не логировать тела запросов.

### 5. Тесты

`internal/httpapi/organizations_test.go` (httptest, стабы auth/audit, реальные
репозитории и `CMS_TEST_DB_DSN`, иначе `t.Skip`; перед тестом `migrate.Up`):

- платформенный токен создаёт организацию → 201, в БД есть запись, аудит записан;
- обычный токен → 403; без токена → 401;
- `GET /organizations`: платформенный видит все, обычный — только свою;
- создание команды: `admin` своего org → 201; чужой org → 404; без scope → 403;
- `GET .../teams`: чужая организация → 404;
- невалидный slug → 400 `validation_failed`;
- аудит содержит `organization.created`/`team.created` и `org_id`.

`internal/audit/context_test.go`: `MarkRecorded`/`WasRecorded` работают в рамках
одного контекста.

### 6. Документация

- `docs/tasks/stage-0.md`: отметить 0.10 и 0.11 выполненными;
- README: пример `curl` для создания организации с платформенным токеном;
- примечание: как выдать первый платформенный токен (SQL/вручную до появления CLI).

## Ограничения

- Новые зависимости: `prometheus/client_golang` (0.10); больше нет.
- Не менять `migrations/00001_init.sql`; только новая 00002.
- Не менять `api/openapi.yaml` (контракт уже есть).
- Не редактировать сгенерированный sqlc-код.
- Один PR ≤ 400 строк; 0.10 и 0.11 — раздельные коммиты. Если 0.11 не влезает —
  остановись после 0.10 и предложи разбить 0.11 на «auth wiring» и «CRUD».

## Проверка (выполнить и показать вывод)

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate status
```

## Формат ответа

1. План (6–8 пунктов).
2. Файлы.
3. Код/дифф, миграция 00002, сгенерированный sqlc.
4. Вывод проверок.
5. Риски и решения (humа vs chi, platform admin, аудит без дублей).
