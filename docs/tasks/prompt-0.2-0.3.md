# Промпт: задачи 0.2–0.3 (request ID, логи, chi + huma, OpenAPI)

Скопировать целиком в DeepSeek. Контекст-файлы приложить или открыть в репозитории.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни последовательно задачи **0.2** и **0.3** из `docs/tasks/stage-0.md`.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила проекта, стек, запреты, Definition of Done.
- `docs/architecture.md` — компоненты и потоки.
- `docs/domain.md` — сущности и инварианты (для понимания, код не нужен).
- `api/openapi.yaml` — целевой контракт API (не переписывай его).
- `docs/tasks/stage-0.md` — задачи 0.2 и 0.3.
- `cmd/cms/main.go`, `internal/config/config.go`, `internal/db/db.go` — текущее состояние.

## Что уже есть

- Go 1.25+ (установлен 1.27.4), PostgreSQL 18.
- `main.go`: `http.ServeMux`, `/healthz`, `/readyz` (ready пингует БД через `pgxpool`).
- Конфиг и пул БД работают, тесты `config` и `db` зелёные.
- `chi` и `huma` ещё не подключены.
- `api/openapi.yaml` — ручной контракт; на этом этапе он не генерируется из кода.

## Задача 0.2 — request ID и структурные логи

### Цель

Сквозной `request_id` для каждого запроса и единый формат access-лога.

### Входит

1. Пакет `internal/httpapi` (создать), файлы:
   - `requestid.go` — middleware `RequestID(next http.Handler) http.Handler`:
     - читает `X-Request-ID` из запроса;
     - принимает значение только если оно непустое, ≤ 128 символов и состоит из
       печатных ASCII (0x20–0x7E); иначе генерирует UUID v4;
     - кладёт id в контекст (неэкспортируемый ключ) и в заголовок ответа `X-Request-ID`;
     - экспортирует `RequestIDFromContext(ctx context.Context) string`.
   - `logging.go` — middleware `Logger(logger *slog.Logger) func(http.Handler) http.Handler`:
     - оборачивает `ResponseWriter`, чтобы получить статус и число байт;
     - после запроса пишет `logger.Info` (для статуса ≥ 500 — `logger.Warn`);
     - поля: `request_id`, `method`, `path` (только `URL.Path`, без query), `status`,
       `duration_ms`, `bytes`, `remote_ip`;
     - не логирует заголовки, query и тела запросов.
2. UUID v4 — без новых зависимостей: `crypto/rand`, формат 8-4-4-4-12,
   версия 4, variant 10xx. Ошибку `rand.Read` обработать (fallback — hex от времени).
3. `middleware_test.go`:
   - при переданном `X-Request-ID` он возвращается в ответе и доступен из контекста;
   - без заголовка генерируется id формата UUID v4;
   - невалидный заголовок (`""`, длиннее 128, с непечатными символами) заменяется;
   - лог содержит обязательные поля (проверить через `slog.NewJSONHandler` в `bytes.Buffer`).
4. Порядок middleware: `RequestID → Logger → Recoverer → Timeout`.

### Не входит

- трассировка OpenTelemetry;
- логирование тел запросов/ответов;
- маскирование полей (появится вместе с аудитом).

## Задача 0.3 — роутер chi + huma и OpenAPI

### Цель

Каркас HTTP-слоя: chi, huma v2, OpenAPI 3.1, health вне версии API.

### Входит

1. Зависимости (только эти, стек уже утверждён):
   ```bash
   go get github.com/go-chi/chi/v5@latest
   go get github.com/danielgtaylor/huma/v2@latest
   go mod tidy
   ```
   Перед кодом проверь API: `go doc github.com/danielgtaylor/huma/v2` и адаптер для chi
   (`humachi` или аналог в установленной версии). Не выдумывай сигнатуры.
2. `internal/httpapi/router.go`:
   - `func New(logger *slog.Logger, pool *pgxpool.Pool) http.Handler`;
   - chi-роутер, middleware из 0.2 + `middleware.Recoverer` + `middleware.Timeout(30*time.Second)`;
   - `/healthz` — 200 `ok`, без авторизации;
   - `/readyz` — существующая проверка БД (перенести `readyHandler` в `internal/httpapi/health.go`,
     поведение не менять: 200/503);
   - `/api/v1` — группа, в которой создаётся huma API:
     `huma.DefaultConfig("CMS API", "1.0.0")`, OpenAPI 3.1;
   - OpenAPI должен отдаваться по **`/api/v1/openapi.json`** (проверь тестом; если адаптер
     huma игнорирует префикс подроутера — настрой `OpenAPIPath` так, чтобы URL был именно такой).
3. Обработчики 404/405:
   - JSON с `Content-Type: application/json` и телом вида
     `{"title":"Not Found","status":404}` / `{"title":"Method Not Allowed","status":405}`;
   - полноценный RFC 9457 — задача 0.4, здесь не реализуй.
4. `main.go`: заменить `http.ServeMux` на `httpapi.New(logger, pool)`.
   `handleHealthz`/`readyHandler` из `main.go` удалить (переехали).
5. `router_test.go` (httptest, без реальной БД для health/openapi):
   - `GET /api/v1/openapi.json` → 200, `Content-Type: application/json`,
     JSON парсится, `openapi` начинается с `3.1`;
   - `GET /healthz` → 200 `ok`, без авторизации;
   - `GET /api/v1/unknown` → 404, `application/json`, есть `title` и `status`;
   - `X-Request-ID` присутствует в ответе на любой запрос.
6. Обновить `docs/tasks/stage-0.md`: отметить 0.2 и 0.3 выполненными (кратко, без переписывания).

### Не входит

- реальные ресурсные эндпоинты (организации, сертификаты) — задача 0.11;
- аутентификация и PAT — задача 0.8;
- `/metrics` — задача 0.10;
- изменение `api/openapi.yaml`, миграций, схемы БД.

## Ограничения

- Не добавляй зависимости, кроме `chi` и `huma`.
- Не меняй миграции и `schema/`.
- Не меняй поведение `/readyz` (пинг БД).
- Не логируй секреты, query, тела, заголовки `Authorization`.
- Не редактируй сгенерированные файлы.
- Один PR ≤ 400 строк; реализуй 0.2, прогони проверки, затем 0.3.
- Если API `huma` не совпадает с ожидаемым — не угадывай: покажи `go doc`, предложи
  рабочий вариант и остановись на этом месте.

## Проверка (обязательно выполнить и показать вывод)

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

Ожидается: сборка и тесты зелёные, `gofmt -l` пуст. `go test -race` на Windows без gcc
не запускай (в CI Ubuntu он есть).

## Формат ответа

1. Краткий план (5–7 пунктов).
2. Список изменённых/созданных файлов.
3. Код или дифф по файлам.
4. Вывод команд проверки.
5. Риски и что осталось (например, 404 будет заменён на RFC 9457 в 0.4).

---

## Примечания для человека

- Промпт рассчитан на два шага в одном PR: 0.2 → проверка → 0.3.
- Если ИИ начнёт менять `api/openapi.yaml` или добавлять auth/metrics — остановить:
  это выходит за рамки задач.
- После выполнения стоит вручную проверить: `curl -i http://127.0.0.1:8080/api/v1/openapi.json`
  и наличие `X-Request-ID` в ответе.
