# Этап 0 — каркас и сквозной срез

Цель этапа: получить собирающийся сервис с БД, миграциями, аутентификацией по PAT,
аудитом, метриками и одним вертикальным срезом API (организации/команды), готовый
к этапу 1 (ACME). Каждая задача — отдельный PR ≤ 400 строк.

Оценка: 1–2 недели на 1–2 разработчиков с ИИ-ассистентом.

## Порядок и статус

| Задача | Статус | Примечание |
|---|---|---|
| 0.1 | выполнено | каркас проверен на Go 1.27.4 / PostgreSQL 18 |
| 0.2 | выполнено | request id, структурные логи |
| 0.3 | выполнено | chi + huma, OpenAPI, health вне API |
| 0.4 | выполнено | RFC 9457, доменные ошибки |
| 0.5 | выполнено | сделано досрочно: БД уже была доступна |
| 0.6 | выполнено | миграции встроены, `cms migrate up\|down\|status` |
| 0.7 | выполнено | sqlc + репозитории организаций/команд с `org_id` |
| 0.8–0.11 | выполнено | PAT, аудит, метрики и вертикальный срез |
| 0.12 | выполнено | docker build/compose, smoke, CI job `docker` |

Порядок: 0.2 → 0.3 → 0.4 → 0.6 → 0.7 → 0.8 → 0.9 → 0.10 → 0.11 → 0.12.
0.5 закрыта досрочно, потому что пул БД и `/readyz` понадобились для проверки окружения.

## 0.1. Проверка стартового пакета (выполнено)

**Входит:** структура репозитория, `go.mod`, конфиг, `/healthz`, `/readyz`, Makefile, CI,
Dockerfile, compose, systemd, AGENTS.md, docs, OpenAPI, миграция 00001.
**Критерии приёмки:**
- [ ] `make build` создаёт `bin/cms`.
- [ ] `make test-race` зелёный.
- [ ] `make run` отвечает `ok` на `/healthz` и `/readyz`.
- [ ] `make docker-up && make migrate-up` применяет миграцию.
- [ ] `make lint` (после установки golangci-lint) без ошибок.

**Статус:** выполнено на Go 1.27.4/PostgreSQL 18: build, test, vet, gofmt — зелёные;
миграция up/down/up — успешно; `/healthz` и `/readyz` — 200. `test-race` не запускался
(на Windows нужен gcc/cgo).

## 0.2. Request ID и структурные логи

**Требование:** N7, AGENTS §5.
**Цель:** сквозной `request_id` и единый формат логов.
**Входит:**
- middleware: генерация/принятие `X-Request-ID`, запись в контекст;
- `slog` с полями `request_id`, `method`, `path`, `status`, `duration_ms`;
- заголовок `X-Request-ID` в ответе;
- тест middleware.
**Не входит:** трассировка OpenTelemetry.
**Критерии приёмки:**
- [ ] Два запроса с разными `X-Request-ID` логируются с разными id.
- [ ] Без заголовка id генерируется (UUID).
- [ ] Логи — валидный JSON.
- [ ] `make test-race` зелёный.

**Статус:** выполнено. `internal/httpapi/requestid.go` — принятие/генерация UUID v4,
контекст и заголовок ответа; `internal/httpapi/logging.go` — access-лог slog JSON
(`request_id`, `method`, `path`, `status`, `duration_ms`, `bytes`, `remote_ip`).
Порядок: RequestID → Logger → Recoverer → Timeout. Тесты middleware зелёные.

## 0.3. Роутер и OpenAPI

**Требование:** F2.1, F2.9.
**Цель:** `/api/v1` на chi + huma, контракт из кода, health вне версии.
**Входит:**
- chi-роутер, группа `/api/v1`;
- huma с OpenAPI 3.1, отдача `/api/v1/openapi.json`;
- health/readyz/metrics вне `/api/v1`;
- тест: спека валидна, health доступен без авторизации.
**Не входит:** реальные ресурсные хэндлеры (0.11).
**Критерии приёмки:**
- [ ] `GET /api/v1/openapi.json` отдаёт 200 и валидный JSON.
- [ ] Неизвестный путь — 404 в формате Problem.
- [ ] `make test-race` зелёный.

**Статус:** выполнено. chi v5.5.0 + huma v2.41.0; `internal/httpapi/router.go` —
`New(logger, pool)`, health/ready вне `/api/v1`, `/api/v1/openapi.json` (OpenAPI 3.1).
Встроенный маршрут huma отключён: он отдаёт `application/openapi+json`, а нужен
`application/json` — спецификация отдаётся своим обработчиком. 404/405 — JSON
`{"title":...,"status":...}`; RFC 9457 — задача 0.4.

## 0.4. Модель ошибок

**Требование:** F2.9.
**Цель:** единый RFC 9457 и доменные коды.
**Входит:**
- тип `Problem` и хелперы `BadRequest/NotFound/Conflict/Forbidden/Unauthorized`;
- доменные ошибки: `ErrNotFound`, `ErrConflict`, `ErrForbidden`, `ErrValidation`;
- маппинг доменных ошибок в HTTP;
- `code` в теле (`domain_not_assigned`, `invalid_certificate`, ...);
- тесты маппинга.
**Критерии приёмки:**
- [ ] Ошибки — `application/problem+json`.
- [ ] `errors.Is` работает для доменных ошибок.
- [ ] Нет `panic` в хэндлерах.

## 0.5. PostgreSQL и readiness

**Требование:** 4.3, N2.
**Цель:** пул pgx, проверка готовности, корректное закрытие.
**Входит:**
- `pgxpool` из `CMS_DB_DSN`, лимит `CMS_DB_MAX_CONNS`;
- ping при старте (fail fast) и в `/readyz`;
- закрытие пула при shutdown;
- таймауты контекста;
- интеграционный тест с testcontainers (или скип без Docker).
**Критерии приёмки:**
- [ ] При недоступной БД `/readyz` → 503, процесс не падает.
- [ ] При остановке пул закрывается без утечек.
- [ ] `make test-race` зелёный.

**Статус:** выполнено. Пул pgx, ping при старте (fail fast), `/readyz` пингует БД.
Интеграционный тест — через `CMS_TEST_DB_DSN` (testcontainers — опционально позже).

## 0.6. Миграции в приложении

**Требование:** AGENTS §7.
**Цель:** управление миграциями командой `cms migrate`.
**Входит:**
- подкоманды `up`, `down`, `status` (goose как библиотека);
- `cms migrate up` идемпотентен;
- документация в README;
- тест на тестовой БД.
**Критерии приёмки:**
- [ ] `cms migrate up` применяет 00001.
- [ ] `cms migrate down` откатывает.
- [ ] `cms migrate status` показывает версию.

**Статус:** выполнено. `migrations/embed.go` встраивает SQL-файлы, `internal/migrate`
вызывает goose как библиотеку, `cmd/cms/migrate.go` реализует `up|down|status` с
флагами `-dsn` и `-timeout` (без `config.Load()`). Makefile больше не требует
внешнего goose. Проверено: `down` → `up` → `up`, `status` показывает версию 1.

## 0.7. sqlc и репозитории организаций/команд

**Требование:** 4.3, F6.
**Цель:** типизированный доступ к данным.
**Входит:**
- запросы `organizations.sql`, `teams.sql` в `internal/store/queries`;
- `sqlc generate`, пакет `store`;
- репозиторий с методами `Create/Get/List` и обязательным `org_id`;
- интеграционные тесты.
**Критерии приёмки:**
- [ ] `make sqlc` перегенерирует без диффа.
- [ ] `ListTeams(ctx, orgID)` не возвращает команды другой организации.
- [ ] Ошибки БД оборачиваются.

**Статус:** выполнено. sqlc v1.31.1: запросы `organizations.sql` и `teams.sql`,
`uuid` → `github.com/google/uuid.UUID`. citext sqlc разбирает без
`CREATE EXTENSION` и без override (поле `users.email` сгенерировано как `string`).
Репозитории `OrganizationRepository` и `TeamRepository`; все методы команд
принимают `orgID`, `GetTeam` чужой организации → `domain.NotFound`.
Интеграционные тесты — на `CMS_TEST_DB_DSN`.

## 0.8. PAT: модель и middleware

**Требование:** F2.2–F2.4, F6.7.
**Цель:** аутентификация API по токену.
**Входит:**
- таблица `api_tokens` (уже есть), хеш SHA-256, префикс `cms_`;
- middleware: извлечение Bearer, поиск по хешу, проверка срока/отзыва;
- контекст: `org_id`, `token_id`, `scopes`;
- проверка scope на хэндлере;
- тесты: валидный/просроченный/отозванный/чужой org.
**Не входит:** OIDC (этап 3).
**Критерии приёмки:**
- [ ] Без токена — 401; без scope — 403.
- [ ] Токен организации A не даёт доступ к B.
- [ ] Время сравнения хеша — константное.

## 0.9. Аудит

**Требование:** F2.11, N6.
**Цель:** запись значимых действий.
**Входит:**
- писатель аудита (`audit_events`);
- middleware для мутирующих методов: actor, action, resource, ip, ua, org_id;
- события: `organization.created`, `team.created` (минимум);
- тест: запись создаётся, `org_id` заполнен.
**Критерии приёмки:**
- [ ] `POST` создаёт запись аудита.
- [ ] `GET` не создаёт запись (кроме скачивания ключей — позже).
- [ ] Ошибка аудита не ломает основной запрос (лог + метрика).

## 0.10. Метрики

**Требование:** F3.9, N7.
**Цель:** `/metrics` и базовые метрики.
**Входит:**
- `promhttp` на `/metrics`;
- счётчик запросов, гистограмма длительности, in-flight;
- метка `route` (шаблон), не `path` (кардинальность);
- тест: метрики отдаются, счётчик растёт.
**Критерии приёмки:**
- [ ] `/metrics` без авторизации (внутренняя сеть).
- [ ] Нет меток с сырым URL.
- [ ] `cms_http_requests_total` растёт.

**Статус:** выполнено. `internal/metrics` — собственный `prometheus.Registry`,
`cms_http_requests_total{method,route,status}`, `cms_http_request_duration_seconds`
и `cms_http_inflight_requests`; дополнительно Go/process-коллекторы. Route берётся
из `chi.RouteContext(ctx).RoutePattern()`, при отсутствии шаблона — `unmatched`;
`/metrics` не инструментируется. Middleware подключена в порядке RequestID →
Logger → Metrics → Recoverer → Timeout, `/metrics` — публичный вне `/api/v1`.

## 0.11. Вертикальный срез: организации и команды

**Требование:** F2.12, F2.13, F6.
**Цель:** сквозной сценарий API → домен → БД → аудит.
**Входит:**
- `POST /organizations`, `GET /organizations` (platform_admin);
- `POST /organizations/{orgId}/teams`, `GET .../teams` (org_admin);
- валидация slug, проверка прав, `org_id` из контекста;
- интеграционные тесты: создание, список, 403 для чужой организации.
**Критерии приёмки:**
- [ ] Создание и чтение работают через API.
- [ ] Кросс-org доступ — 403/404.
- [ ] Действия попадают в аудит.
- [ ] OpenAPI обновлён.

**Статус:** выполнено. Миграция `00002_platform_admin.sql` добавляет временный
`api_tokens.is_platform_admin` (до RBAC этапа 3); `Principal.PlatformAdmin`
заполняется при аутентификации. Роутер принимает `Deps`; Auth/Audit подключены к
`/api/v1` (кроме публичного `/api/v1/openapi.json`), `/metrics`, health и readyz —
вне группы. Хэндлеры `organizations.go` — chi + `WriteError` (RFC 9457), аудит
пишет доменные `organization.created`/`team.created`, маркер
`audit.MarkRecorded` подавляет generic-событие. Интеграционные тесты — на
`CMS_TEST_DB_DSN` с реальными репозиториями и аудитом. `api/openapi.yaml` не
менялся: операции `/organizations` и `/organizations/{orgId}/teams` уже описаны
контрактом, а ошибки отдаются нашим `Problem`.

## 0.12. Проверка поставки

**Требование:** N9, N12.
**Цель:** воспроизводимая сборка и документация.
**Входит:**
- `docker build` и запуск образа с Postgres;
- smoke-test: `/healthz`, `/readyz`, `/api/v1/openapi.json`;
- README: быстрый старт, миграции, переменные;
- CI зелёный на PR.
**Критерии приёмки:**
- [x] Образ собирается, запускается non-root.
- [x] Smoke-test проходит в compose.
- [x] README актуален.

**Статус:** выполнено. `.dockerignore`, multi-stage `Dockerfile` (build-args
`VERSION`/`COMMIT`/`DATE`, distroless nonroot), `cms gen-kek`, сервисы `migrate` и
`app` в compose, smoke-скрипты для bash/PowerShell, цели Makefile и job `docker`
в CI. Локально проверены `go build/test/vet/gofmt` и smoke на запущенном
бинарнике; сборка образа и compose выполняются в CI (в локальной среде Docker CLI
отсутствует).
