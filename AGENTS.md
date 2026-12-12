# AGENTS.md — правила разработки CMS

Этот файл — обязательный контекст для любого ИИ-ассистента (DeepSeek) и человека,
работающего в репозитории. Если правило конфликтует с задачей — правило важнее,
исключение согласуется в PR.

## 1. Что это за проект

CMS (Certificate Management Service) — сервис централизованного выпуска, хранения,
раздачи и мониторинга TLS-сертификатов для 100+ сервисов (nginx, Windows/IIS).

Источники истины (читать перед задачей):

| Документ | Что содержит |
|---|---|
| `TZ-cert-service.md` (внешний документ) | Техническое задание, требования F1–F7, N1–N16, D1–D5 |
| `docs/architecture.md` | Компоненты, потоки, границы |
| `docs/domain.md` | Сущности, инварианты, роли, жизненный цикл |
| `api/openapi.yaml` | Контракт API (OpenAPI 3.1) |
| `migrations/` | Схема БД (единственный источник DDL) |
| `docs/adr/` | Принятые архитектурные решения |

## 2. Стек (не менять без ADR)

| Слой | Выбор |
|---|---|
| Язык | Go 1.25+ |
| ACME | `github.com/go-acme/lego/v5` |
| HTTP | `chi` + `huma` v2 (OpenAPI 3.1 из кода) |
| UI | stdlib `html/template` + `embed`, собственный CSS (без CDN/Node) |
| Пароли | argon2id (`golang.org/x/crypto`) |
| БД | PostgreSQL 16+, `pgx` v5, `sqlc` |
| Миграции | `goose` |
| Очередь | `river` (Postgres), без Redis |
| Конфиг | env + YAML (`koanf`) |
| Логи | `log/slog`, JSON |
| Метрики | `prometheus/client_golang` |
| OIDC | `coreos/go-oidc/v3`, провайдер ADFS |
| RBAC | `casbin` v2 |
| PFX/JKS | `go-pkcs12`, `keystore-go/v4` |
| Push-раздача | `golang.org/x/crypto/ssh` + `github.com/pkg/sftp`; S3 — `aws-sdk-go-v2` (`config`, `credentials`, `service/s3`) |
| Крипто | `crypto/*` stdlib; AES-256-GCM для ключей |

Запрещено добавлять зависимости вне этого списка без явного согласования в задаче.
Запрещено использовать `plugin`, `cgo`, `unsafe` без ADR.

## 3. Структура репозитория

```
cmd/cms/               точка входа
internal/config/       конфигурация и валидация
internal/version/      версия сборки
internal/httpapi/      HTTP-слой (роутер, middleware, handlers)
internal/web/          server-rendered UI администратора, шаблоны и статика
internal/i18n/         словари RU/EN и выбор языка
internal/store/        sqlc: схема, запросы, сгенерированный код
internal/domain/       сущности, инварианты, ошибки домена
internal/acme/         lego, DNS-01, продление
internal/keystore/     шифрование ключей (KEK/DEK)
internal/deploy/       раздача (pull/push), hooks
internal/probe/        мониторинг TLS
internal/notify/       e-mail, webhook, MAX
internal/auth/         OIDC, PAT, RBAC
internal/audit/        журнал аудита
migrations/            goose-миграции
api/openapi.yaml       контракт API
docs/                  архитектура, домен, ADR, задачи
deploy/                systemd, docker-compose
```

Правила:

- `internal/...` нельзя импортировать из внешних модулей — это осознанно.
- Пакет `domain` не импортирует `store`, `httpapi`, `acme`.
- Интерфейсы объявляются на стороне потребителя, не производителя.
- Циклические импорты запрещены.

### 3.1. Временные файлы и кэши

Все временные, кэш- и tool-каталоги — **внутри корня проекта**:

```
.cache/     кэши Go (go-build, go-mod)
.tmp/       временные файлы сборки, тестов, скриптов
.tools/     локально установленные CLI (bin/)
.secrets/   ключи и секреты (gitignored)
```

Не использовать `%TEMP%`, `%LOCALAPPDATA%`, `$HOME/go`, `/tmp` для сборки,
тестов, `go install` и скриптов: это вызывает подтверждения доступа и оставляет
мусор вне проекта.

- Go: `GOCACHE=.cache/go-build`, `GOMODCACHE=.cache/go-mod`,
  `GOTMPDIR=.tmp`, `GOBIN=.tools/bin`.
- `Makefile` задаёт эти значения по умолчанию; скрипты используют пути
  относительно корня проекта.
- Каталоги перечислены в `.gitignore` и `.dockerignore`.
- Если задача решается записью внутри проекта — не запрашивать повышение прав.

## 4. Команды

```bash
make help          # список целей
make build         # бинарник в bin/cms
make run           # локальный запуск
make test          # go test ./...
make test-race     # go test -race ./...
make cover         # покрытие
make lint          # golangci-lint
make vet           # go vet
make fmt           # gofmt + goimports
make tidy          # go mod tidy
make migrate-up    # применить миграции
make migrate-down  # откатить последнюю
make sqlc          # генерация кода из SQL
make docker-up     # Postgres + Pebble + Mailpit
```

Перед PR обязательны: `make tidy vet lint test-race build`.

## 5. Соглашения Go

- `context.Context` — первый аргумент, не хранится в структурах.
- Ошибки оборачиваются `fmt.Errorf("...: %w", err)`; сравнение — `errors.Is/As`.
- Доменные ошибки — типы в `internal/domain/errors.go`, не строки.
- В HTTP-хендлерах нет `panic`; паника — только в `main` при старте.
- Логи — только `slog`; поля `request_id`, `org_id`, `actor_id`, `path`, `method`.
- Время — UTC (`time.UTC`), в БД — `timestamptz`.
- Идентификаторы — UUID (`gen_random_uuid()` в БД).
- Никакого глобального состояния; зависимости передаются явно.
- Публичные функции и типы — с doc-комментарием, начинающимся с имени.
- `gofmt`/`goimports` обязательны; длина строки не регламентирована, но без фанатизма.

## 6. API

- Все эндпоинты — `/api/v1`, кроме `/healthz`, `/readyz`, `/metrics`.
- Контракт — `api/openapi.yaml`; при изменении кода контракт обновляется.
- Ошибки — RFC 9457 (`application/problem+json`) с полем `code`.
- Пагинация — cursor (`limit`, `cursor`, `next_cursor`).
- Ключи и приватные данные — `Cache-Control: no-store`.
- `POST /certificates` и `/certificates/import` поддерживают `Idempotency-Key`.
- `org_id` берётся из PAT/сессии, не из тела запроса.
- Новые поля — только обратносовместимо; удаление — через версию API.

## 7. База данных

- DDL — только через `migrations/` (goose), вперёд и назад.
- Запросы — только через `sqlc` (`internal/store/queries/*.sql`).
- Сгенерированный код (`internal/store/*.go`) не редактируется вручную.
- Любая таблица с данными организации содержит `org_id NOT NULL` (кроме справочников).
- Индексы на `org_id`, внешние ключи, `UNIQUE` — обязательны там, где это смысл.
- `updated_at` обновляется триггером, не приложением.
- Мягкое удаление — только где явно указано (`deleted_at`); иначе `DELETE`.

## 8. Безопасность

- Приватные ключи никогда не логируются, не попадают в ошибки и метрики.
- Ключи в БД — только шифротекст: DEK на сертификат, KEK — локальный (этап 1) / Vault (этап 4).
- PAT хранится как SHA-256 хеш; сравнение — за константное время.
- Проверка прав — на сервере, до выполнения операции; `org_id` проверяется всегда.
- Запрещён `exec` с интерполяцией пользовательских строк; только аргументы.
- Webhook/probe — allowlist, запрет приватных диапазонов по умолчанию (SSRF).
- Секреты — из env/файла, не в коде, не в git, не в образе.
- Новые зависимости — проверять `govulncheck` и лицензию.

## 9. Тесты

- Табличные тесты для парсинга доменов, SAN, классификации, RBAC.
- Интеграционные — `testcontainers-go` (Postgres), Pebble (ACME), mock reg.ru.
- Крипто и ACME-состояния — тесты обязательны.
- Покрытие доменного слоя ≥ 70%; ниже — обоснование в PR.
- Тесты не ходят в интернет; внешние API — только фейки.

## 10. Definition of Done

- [ ] `make tidy vet lint test-race build` зелёные.
- [ ] Тесты на новую логику; для багов — регрессионный тест.
- [ ] Обновлены OpenAPI/README/ADR, если менялся контракт или решение.
- [ ] Миграция (up/down) и `sqlc` перегенерированы, если менялась схема.
- [ ] Нет секретов в коде/логах; `gosec`/`govulncheck` без критичных.
- [ ] Проверено ревью человеком; crypto/auth/acme — построчно.

## 11. Работа с DeepSeek

1. Одна задача — один PR, ≤ 400 строк диффа, ссылка на требование ТЗ.
2. Перед генерацией ИИ получает: `AGENTS.md`, `docs/architecture.md`, `docs/domain.md`,
   `api/openapi.yaml`, релевантные миграции и файлы пакета.
3. Промпт-шаблон — `docs/tasks/prompts.md`. Обязательны: цель, границы, критерии приёмки,
   запрет на новые зависимости, формат вывода.
4. После генерации ИИ обязан запустить `make tidy vet lint test-race build` и показать результат.
5. Запрещено ИИ: менять схему без миграции; отключать тесты/линт; добавлять зависимости;
   писать секреты; придумывать API библиотек (сверять с pkg.go.dev); трогать сгенерированный код.
6. Человек проверяет каждый дифф. Для `crypto`, `auth`, `acme` — обязательное построчное ревью.

## 12. Коммиты и PR

- Conventional Commits: `feat:`, `fix:`, `chore:`, `docs:`, `test:`, `refactor:`.
- В PR: что сделано, зачем, как проверено, риски, ссылка на требование.
- Один PR — одна логическая задача; без «попутных» рефакторингов.
