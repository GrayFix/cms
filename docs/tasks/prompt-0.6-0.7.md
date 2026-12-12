# Промпт: задачи 0.6–0.7 (миграции в бинарнике, sqlc и репозитории)

Важно: **0.5 уже выполнена** (пул pgx, `/readyz`, тесты). В промпте она только
закрывается проверкой — заново не реализуй.

Скопировать целиком в DeepSeek. Выполнять после 0.2–0.4.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни последовательно задачи **0.6** и **0.7** из `docs/tasks/stage-0.md`.
Сначала 0.6, проверка, затем 0.7.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/tasks/stage-0.md` — задачи 0.5, 0.6, 0.7.
- `docs/dev-setup.md` — локальная среда (Go 1.27.4, PostgreSQL 18, DSN).
- `migrations/00001_init.sql`, `schema/schema.sql`, `sqlc.yaml`.
- `internal/db/db.go`, `cmd/cms/main.go`, `internal/httpapi/` — текущее состояние.

## Что уже есть

- 0.5: `internal/db` (pgxpool, ping), `/readyz` проверяет БД, тесты.
- 0.2–0.4: `internal/httpapi` (chi + huma, request id, логи, Problem/RFC 9457).
- Миграция 00001 применяется внешним `goose`.
- `sqlc` ещё не настроен, запросов и репозиториев нет.

## 0.5 — только закрыть

Не переписывай. Проверь, что `internal/db` и `/readyz` работают, и отметь 0.5
выполненной в `docs/tasks/stage-0.md` (если ещё не отмечено).

## Задача 0.6 — миграции внутри бинарника

### Цель

`cms migrate up|down|status` без внешнего `goose`; миграции встроены в бинарник.

### Входит

1. `migrations/embed.go`:
   ```go
   package migrations

   import "embed"

   //go:embed *.sql
   var FS embed.FS
   ```
2. `internal/migrate/migrate.go`:
   ```go
   func Up(ctx context.Context, dsn string) error
   func Down(ctx context.Context, dsn string) error
   func Status(ctx context.Context, dsn string) error
   ```
   - `goose.SetBaseFS(migrations.FS)`, `goose.SetDialect("postgres")`;
   - `sql.Open("pgx", dsn)` с `_ "github.com/jackc/pgx/v5/stdlib"`;
   - `goose.UpContext/DownContext/StatusContext(ctx, db, ".")`;
   - закрытие `*sql.DB`, таймаут контекста задаёт вызывающий;
   - ошибки оборачивать (`fmt.Errorf`).
3. `cmd/cms/migrate.go`:
   - `cms migrate up|down|status`;
   - флаги `-dsn` (по умолчанию `CMS_DB_DSN`) и `-timeout` (по умолчанию 60s);
   - `migrate` **не должен** вызывать `config.Load()` (не требуй KEK и прочие
     настройки сервера);
   - понятный usage и ненулевой exit code при ошибке.
4. `cmd/cms/main.go`:
   - без аргументов или `serve` — текущий сервер;
   - `migrate ...` — миграции;
   - `version` — печать версии;
   - неизвестная команда — usage и exit 2.
5. `Makefile`: `migrate-up/down` вызывают `go run ./cmd/cms migrate ...`;
   добавить `migrate-status`; убрать зависимость от внешнего `GOOSE`.
6. `docs/dev-setup.md`, `README.md`: обновить команды миграций.
7. Тесты `internal/migrate/migrate_test.go` (интеграционные):
   - `Status` и повторный `Up` — при `CMS_TEST_DB_DSN`, иначе `t.Skip`;
   - деструктивный `Down` + `Up` — только при отдельном `CMS_TEST_MIGRATE_DSN`
     (чтобы не ломать параллельные тесты репозиториев), иначе `t.Skip`;
   - после `Up` проверить наличие таблицы `certificates`.

### Не входит

- изменение самих миграций;
- автоматические миграции при старте сервера;
- откат всех миграций одной командой.

## Задача 0.7 — sqlc и репозитории организаций/команд

### Цель

Типизированный доступ к БД и репозитории с обязательным `org_id`.

### Входит

1. Зависимости:
   ```bash
   go get github.com/google/uuid@latest
   ```
   `github.com/google/uuid` **согласован для этой задачи** (типы ID).
2. `sqlc.yaml`: override `uuid` → `github.com/google/uuid.UUID`.
   Проверить, что `sqlc` разбирает `schema/schema.sql` (там `citext`). Если нет —
   добавить `CREATE EXTENSION IF NOT EXISTS citext;` в `schema/schema.sql`
   (миграцию не менять) или override типа; описать решение в ответе.
3. `internal/store/queries/organizations.sql`:
   - `CreateOrganization`, `GetOrganization`, `ListOrganizations` (limit/offset).
4. `internal/store/queries/teams.sql`:
   - `CreateTeam`, `GetTeam` (по `id` и `org_id`), `ListTeams` (по `org_id`).
5. `sqlc generate`; сгенерированный код — в `internal/store` (не редактировать вручную).
6. `internal/repository/organizations.go` и `teams.go`:
   ```go
   type OrganizationRepository struct { ... }
   func NewOrganizationRepository(pool *pgxpool.Pool) *OrganizationRepository
   func (r *OrganizationRepository) Create(ctx context.Context, name, slug string) (store.Organization, error)
   func (r *OrganizationRepository) Get(ctx context.Context, id uuid.UUID) (store.Organization, error)
   func (r *OrganizationRepository) List(ctx context.Context, limit, offset int32) ([]store.Organization, error)
   ```
   аналогично для команд, но **все методы команд принимают `orgID`** и включают его
   в запрос. `GetTeam` чужой организации → `domain.NotFound("team_not_found", ...)`.
7. Тесты `internal/repository/*_test.go` (интеграционные, `CMS_TEST_DB_DSN`,
   иначе `t.Skip`):
   - в начале теста вызвать `migrate.Up` (идемпотентно), чтобы схема была актуальна;
   - создание организации и команды;
   - `ListTeams(orgA)` не возвращает команды `orgB`;
   - `GetTeam(orgB, teamA)` → `domain.ErrNotFound`;
   - cleanup через `t.Cleanup` (удалить организацию, каскад).
8. `docs/tasks/stage-0.md`: отметить 0.6 и 0.7 выполненными.

### Не входит

- API-хэндлеры (0.11);
- аутентификация (0.8);
- пагинация cursor (пока limit/offset);
- другие таблицы (issuers, certificates и т.д.).

## Ограничения

- Новые зависимости: только `google/uuid` (0.7); goose уже в стеке.
- Не менять `migrations/00001_init.sql` и бизнес-схему.
- Не редактировать сгенерированный код sqlc.
- Один PR ≤ 400 строк; 0.6 и 0.7 — раздельные коммиты, при превышении лимита
  остановись после 0.6.
- `migrate` не должен зависеть от конфигурации сервера (KEK, OIDC и т.д.).

## Проверка (выполнить и показать вывод)

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate status   # при доступной БД
```

Ожидается: всё зелёное, `gofmt -l` пуст, `migrate status` показывает версию 1.

## Формат ответа

1. План (5–8 пунктов).
2. Файлы.
3. Код/дифф и сгенерированные sqlc-файлы.
4. Вывод проверок.
5. Риски/решения (например, как обошли `citext` в sqlc).
