# Промпт: задачи 0.8–0.9 (PAT и аудит)

Скопировать целиком в DeepSeek. Выполнять после 0.2–0.7.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни последовательно задачи **0.8** и **0.9** из `docs/tasks/stage-0.md`.
Сначала 0.8, проверка, затем 0.9.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/tasks/stage-0.md` — задачи 0.8 и 0.9.
- `docs/domain.md` — роли, инварианты, аудит.
- `api/openapi.yaml` — контракт (пока не меняй).
- `migrations/00001_init.sql` — таблицы `api_tokens`, `audit_events` уже есть.
- `internal/httpapi/` — router, requestid, logging, problem, health.
- `internal/domain/errors.go`, `internal/store/`, `internal/repository/` — текущее состояние.

## Что уже есть

- 0.2–0.4: chi + huma, `X-Request-ID`, логи, RFC 9457 (`WriteError`).
- 0.5: пул pgx, `/readyz`.
- 0.6: `cms migrate up|down|status`.
- 0.7: sqlc, репозитории организаций/команд.
- Аутентификации и аудита ещё нет.

---

## Задача 0.8 — PAT: модель и middleware

### Цель

Аутентификация API по персональному токену: генерация, хеширование, проверка,
контекст с `org_id` и scopes, проверка scope.

### Формат токена

- Префикс `cms_`, затем 32 случайных байта в base64url без padding.
- В БД хранится только `SHA-256` от полного токена (`api_tokens.token_hash`).
- Полный токен показывается один раз при создании.

### Файлы

1. `internal/auth/principal.go`:
   ```go
   type Principal struct {
       TokenID uuid.UUID
       OrgID   uuid.UUID
       TeamID  *uuid.UUID
       Scopes  []string
   }

   func WithPrincipal(ctx context.Context, p Principal) context.Context
   func PrincipalFromContext(ctx context.Context) (Principal, bool)
   func (p Principal) HasScope(scope string) bool
   ```
   `Scopes` копировать, не хранить ссылку на срез из БД.

2. `internal/auth/token.go`:
   ```go
   const Prefix = "cms_"

   func GenerateToken() (raw string, hash []byte, err error)
   func HashToken(raw string) []byte
   ```
   - `crypto/rand`, `base64.RawURLEncoding`;
   - `sha256.Sum256`; hash — 32 байта;
   - ошибки `rand` оборачивать.

3. `internal/auth/service.go`:
   ```go
   type Repository interface {
       CreateToken(ctx context.Context, p CreateTokenParams) (store.ApiToken, error)
       GetTokenByHash(ctx context.Context, hash []byte) (store.ApiToken, error)
       RevokeToken(ctx context.Context, orgID, tokenID uuid.UUID) error
       TouchToken(ctx context.Context, tokenID uuid.UUID) error
   }

   type Service struct { repo Repository; now func() time.Time }

   func NewService(repo Repository) *Service
   func (s *Service) Create(ctx context.Context, orgID uuid.UUID, teamID *uuid.UUID, name string, scopes []string, expiresAt *time.Time) (string, store.ApiToken, error)
   func (s *Service) Authenticate(ctx context.Context, raw string) (Principal, error)
   func (s *Service) Revoke(ctx context.Context, orgID, tokenID uuid.UUID) error
   ```
   - `Create`: валидировать непустые name/scopes, допустимые scopes
     (`cert:read`, `cert:issue`, `cert:download`, `deploy:run`, `admin`);
     имя типа строки — как сгенерирует sqlc (`store.ApiToken`).
   - `Authenticate`:
     - проверить префикс и длину;
     - вычислить hash, найти в БД;
     - сравнить сохранённый и вычисленный hash через
       `crypto/subtle.ConstantTimeCompare`;
     - отклонить `revoked_at != nil`, `expires_at <= now`;
     - вернуть `Principal`; любые причины — одна ошибка `domain.ErrUnauthorized`
       (не раскрывать, что именно не так);
     - `TouchToken` — best-effort, не блокировать запрос, ошибку только логировать.
4. `internal/repository/tokens.go` + `internal/store/queries/tokens.sql`:
   - `CreateToken`, `GetTokenByHash`, `RevokeToken`, `TouchToken`;
   - создать через sqlc, не редактировать вручную.
5. `internal/httpapi/auth.go`:
   ```go
   type Authenticator interface {
       Authenticate(ctx context.Context, raw string) (auth.Principal, error)
   }

   func Auth(authenticator Authenticator) func(http.Handler) http.Handler
   func RequireScope(scope string) func(http.Handler) http.Handler
   ```
   - `Authorization: Bearer <token>` (схема без учёта регистра);
   - нет/невалидный токен → 401 через `httpapi.WriteError` + `WWW-Authenticate: Bearer`;
   - успех → `auth.WithPrincipal` и `next`;
   - `RequireScope` → 403 `domain.Forbidden("insufficient_scope", ...)`.
6. Не подключай `Auth` к `/api/v1` целиком: OpenAPI должен остаться публичным.
   Middleware будет применяться к защищённым операциям в 0.11.
7. Тесты:
   - `internal/auth/token_test.go`: формат, префикс, hash детерминирован;
   - `internal/auth/service_test.go` (фейковый Repository): валидный токен, просроченный,
     отозванный, неизвестный, неверный префикс, scopes;
   - `internal/httpapi/auth_test.go`: без токена 401 + Problem; валидный токен
     пробрасывает principal; `RequireScope` без scope → 403; токен org A
     в тестовом хэндлере не даёт доступ к org B (проверка `principal.OrgID`).
   - `internal/repository/tokens_test.go` (интеграционный, `CMS_TEST_DB_DSN`,
     иначе `t.Skip`): создать/аутентифицировать/отозвать; просроченный не проходит.

### Не входит

- OIDC/ADFS (этап 3);
- HTTP-эндпоинты создания/списка токенов (0.11);
- rate limiting.

---

## Задача 0.9 — аудит

### Цель

Запись значимых действий в `audit_events`; сбой аудита не ломает основной запрос.

### Файлы

1. `internal/audit/event.go`:
   ```go
   type Event struct {
       OrgID        *uuid.UUID
       ActorType    string
       ActorID      string
       Action       string
       ResourceType string
       ResourceID   string
       IP           string
       UserAgent    string
       Details      map[string]any
   }

   type Writer interface {
       Write(ctx context.Context, e Event) error
   }
   ```
2. `internal/audit/context.go`:
   ```go
   func WithAction(ctx context.Context, action, resourceType, resourceID string) context.Context
   func ActionFromContext(ctx context.Context) (action, resourceType, resourceID string, ok bool)
   ```
3. `internal/audit/repository.go` — реализация `Writer` через sqlc:
   - `internal/store/queries/audit.sql`:
     ```sql
     -- name: CreateAuditEvent :exec
     INSERT INTO audit_events
         (org_id, actor_type, actor_id, action, resource_type, resource_id, ip, user_agent, details)
     VALUES
         ($1, $2, $3, $4, $5, $6, NULLIF($7, '')::inet, $8, $9::jsonb);
     ```
   - `details` маршалится в JSON-строку и передаётся как `string` (параметр `$9::jsonb`);
     ошибка маршалинга → `{}`.
4. `internal/httpapi/audit.go`:
   ```go
   func Audit(w audit.Writer, logger *slog.Logger) func(http.Handler) http.Handler
   ```
   - только методы `POST`, `PUT`, `PATCH`, `DELETE`;
   - после `next`: взять principal из контекста (если есть), action/resource из
     `audit.ActionFromContext`, иначе `action = "http." + lower(method)`,
     `resource_type = "http"`, `resource_id = r.URL.Path`;
   - поля: `org_id`, `actor_type` (`token`/`anonymous`), `actor_id`, `ip`
     (из `RemoteAddr`, без доверия `X-Forwarded-For`), `user_agent` (обрезать до 512),
     `details`: `{method, path, status, duration_ms, request_id}`;
   - ошибку записи логировать (`audit write failed`), ответ не менять;
   - публичные пути (`/healthz`, `/readyz`, `/metrics`, `/api/v1/openapi.json`)
     не аудировать.
5. Подключить `Audit` в `router.go` для `/api/v1` (после auth, когда появится в 0.11;
   сейчас — для мутирующих запросов, principal может отсутствовать).
6. Тесты:
   - `internal/httpapi/audit_test.go` (фейковый `Writer`): POST создаёт событие,
     GET — нет; поля `org_id`/`actor_id` из principal; `action` из контекста;
     ошибка writer'а не меняет статус ответа;
   - `internal/audit/repository_test.go` (интеграционный, `CMS_TEST_DB_DSN`):
     запись и чтение события, `org_id` заполнен.

### Не входит

- аудит GET-запросов (кроме будущего скачивания ключей);
- выгрузка аудита в SIEM (N13 — позже);
- retention-джоба (N6 — позже);
- аудит OIDC-входов (этап 3).

---

## Ограничения

- Новых зависимостей нет: `crypto/*`, `encoding/json`, `github.com/google/uuid`
  (уже добавлен в 0.7).
- Не менять миграции и `schema/`.
- Не логировать токены, ключи и тела запросов.
- Один PR ≤ 400 строк; 0.8 и 0.9 — раздельные коммиты.
- Если `sqlc` не понимает `text[]`/`jsonb` — используй существующие типы pgx
  и опиши решение; не меняй схему.

## Проверка (выполнить и показать вывод)

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate status   # при доступной БД
```

## Формат ответа

1. План (5–8 пунктов).
2. Файлы.
3. Код/дифф и сгенерированные sqlc-файлы.
4. Вывод проверок.
5. Риски: что осталось (подключение auth к операциям, аудит скачивания ключей).
