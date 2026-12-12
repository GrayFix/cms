# Промпт: задача 1.0 — UI-каркас

Скопировать целиком в DeepSeek. Выполнять после 0.12 (этап 0 закрыт).

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.0 «UI-каркас»** — первый интерфейс администратора.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/architecture.md`, `docs/domain.md` — сущности и роли.
- `docs/tasks/stage-0.md` — что уже сделано (0.1–0.12).
- `api/openapi.yaml` — API (UI использует сервисы/репозитории, не HTTP-сам себя).
- `migrations/`, `schema/schema.sql`, `sqlc.yaml`.
- `internal/httpapi/`, `internal/auth/`, `internal/audit/`, `internal/repository/`.

## Что уже есть

- API `/api/v1`: организации/команды, PAT, аудит, метрики.
- `users`, `organization_members`, `team_members` в схеме, но без пароля и сессий.
- `httpapi.New(Deps)` собирает роутер; UI пока нет.
- Docker/Compose/smoke готовы.

## Решение по стеку UI

Server-rendered на **stdlib `html/template`** + встроенные статические файлы.
Без `templ`, HTMX, Node и Tailwind — минимум зависимостей, один бинарник.
CSS — небольшой собственный файл. Позже можно добавить HTMX точечно.

## 1. Миграция 00003 — локальные пользователи и сессии

Не менять 00001/00002. Новая миграция:

```sql
-- +goose Up
ALTER TABLE users ADD COLUMN password_hash text;
ALTER TABLE users ADD COLUMN is_platform_admin boolean NOT NULL DEFAULT false;

CREATE TABLE sessions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL UNIQUE,
    csrf_token   text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           inet,
    user_agent   text
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- +goose Down
DROP TABLE IF EXISTS sessions;
ALTER TABLE users DROP COLUMN IF EXISTS is_platform_admin;
ALTER TABLE users DROP COLUMN IF EXISTS password_hash;
```

- обновить `schema/schema.sql`, `sqlc generate`;
- типы: `password_hash` — `*string`, `is_platform_admin` — `bool`.

## 2. Пароли и сессии

### `internal/auth/password.go`

```go
func HashPassword(password string) (string, error)
func VerifyPassword(hash, password string) bool
```

- argon2id: m=64 MiB, t=3, p=2, salt 16, key 32; формат
  `$argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>` (base64 raw);
- сравнение — `crypto/subtle.ConstantTimeCompare`;
- минимальная длина пароля — 12 символов, максимум 256.

### `internal/auth/session.go`

```go
type Session struct {
    ID        uuid.UUID
    UserID    uuid.UUID
    CSRF      string
    ExpiresAt time.Time
}

type SessionRepository interface {
    CreateSession(ctx context.Context, p CreateSessionParams) (Session, error)
    GetSessionByTokenHash(ctx context.Context, hash []byte) (Session, error)
    TouchSession(ctx context.Context, id uuid.UUID) error
    DeleteSession(ctx context.Context, id uuid.UUID) error
}

type SessionService struct { ... }
func NewSessionService(repo SessionRepository, ttl time.Duration) *SessionService
func (s *SessionService) Create(ctx context.Context, userID uuid.UUID, ip, ua string) (raw string, sess Session, err error)
func (s *SessionService) Authenticate(ctx context.Context, raw string) (Session, error)
func (s *SessionService) Destroy(ctx context.Context, raw string) error
```

- raw-токен: 32 байта base64url, в БД — SHA-256;
- CSRF — 32 байта base64url, хранится в сессии;
- `Authenticate`: поиск по hash, проверка `expires_at`, best-effort `TouchSession`
  (не чаще раза в 5 минут);
- ошибки — `domain.ErrUnauthorized`.

### `internal/repository/users.go`, `sessions.go` + `internal/store/queries/*.sql`

- `CreateUser`, `GetUserByEmail`, `GetUserByID`;
- `CreateSession`, `GetSessionByTokenHash` (join users), `TouchSession`,
  `DeleteSession`, `DeleteExpiredSessions`.

## 3. CLI: создание администратора

`cms admin create`:

- флаги `-email`, `-password-stdin` (предпочтительно) или `-password`
  (с предупреждением), `-name`, `-platform-admin` (по умолчанию true);
- проверка: email валиден, пароль ≥ 12, пользователь с таким email не существует;
- `HashPassword`, вставка в `users`;
- вывод: `created user <email> (platform admin)`.

Добавить зависимость (согласована для UI):

```bash
go get golang.org/x/crypto@latest
```

## 4. Веб-слой — `internal/web`

### 4.1. Рендеринг

- `internal/web/templates/*.html` — `layout.html`, `login.html`, `dashboard.html`,
  `organizations.html`, `teams.html`, `error.html`;
- `internal/web/static/app.css` — минимальный CSS (без внешних CDN);
- `//go:embed templates/*.html static/*` в `internal/web`;
- `html/template`, автоэкранирование; данные страницы:
  ```go
  type PageData struct {
      Title string
      Lang  string
      T     func(key string) string
      User  *User
      CSRF  string
      Data  any
      Error string
  }
  ```
- парсить layout + конкретную страницу на рендер (или отдельные `template.Template`
  на страницу), без глобального `template.Must` с конфликтами имён.

### 4.2. i18n

`internal/i18n`:

```go
type Lang string
const (RU Lang = "ru"; EN Lang = "en")

func T(lang Lang, key string) string
func FromRequest(r *http.Request) Lang
```

- словари RU/EN для всех строк UI (навигация, формы, ошибки, кнопки);
- выбор языка: cookie `cms_lang` → `Accept-Language` → RU;
- переключатель `GET /lang/{ru|en}?next=/...` (next — только локальный путь);
- без внешних библиотек.

### 4.3. Сессия и CSRF

- cookie `cms_session`: `HttpOnly`, `SameSite=Lax`, `Path=/`,
  `Secure` — из `CMS_COOKIE_SECURE` (по умолчанию false для dev);
- middleware `RequireUser`:
  - нет/просроченная сессия → `302 /login?next=<path>` для GET,
    `401` для остальных;
  - пользователь не `is_platform_admin` → страница 403 (в 1.0 UI только для
    платформенных админов);
  - кладёт `User` и `Session` в контекст;
- CSRF: hidden `csrf` во всех POST-формах; проверка на сервере
  (`subtle.ConstantTimeCompare`), при ошибке — 403;
- после логина — ротация сессии (удалить старую, создать новую).

### 4.4. Маршруты

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/login` | форма входа |
| POST | `/login` | проверка пароля, установка cookie, redirect на `next` или `/` |
| POST | `/logout` | удаление сессии, redirect `/login` |
| GET | `/` | дашборд: приветствие, ссылки, счётчики организаций/команд |
| GET | `/organizations` | список организаций |
| POST | `/organizations` | создание (name, slug) |
| GET | `/organizations/{orgID}/teams` | команды организации |
| POST | `/organizations/{orgID}/teams` | создание команды (name, slug) |
| GET | `/lang/{ru\|en}` | смена языка |
| GET | `/static/*` | статика |

- UI монтируется в `httpapi.New` последним (`r.Mount("/", webHandler)`),
  API `/api/v1`, `/healthz`, `/readyz`, `/metrics` — выше и не затрагиваются;
- после успешных POST — PRG (redirect 303), ошибки валидации — рендер формы
  с сообщением и HTTP 400;
- пароли и токены не логировать.

### 4.5. Аудит

- `auth.login` (успех/неудача), `auth.logout`;
- `organization.created`, `team.created` — с `org_id`, actor `user:<id>`,
  resource id, details (name/slug);
- использовать `audit.Writer`; ошибка аудита не ломает запрос.

## 5. Конфигурация

Добавить в `internal/config` и `.env.example`:

```env
CMS_COOKIE_SECURE=false
CMS_SESSION_TTL=12h
CMS_UI_ENABLED=true
```

- `CMS_UI_ENABLED=false` — не монтировать UI (для API-only инсталляций);
- TTL сессии — absolute; idle-таймаут можно не вводить в 1.0.

## 6. Тесты

- `internal/auth/password_test.go`: hash/verify, неверный пароль, короткий пароль,
  разные соли у одинаковых паролей;
- `internal/auth/session_test.go` (фейковый repo): создание, аутентификация,
  истечение, destroy, CSRF непустой;
- `internal/i18n/i18n_test.go`: RU/EN, fallback;
- `internal/web/handlers_test.go` (httptest, фейковые сервисы):
  - GET `/login` 200;
  - неверный пароль — 200 с ошибкой, без cookie;
  - успешный вход — 303 + `Set-Cookie` (`HttpOnly`, `SameSite=Lax`);
  - без сессии GET `/` → 302 на `/login`;
  - POST без CSRF → 403;
  - создание организации и команды через форму → 303 и запись в фейковом repo;
  - невалидный slug → 400 и текст ошибки;
  - не-platform-admin → 403;
  - `/lang/en` меняет cookie и текст.
- опционально интеграционный тест с `CMS_TEST_DB_DSN` для users/sessions.

## 7. Документация

- `README.md`: раздел UI — `cms admin create`, вход, скриншот-описание, env;
- `docs/dev-setup.md`: как создать администратора и войти;
- `docs/tasks/stage-0.md` не трогать; создать `docs/tasks/stage-1.md` с задачей 1.0
  (кратко: цель, критерии, статус).
- `AGENTS.md`: в стек добавить `html/template` + `golang.org/x/crypto` (argon2id).

## Ограничения

- Новые зависимости: только `golang.org/x/crypto` (argon2).
- Не менять API-контракт и миграции 00001–00002; только 00003.
- Не использовать CDN, Node, Tailwind, templ, HTMX в 1.0.
- Один PR ≤ 400 строк. Если не влезает — раздели:
  - 1.0a: миграция, пароли, сессии, CLI, `/login`, layout, i18n;
  - 1.0b: организации/команды, аудит, тесты страниц.
- Пароли в логи, URL и audit details не попадают.

## Проверка (выполнить и показать вывод)

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
go run ./cmd/cms admin create -email admin@example.com -password-stdin
```

Плюс ручной сценарий: запустить сервер, открыть `/login`, войти, создать
организацию и команду, переключить язык, выйти.

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00003.
3. Код/дифф, шаблоны, CSS.
4. Вывод проверок и ручного сценария.
5. Риски: что осталось (RBAC, OIDC, токены в UI).
