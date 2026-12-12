# Промпт 3.5 — управление API-токенами

Скопировать целиком в DeepSeek. Выполнять после 3.1; 3.3/3.4 не блокируют.
Отдельный PR; после него остановись.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни **фазу 3.5** — управление персональными API-токенами (PAT) через API и
UI. Сейчас PAT можно создать только вручную SQL-запросом; это нужно закрыть.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/domain.md`, `docs/adr/0004-rbac.md`.
- `migrations/00001_init.sql`, `00002_platform_admin.sql` — `api_tokens`.
- `internal/auth/service.go` — `Create`, `Revoke`, `Authenticate`,
  `GenerateToken`, scopes.
- `internal/auth/` — `Principal`, `last_used_at`, `token.manage`.
- `internal/repository/tokens.go`.
- `internal/httpapi/router.go`, `internal/httpapi/deployments.go` — стиль
  handlers, RBAC, аудит.
- `internal/web/` — шаблоны, диалоги, CSRF, i18n.
- `api/openapi.yaml` — уже есть `/tokens`, `Token`, `TokenCreate`,
  `TokenCreated`; реализация отсутствует.

## Что уже есть

- `api_tokens`: `org_id`, `team_id`, `name`, `token_hash`, `scopes`,
  `expires_at`, `last_used_at`, `revoked_at`, `created_at`,
  `is_platform_admin`.
- `auth.Service.Create(...)` генерирует `cms_...`, сохраняет SHA-256 и
  принимает `platformAdmin bool`.
- `auth.Service.Revoke(...)` отзывает токен по `id + org_id`.
- PAT-аутентификация и `last_used_at` работают.
- RBAC: `token.manage` у `org_admin`, platform bypass.
- UI `/tokens` и API `/api/v1/tokens` **не реализованы**.
- Последняя миграция — **00018**; для 3.5 миграция не нужна.

## Цель

1. API: список, создание, отзыв PAT организации.
2. UI `/tokens`: список, создание, одноразовый показ, отзыв.
3. Безопасность: raw-токен не хранится и не логируется.
4. Тесты, аудит, OpenAPI.

## 1. API

Добавить handlers и маршруты:

```text
GET    /api/v1/tokens          # token.manage; список своей организации
POST   /api/v1/tokens          # token.manage; создание
DELETE /api/v1/tokens/{id}     # token.manage; отзыв
```

Правила:

- `org_id` — только из Principal, не из тела.
- `team_id` — опционально; проверить, что команда принадлежит организации.
  Для team-bound PAT команда должна совпадать или быть доступной.
- `scopes` — allowlist: `cert:read`, `cert:issue`, `cert:download`,
  `deploy:run`, `admin`; пустой/неизвестный — 400.
- `admin` может выдать только platform_admin или PAT со scope `admin`;
  не повышать права через API.
- `expires_at` — опционально; должен быть в будущем, максимум 365 дней;
  по умолчанию — 90 дней (если UI не задал).
- `name` — 1..128 символов.
- `is_platform_admin` этим API **не выдаётся**; всегда `false`.
- Ответ создания — `201`, поле `token` **только здесь**; в списке/GET его нет.
- `DELETE` — идемпотентный `revoked_at`, не физическое удаление.
- Чужая организация/команда → 404; нет права → 403.
- `Cache-Control: no-store` для ответа с raw-токеном.
- Перед созданием проверять `token.manage` и принадлежность команды.

### Репозиторий/sqlc

Добавить:

```sql
-- name: ListTokensByOrg :many
SELECT id, org_id, team_id, name, scopes, expires_at, last_used_at,
       revoked_at, created_at
FROM api_tokens
WHERE org_id = $1
ORDER BY created_at DESC, id DESC;
```

- `ListTokens` в `TokenRepository`; наружу — DTO без `token_hash`,
  `is_platform_admin`.
- `Token` в OpenAPI дополнить `revoked_at`, `is_platform_admin` не отдавать.
- В API-ответе `token` отсутствует; в `TokenCreated` — присутствует.

## 2. UI `/tokens`

Доступ: `platform_admin` и `org_admin` (`token.manage`).

- Таблица: имя, команда, scopes, создан, истекает, последнее использование,
  статус (`active`/`revoked`/`expired`).
- Кнопка «Создать токен».
- Форма: имя, команда (select, опционально), scopes (checkbox), срок
  (30/90/365 дней; по умолчанию 90).
- После создания — модальное окно с raw-токеном, кнопкой копирования и
  предупреждением «показывается один раз».
- Действие «Отозвать» с подтверждением.
- Пустое состояние и ошибки формы.
- CSRF — как в остальном UI.
- Токен **не** передавать в query string/URL; ответ с ним — `no-store`.
  Если делаешь PRG, raw-токен хранить в одноразовом server-side flash,
  а не в cookie/URL.
- После отзыва — redirect на `/tokens`.

## 3. Безопасность

- Сырой токен генерировать криптографически стойко (32 байта), префикс `cms_`.
- В БД — только SHA-256; сравнение — за константное время (уже есть).
- Не писать токен в логи, audit details, метрики, ошибки.
- Не отдавать `token_hash` и `is_platform_admin` в API/UI.
- Отозванный/истёкший токен должен перестать аутентифицироваться сразу.
- Не разрешать создавать токен с `admin`/`is_platform_admin` без
  соответствующего права.
- Не логировать тело запроса с `token`.

## 4. Тесты

- Создание: raw один раз, в БД хеш, `last_used_at` не установлен,
  `is_platform_admin=false`.
- Список: нет `token`/хеша, только свои токены, `revoked_at` есть.
- Scopes: неизвестный/пустой — 400; `admin` — только admin.
- Команда: чужая — 404; своя — успех.
- Срок: прошлый — 400; больше 365 дней — 400; по умолчанию 90.
- Отзыв: после `DELETE` запрос с токеном → 401; повторный `DELETE` —
  идемпотентно.
- RBAC: `reader`/`deployer` → 403; `org_admin` → 200; чужая org → 404.
- UI: создание, модалка с токеном, отзыв, ошибки, отсутствие токена в URL.
- Аудит: `token.created`, `token.revoked`, без секретов.
- `go test ./...`, `go vet ./...`, `gofmt`.

## 5. OpenAPI и документация

- `api/openapi.yaml`: пути `/tokens`, `Token`, `TokenCreate`, `TokenCreated`,
  `revoked_at`; ответы без хеша.
- README: убрать «PAT только вручную», описать `/tokens` и сценарий агента.
- `docs/dev-setup.md`: выпуск токена через UI.
- `docs/tasks/stage-3.md`: отметить 3.5.

## Критерии приёмки

- [ ] PAT создаётся и отзывается через UI и API.
- [ ] Raw-токен показывается один раз и не хранится.
- [ ] Scopes/team/expiry проверяются на сервере.
- [ ] Отзыв действует немедленно.
- [ ] Аудит есть, секретов в нём нет.
- [ ] Тесты и линт зелёные.

## Не входит

- OIDC token exchange, mTLS, автоматическая ротация.
- Push-раздача (3.3), HA (3.4).
