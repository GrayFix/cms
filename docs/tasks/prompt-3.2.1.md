# Промпт 3.2.1 — глобальные настройки в UI

Скопировать целиком в DeepSeek. Выполнять после 3.2.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни **фазу 3.2.1** — перенос настроек SMTP, OIDC/ADFS и мессенджеров
из `.env` в UI. Глобальные настройки доступны только **platform_admin**.
Отдельный PR; после него остановись.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/adr/0004-rbac.md`, `docs/adr/0005-oidc.md`.
- `../TZ-cert-service.md` — F6.1, F7.2.
- `internal/config/config.go` — SMTP/OIDC/MAX поля.
- `internal/notify/`, `internal/invitations/`, `internal/auth/oidc.go`.
- `internal/web/`, `internal/httpapi/`, `internal/keystore/`, `internal/rbac/`.
- `migrations/` (до 00012).

## Что уже есть

- SMTP/ADFS/MAX настраиваются только env; секреты в env.
- `notify.SMTP` шлёт письмо на `From` (нет получателя); приглашения
  по почте не отправляются, UI не показывает ссылку.
- OIDC-провайдер создаётся при старте; смена env требует рестарта.
- RBAC и `platform_admin` уже есть.

## 1. Почта и приглашения (3.2.1a)

- `notify.Message`:

  ```go
  type Message struct {
      To      []string
      Subject string
      Body    string
  }
  ```

- `SMTP.Send`: `RCPT TO` каждому `To`; заголовок `To` — через запятую;
  пустой `To` — ошибка `notify: recipient is required` (для алертов
  подставляется `alerts.email_to`);
- env/настройка `alerts.email_to` (csv) — получатели алертов;
- `InvitationMailer`:

  ```go
  type Mailer interface {
      SendInvitation(ctx context.Context, to, link string) error
  }
  ```

  - после создания приглашения отправить письмо со ссылкой
    `{public_base_url}/invite/{token}`;
  - `public_base_url` — настройка `ui.public_base_url` (fallback env
    `CMS_PUBLIC_BASE_URL`);
  - ошибка почты не отменяет приглашение: ссылка возвращается в UI/API;
- UI `/members`: после создания показывать ссылку-приглашение (fallback,
  если SMTP не настроен);
- `CMS_SMTP_TLS_MODE` (`starttls` по умолчанию, `implicit` для 465,
  `none` только localhost) — если успеваешь; иначе оставь STARTTLS и
  задокументируй.

## 2. Миграция 00013 — `system_settings`

```sql
-- +goose Up
CREATE TABLE system_settings (
    key        text PRIMARY KEY,
    value_enc  bytea NOT NULL,
    is_secret  boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL
);

-- +goose Down
DROP TABLE IF EXISTS system_settings;
```

Обновить `schema/schema.sql`, `sqlc generate`.
Все значения шифруются `keystore` (DEK/KEK); `is_secret` — только для
маскирования в UI.

Ключи:

```
smtp.addr, smtp.user, smtp.password, smtp.from, smtp.tls_mode
alerts.email_to, alerts.webhook_url
oidc.enabled, oidc.issuer, oidc.client_id, oidc.client_secret,
oidc.redirect_url, oidc.scopes, oidc.groups_claim, oidc.local_admin_enabled
max.webhook_url
ui.public_base_url
```

## 3. Сервис `internal/settings`

```go
type Global struct {
    SMTPAddr, SMTPUser, SMTPPassword, SMTPFrom, SMTPTLSMode string
    AlertEmailTo, AlertWebhookURL, MaxWebhookURL string
    OIDCEnabled bool
    OIDCIssuer, OIDCClientID, OIDCClientSecret, OIDCRedirectURL string
    OIDCScopes, OIDCGroupsClaim string
    OIDCLocalAdminEnabled bool
    PublicBaseURL string
}

type Service struct { ... }
func NewService(repo Repository, keys keystore.KeyStore, env *config.Config) *Service
func (s *Service) Load(ctx context.Context) (Global, error)
func (s *Service) Update(ctx context.Context, actor rbac.Principal, patch Patch) (Global, error)
func (s *Service) TestSMTP(ctx context.Context, to string) error
func (s *Service) TestOIDC(ctx context.Context) error
func (s *Service) TestWebhook(ctx context.Context, kind string) error
```

- приоритет: **БД > env**; env остаётся bootstrap/fallback;
- `Load` расшифровывает значения, применяет env для отсутствующих ключей;
- `Patch` — указатели/`*string`, пустой секрет = «не менять»;
- валидация:
  - SMTP `host:port`, From — email, TLS mode;
  - OIDC issuer/redirect — https (кроме localhost), scopes содержат `openid`,
    `local_admin_enabled=false` требует `oidc.enabled=true`;
  - webhook URL — https, allowlist хостов (как в 3.3);
  - `public_base_url` — https, без завершающего слэша;
- `Update`: проверить, зашифровать, сохранить в транзакции, затем применить
  runtime (см. ниже); при ошибке применения — не оставлять БД в
  несогласованном состоянии (валидируй до записи);
- аудит `settings.updated` — только ключи и источник, без значений.

## 4. Применение без перезапуска

- notifier: пересобрать `notify.Multi` после сохранения SMTP/webhook/MAX;
- OIDC: после сохранения выполнить discovery; при успехе заменить провайдер
  (atomic pointer / mutex), при ошибке — вернуть 422 и оставить старый;
- если hot-reload для чего-то невозможен — показать в UI
  «требуется перезапуск» и не обещать мгновенное применение;
- тестовые кнопки используют **сохранённые** значения, не форму.

## 5. API

| Метод | Путь | Доступ |
|---|---|---|
| GET | `/api/v1/settings` | platform_admin |
| PUT | `/api/v1/settings` | platform_admin |
| POST | `/api/v1/settings/test/smtp` | platform_admin |
| POST | `/api/v1/settings/test/oidc` | platform_admin |
| POST | `/api/v1/settings/test/webhook` | platform_admin |

- GET не возвращает секреты: только `has_password`, `has_client_secret`,
  `has_webhook` и несекретные значения;
- PUT: `application/json`, поля опциональны; пустая строка секрета — не менять;
- `Cache-Control: no-store`;
- 400/403/422; OpenAPI обновить.

## 6. UI `/settings`

- доступ только platform_admin; остальным 403;
- секции:
  1. **Почта**: addr, user, password (маска), from, TLS mode, кому слать
     алерты; кнопка «Проверить SMTP»;
  2. **ADFS/OIDC**: enabled, issuer, client id, secret (маска), redirect,
     scopes, groups claim, local admin; кнопка «Проверить discovery»;
  3. **Мессенджеры**: MAX webhook, alert webhook; кнопка «Проверить»;
  4. **Прочее**: public base URL;
- показывать источник (`env`/`db`) и «секрет задан»;
- сохранение — PRG, аудит, сообщение об успехе/ошибке;
- навигация «Настройки» (только platform_admin).

## 7. Тесты

- `internal/settings`: merge DB>env, шифрование/дешифрование, пустой секрет
  не меняет, валидация, `local_admin=false` без OIDC;
- SMTP: несколько `RCPT TO`, письмо-приглашение;
- OIDC: повторный discovery при сохранении, ошибка не ломает старый провайдер;
- API: 403 для org_admin/team_owner, секреты не в JSON, PUT/POST test;
- UI: секции, маски, platform_admin only;
- интеграционные с `CMS_TEST_DB_DSN`, миграция 00013 up/down.

## 8. Документация

- `docs/tasks/stage-3.md`: 3.2.1;
- `docs/adr/0007-settings.md`: DB>env, шифрование, hot reload;
- `README.md`: `/settings`, приоритет env/БД;
- `docs/dev-setup.md`: настройка через UI, Mailpit, ADFS.

## Ограничения

- Новых зависимостей нет.
- Миграция только 00013; 00001–00012 не менять.
- Только platform_admin; секреты не логировать и не отдавать.
- Env не удалять: используется для bootstrap и fallback.
- Один PR ≤ 400 строк; разбей:
  - 3.2.1a: почта/приглашения;
  - 3.2.1b: settings backend + API;
  - 3.2.1c: UI + тесты.
- Если не влезает — остановись после 3.2.1a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
```

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00013.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: hot reload OIDC, секреты в UI, конфликт env/DB.
