# Промпт 3.2 — OIDC/ADFS SSO и приглашения

Скопировать целиком в DeepSeek. Выполнять после 3.1.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни **фазу 3.2** — вход через ADFS/OIDC, маппинг групп и приглашения.
Это отдельный PR; после него остановись.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/adr/0004-rbac.md` (создан в 3.1), `docs/domain.md`.
- `../TZ-cert-service.md` — F6.1–F6.4, D2.
- `migrations/00001_init.sql` — `users.oidc_subject`, `organization_members`,
  `team_members`.
- `internal/auth/`, `internal/httpapi/`, `internal/web/`, `internal/audit/`.
- `internal/rbac` (3.1).

## Что уже есть

- Локальный вход по паролю, серверные сессии, CSRF.
- `users.oidc_subject` (UNIQUE) уже есть.
- RBAC-матрица и загрузка ролей из членств.
- OIDC нет; приглашений нет.

## Цель

1. Вход через ADFS (OIDC Authorization Code + PKCE).
2. Маппинг групп ADFS в роли org/team.
3. Приглашения с одноразовым токеном.
4. Локальный admin как fallback.

## 1. Конфиг

```env
CMS_OIDC_ENABLED=false
CMS_OIDC_ISSUER=https://adfs.example.com/adfs
CMS_OIDC_CLIENT_ID=cms
CMS_OIDC_CLIENT_SECRET=...
CMS_OIDC_REDIRECT_URL=https://cms.example.com/auth/callback
CMS_OIDC_GROUPS_CLAIM=groups
CMS_OIDC_SCOPES=openid,profile,email
CMS_LOCAL_ADMIN_ENABLED=true
```

- `CMS_OIDC_ENABLED=false` — только локальный вход;
- `issuer` — discovery URL (ADFS: `.../adfs` или `.../adfs/.well-known/openid-configuration`);
- секрет не логируется; при старте проверять, что включённый OIDC имеет
  issuer/client/redirect.

## 2. Зависимости

Согласованы для этой фазы:

```bash
go get github.com/coreos/go-oidc/v3/oidc
go get golang.org/x/oauth2
```

Других зависимостей не добавлять.

## 3. Поток входа

`internal/auth/oidc.go`:

- discovery + `oidc.NewProvider`;
- `/auth/login`:
  - `state` (32 байта) и `nonce` в `HttpOnly`, `Secure`, `SameSite=Lax`
    cookie (TTL 10 мин);
  - PKCE `code_verifier`/`code_challenge` (S256), verifier — в cookie;
  - redirect на `AuthCodeURL` со scopes;
- `/auth/callback`:
  - проверить `state`, обменять code, проверить ID token
    (`iss`, `aud`, `exp`, `nonce`);
  - найти пользователя по `oidc_subject`, иначе по email; создать при
    отсутствии (`users.oidc_subject`, email, display name);
  - синхронизировать `display_name`/email (email не перезаписывать пустым);
  - группы из claim (`CMS_OIDC_GROUPS_CLAIM`) → роли;
  - создать сессию тем же `SessionService`, CSRF как сейчас;
  - audit `auth.login` (`actor_type=oidc`);
  - redirect на `next` только если это локальный путь (не open redirect);
- `/auth/logout`: локальная сессия + audit; при наличии
  `end_session_endpoint` — redirect туда (post_logout_redirect_uri).

Ошибки: 400/401 с общим текстом, без утечки деталей токена.

## 4. Маппинг групп

Поддерживаемые шаблоны:

```
cms-platform-admin
cms-org-<org-slug>-<role>          # org_admin, org_auditor
cms-team-<org-slug>-<team-slug>-<role>  # team_owner, issuer, reader, deployer
```

- слаги — из БД (`organizations.slug`, `teams.slug`);
- неизвестные группы игнорировать;
- применять только при входе (или при каждом refresh), не давать права
  «на лету» без членства;
- если групп нет — пользователь создаётся, но без ролей → 403 на данные;
- **никогда** не выдавать `platform_admin` по email/домену, только по группе
  `cms-platform-admin`;
- при удалении группы — роль снимается при следующем входе; опционально
  `last_synced_at` в членствах (если добавляешь — миграция 00012).

## 5. Приглашения

Миграция 00012:

```sql
-- +goose Up
CREATE TABLE invitations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    team_id     uuid REFERENCES teams(id) ON DELETE CASCADE,
    email       text NOT NULL,
    role        text NOT NULL,
    token_hash  bytea NOT NULL UNIQUE,
    invited_by  uuid REFERENCES users(id),
    expires_at  timestamptz NOT NULL,
    accepted_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (team_id IS NULL OR role IN ('team_owner','issuer','reader','deployer'))
);

CREATE INDEX invitations_org_idx ON invitations (org_id, created_at DESC);
CREATE INDEX invitations_email_idx ON invitations (lower(email));

-- +goose Down
DROP TABLE IF EXISTS invitations;
```

- токен 32 байта, в БД только SHA-256; срок 7 дней;
- org_admin/team_owner создаёт приглашение (по RBAC);
- ссылка `/invite/{token}`:
  - без сессии → на `/auth/login?next=/invite/...`;
  - после входа email должен совпасть (case-insensitive);
  - назначить роль, `accepted_at=now()`, повторно нельзя;
  - аудит `invitation.created/accepted`;
- API: `POST /api/v1/invitations`, `GET /api/v1/invitations`,
  `DELETE /api/v1/invitations/{id}` (scope `admin`/права RBAC);
- UI: форма приглашения в `/members`, список ожидающих.

## 6. UI

- `/login`: кнопка «Войти через ADFS» при `CMS_OIDC_ENABLED`;
  локальная форма — при `CMS_LOCAL_ADMIN_ENABLED`;
- `/invite/{token}`: карточка приглашения, кнопка входа/принятия;
- ошибки OIDC — человекочитаемые, без технических деталей;
- навигация: email пользователя, logout.

## 7. Тесты

- фейковый OIDC-провайдер (`httptest`): discovery, JWKS, token endpoint;
  - успешный вход, неверный `state`/`nonce`/`aud` → 401;
  - создание пользователя, повторный вход — тот же user;
  - группы → роли; неизвестная группа игнорируется;
  - `cms-platform-admin` → platform; без групп → 403;
- приглашения: создание, одноразовость, чужой email, истёкший токен;
- open redirect: `next=https://evil` не редиректит;
- интеграционные с `CMS_TEST_DB_DSN`, миграция 00012 up/down.

## 8. Документация

- `docs/adr/0005-oidc.md`: ADFS, group mapping, ограничения;
- `docs/tasks/stage-3.md`: 3.2;
- `README.md`: env OIDC, настройка ADFS;
- `docs/dev-setup.md`: локальный fake OIDC или отключение.

## Ограничения

- Новые зависимости только `go-oidc/v3` и `x/oauth2`.
- Миграция только 00012; 00001–00011 не менять.
- Секреты OIDC не логировать; ID token не сохранять в БД.
- Один PR ≤ 400 строк; если не влезает — 3.2a (OIDC login) и
  3.2b (группы+приглашения), остановись после 3.2a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00012.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: ADFS-клеймы, привязка по email, потеря групп.
