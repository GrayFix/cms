# CMS — Certificate Management Service

Сервис централизованного выпуска, хранения, раздачи и мониторинга TLS-сертификатов.

Требования и архитектура: `docs/architecture.md`, `docs/domain.md`, `docs/adr/`.
Полное ТЗ (`TZ-cert-service.md`) — внешний документ проекта, в репозиторий не входит.
Проект рассчитан на Go 1.26+, PostgreSQL 16+ и не требует Node.js или CDN для UI.

## Репозиторий

- Go-модуль: `cms`.
- CI: `.github/workflows/ci.yml` — lint, test, build, govulncheck, Docker smoke.
- Секреты и локальные данные не коммитятся: `.env`, `.secrets/`, `.tmp/`,
  `.cache/`, `.tools/`.
- Перед первым запуском скопируйте `.env.example` в `.env` и задайте
  `CMS_DB_DSN`, `CMS_KEK_FILE` и публичный адрес UI.
- Для публикации по HTTPS используйте reverse proxy (Caddy/nginx/IIS);
  приложение само TLS не завершает.

## Возможности (целевые)

- выпуск и продление Let's Encrypt (wildcard и обычные) через DNS-01 (reg.ru);
- импорт готовых пар (DV, self-signed, коммерческие);
- REST API с PAT и OIDC (ADFS), роли и изоляция организаций;
- веб-интерфейс администратора: вход по локальному паролю, организации и команды;
- раздача: pull API (PEM/PFX/JKS), опционально push (S3/webhook);
- мониторинг сроков и состояния раздачи, алерты (e-mail, webhook, MAX);
- окно обслуживания 02:00–04:00, downtime при reload ≤ 10 минут.

## Требования

- Go 1.26.10+ (проверено на 1.27.4)
- PostgreSQL 16+ (проверено на 18)
- Docker Compose v2 — для контейнерной поставки

## Роли и права

Матрица ролей и прав зафиксирована в `internal/rbac` (см.
`docs/adr/0004-rbac.md`) и проверяется в API и UI, а не только в интерфейсе.
Роли загружаются из `organization_members` и `team_members`; PAT получает
права из scopes. Чужая организация отдаётся как 404, нехватка права — 403
`forbidden`.

| Роль | Уровень | Права |
|---|---|---|
| `platform_admin` | платформа | все, включая `platform.manage` |
| `org_admin` | организация | организация, команды, домены, сертификаты, деплойменты, токены, аудит, issuer'ы, DNS-аккаунты |
| `org_auditor` | организация | чтение организации, команд, доменов, сертификатов, деплойментов и аудита |
| `team_owner` | команда | `team.read/manage`, `domain.read`, `cert.*`, `deploy.*` |
| `issuer` | команда | `cert.read/issue/download/revoke`, `domain.read` |
| `reader` | команда | `cert.read`, `domain.read`, `deploy.read`, без скачивания ключей |
| `deployer` | команда | `cert.read`, `deploy.read/run`, без выпуска и скачивания |

### Участники и роли

API:

| Метод | Путь | Право |
|---|---|---|
| GET | `/api/v1/organizations/{orgId}/members` | `org.read` |
| POST | `/api/v1/organizations/{orgId}/members` | `org.manage` |
| DELETE | `/api/v1/organizations/{orgId}/members/{userId}` | `org.manage` |
| GET | `/api/v1/teams/{teamId}/members` | `team.read` |
| POST | `/api/v1/teams/{teamId}/members` | `team.manage` |
| DELETE | `/api/v1/teams/{teamId}/members/{userId}` | `team.manage` |

Добавление и смена роли — по email существующего пользователя. Назначать
`org_admin` может только platform_admin; последнего `org_admin` нельзя удалить
или понизить. UI — страница `/members` (platform_admin, org_admin, org_auditor).

Совместимость PAT: `admin` даёт все org-права, кроме `platform.manage`;
`cert:issue` по-прежнему разрешает отзыв; `cert:read` сохранён для чтения
сертификатов, deployment'ов и доменов.

### API-токены

| Метод | Путь | Право |
|---|---|---|
| GET | `/api/v1/tokens` | `token.manage` |
| POST | `/api/v1/tokens` | `token.manage` |
| DELETE | `/api/v1/tokens/{id}` | `token.manage` |

Токены выпускаются в UI `/tokens` (platform_admin, org_admin) или через API.
Raw-токен показывается один раз, в БД хранится SHA-256, отзыв действует сразу.
Подробности и сценарий агента — в разделе «API: персональные токены (PAT)».

## Быстрый старт (Docker Compose)

Compose поднимает PostgreSQL, применяет миграции одноразовым сервисом `migrate`
и запускает CMS на `http://127.0.0.1:8080`.

```bash
make dev-kek      # .secrets/kek.key: 32 случайных байта, права 0600
make docker-up    # docker compose up -d --build
make smoke        # healthz, readyz, openapi, metrics, 401
make docker-down  # остановить и удалить volumes
```

`make dev-kek` идемпотентен: существующий ключ не перезаписывается. Перезапись —
`go run ./cmd/cms gen-kek -out .secrets/kek.key -force`. Ключ не коммитится
(`.secrets/` исключён в `.gitignore` и `.dockerignore`).

Миграции применяет сервис `migrate`; `app` стартует только после его успешного
завершения (`service_completed_successfully`). `migrate` не требует `CMS_KEK_FILE`.

### Переменные окружения

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `CMS_HTTP_ADDR` | `:8080` | адрес HTTP-сервера |
| `CMS_DB_DSN` | — (обязательна) | PostgreSQL DSN |
| `CMS_DB_MAX_CONNS` | `10` | размер пула соединений |
| `CMS_KEK_FILE` | — (обязательна) | путь к 32-байтному KEK |
| `CMS_KEK_ID` | `local-v1` | идентификатор KEK |
| `CMS_ACME_DIRECTORY_URL` | LE production | ACME directory URL (staging подставляется при `CMS_ACME_STAGING=true`) |
| `CMS_ACME_EMAIL` | `$CMS_LE_EMAIL` | e-mail ACME-аккаунта |
| `CMS_ACME_STAGING` | `false` | использовать Let's Encrypt staging |
| `CMS_ACME_TIMEOUT` | `5m` | таймаут выпуска |
| `CMS_ACME_DNS_SERVERS` | — | CSV DNS-серверов для проверки распространения TXT |
| `CMS_REGRU_USERNAME` / `CMS_REGRU_PASSWORD` | — | legacy-fallback доступа к DNS API reg.ru; основной режим — `dns_accounts` |
| `CMS_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `CMS_INSTANCE_ID` | имя хоста | идентификатор реплики в логах и `cms_instance_info` |
| `CMS_UI_ENABLED` | `true` | монтировать веб-интерфейс; `false` — API-only |
| `CMS_COOKIE_SECURE` | `false` | флаг `Secure` у cookie (включить за HTTPS) |
| `CMS_SESSION_TTL` | `12h` | абсолютный срок жизни сессии |
| `CMS_OIDC_ENABLED` | `false` | включить вход через ADFS (OIDC) |
| `CMS_OIDC_ISSUER` | — | issuer ADFS: `https://adfs.example.com/adfs` |
| `CMS_OIDC_CLIENT_ID` | — | client id приложения в ADFS |
| `CMS_OIDC_CLIENT_SECRET` | — | секрет confidential client; не логируется |
| `CMS_OIDC_REDIRECT_URL` | вычисляется из `CMS_PUBLIC_BASE_URL` | `https://cms.example.com/auth/callback`; можно задать явно |
| `CMS_OIDC_SCOPES` | `openid,profile,email` | scopes; `openid` обязателен |
| `CMS_OIDC_GROUPS_CLAIM` | `groups` | claim с группами ADFS |
| `CMS_OIDC_GROUPS_FILTER_TYPE` | `none` | `none`, `prefix` или `regexp` |
| `CMS_OIDC_GROUPS_FILTER` | — | префикс или regexp для отбора групп |
| `CMS_LOCAL_ADMIN_ENABLED` | `true` | локальный вход по паролю как fallback |
| `CMS_MONITORING_ENABLED` | `true` | запускать TLS-пробы и мониторинг сроков |
| `CMS_PROBE_INTERVAL` | `1m` | период опроса due-проб |
| `CMS_PROBE_TIMEOUT` | `10s` | таймаут TLS-handshake одной пробы |
| `CMS_PROBE_ALLOW_PRIVATE` | `false` | разрешить пробы приватных адресов (SSRF) |
| `CMS_SIEM_ENABLED` | `false` | выгружать аудит в syslog (SIEM, N13) |
| `CMS_SIEM_NETWORK` | `tcp` | `tcp` (reconnect с backoff) или `udp` (без reconnect) |
| `CMS_SIEM_ADDR` | — | `host:514`; обязателен при `CMS_SIEM_ENABLED=true` |
| `CMS_SIEM_FACILITY` | `16` | syslog facility, `16` = local0 |
| `CMS_SIEM_APPNAME` | `cms` | APP-NAME в RFC 5424 |
| `CMS_SIEM_HOSTNAME` | имя хоста ОС | HOSTNAME в RFC 5424 |

Остальные параметры (ACME, уведомления) — в `.env.example`. В compose
используются DSN `postgres://cms:cms@postgres:5432/cms?sslmode=disable` и
`CMS_KEK_FILE=/secrets/kek.key` (bind-mount `./.secrets` только для `app`).
`make docker-build` передаёт в образ `VERSION`, `COMMIT`, `DATE`; их печатает
`cms version`.

## Быстрый старт без Docker

```bash
# 1. База: роль и БД (один раз)
psql -h 127.0.0.1 -U postgres -c "CREATE ROLE cms LOGIN PASSWORD 'cms';"
psql -h 127.0.0.1 -U postgres -c "CREATE DATABASE cms OWNER cms;"

# 2. Миграции (goose встроен в бинарник, внешний CLI не нужен)
export CMS_DB_DSN='postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
make dev-kek             # .secrets/kek.key
make migrate-up          # или: go run ./cmd/cms migrate up

# 3. Запуск
export CMS_KEK_FILE='./.secrets/kek.key'
make run                # http://127.0.0.1:8080/healthz
```

Метрики Prometheus доступны без авторизации на `http://127.0.0.1:8080/metrics`
(во внутренней сети; наружу порт метрик не публикуется).

## Веб-интерфейс администратора

UI включён по умолчанию (`CMS_UI_ENABLED=true`) и доступен на
`http://127.0.0.1:8080/login`. В 1.0 интерфейс предназначен только для
платформенных администраторов: остальным пользователям отдаётся страница 403.

### Создание администратора

```bash
export CMS_DB_DSN='postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
go run ./cmd/cms admin create -email admin@example.com -password-stdin
# пароль подаётся на stdin; вывод: created user admin@example.com (platform admin)
```

Пароль читается из stdin, чтобы не попадать в историю команд. Флаг `-password`
оставлен для автоматизации, но печатает предупреждение. Дополнительно: `-name`,
`-platform-admin` (по умолчанию `true`) и `-dsn`. Повторное создание пользователя
с тем же email завершается ошибкой.

В Compose администратор создаётся в запущенном контейнере (пароль передаётся
через stdin, поэтому нужен `-T`):

```bash
docker compose exec -T app /cms admin create -email admin@example.com -password-stdin
```

### Вход и возможности

1. Откройте `/login` и войдите созданным администратором.
2. На дашборде отображаются счётчики организаций и команд.
3. В разделе «Организации» создайте организацию (name + slug) и перейдите к её
   командам; команда также создаётся через форму.
4. Переключатель RU/EN в шапке меняет язык cookie `cms_lang` и возвращает на ту же
   страницу.
5. «Выйти» удаляет серверную сессию и cookie.

Экраны: тёмная шапка с переключателем языка и кнопкой выхода, светлые карточки на
фоне `#f3f6fb`, на дашборде — две крупные карточки счётчиков, в разделах — таблица
и форма создания справа. Внешних CDN и шрифтов нет; JavaScript — только
локальный `static/app.js` для подтверждения опасных действий.

### Вход через ADFS (OIDC)

При `CMS_OIDC_ENABLED=true` на `/login` появляется кнопка «Войти через ADFS».
Поток — Authorization Code + PKCE (S256); `state`, `nonce` и `code_verifier`
хранятся в HttpOnly-cookie 10 минут, ID token проверяется по `iss`, `aud`, `exp`
и `nonce`. Локальная форма по паролю остаётся, пока
`CMS_LOCAL_ADMIN_ENABLED=true`.

Настройка ADFS (2016+):

1. Создайте Application Group типа «Server application».
2. Redirect URI — `https://cms.example.com/auth/callback`.
   В CMS можно задать `CMS_OIDC_REDIRECT_URL` явно или оставить пустым:
   адрес будет вычислен из `CMS_PUBLIC_BASE_URL`.
3. Выдайте client id/secret и разрешите scopes `openid profile email`.
4. Добавьте claim с группами (`CMS_OIDC_GROUPS_CLAIM`, по умолчанию `groups`).
   Поддерживаются `cms-platform-admin`, `cms-org-<org>-<role>` и
   `cms-team-<org>-<team>-<role>`; слаги должны совпадать с `organizations.slug`
   и `teams.slug`. Для отбора групп используйте
   `CMS_OIDC_GROUPS_FILTER_TYPE=prefix|regexp` и `CMS_OIDC_GROUPS_FILTER`.
5. Проверьте discovery:
   `curl https://adfs.example.com/adfs/.well-known/openid-configuration`.
6. Включите `CMS_OIDC_ENABLED=true`, задайте
   `CMS_OIDC_ISSUER=https://adfs.example.com/adfs` и `CMS_COOKIE_SECURE=true`
   (работа по HTTPS). Значение `.../.well-known/openid-configuration` в issuer
   тоже допускается — хвост отбрасывается.

Первый вход создаёт пользователя по `oidc_subject`; если пользователь с таким
email уже существует, запись связывается с subject. Пользователь без членств
входит, но получает 403 на данные. Logout завершает локальную сессию и, если
провайдер объявил `end_session_endpoint`, уводит на RP-initiated logout.

### Глобальные настройки (API, 3.2.1b)

Глобальные настройки хранятся в `system_settings` в зашифрованном виде и
доступны только `platform_admin`:

| Метод | Путь |
|---|---|
| GET | `/api/v1/settings` |
| PUT | `/api/v1/settings` |
| POST | `/api/v1/settings/test/smtp` |
| POST | `/api/v1/settings/test/oidc` |
| POST | `/api/v1/settings/test/webhook` |

Приоритет: **БД > env**. Env остаётся bootstrap/fallback: если ключа нет в БД,
используется значение из `.env`. Секреты (`smtp.password`,
`oidc.client_secret`, webhook URL) не возвращаются, вместо них API отдаёт
`has_password`, `has_client_secret`, `has_webhook`. Пустая строка секрета в PUT
означает «не менять». SMTP/алерты/webhook/public base URL применяются без
перезапуска; для OIDC-настроек ответ содержит `requires_restart=true` — новый
провайдер поднимается при следующем запуске. Те же настройки доступны в UI
`/settings` (только platform_admin): секции «Почта», «ADFS/OIDC»,
«Мессенджеры», «Прочее», кнопки «Проверить SMTP/discovery/webhook», маска
секретов и подсказка «требуется перезапуск» для OIDC.

Раздел «Настройки» собран из вкладок: «Общие» (`/settings`), «Издатели»
(`/settings/issuers`), «Учётные записи» (`/settings/dns-accounts`), «Домены»
(`/settings/domains`), «Пробы» (`/settings/probes`), «Алерты»
(`/settings/alerts`), «Участники» (`/settings/members`), «API-токены»
(`/settings/tokens`). Вкладки видны по правам: platform_admin — все, org_admin —
участники и токены, org_auditor — только участники. Старые адреса (`/issuers`,
`/dns-accounts`, `/domains`, `/probes`, `/alerts`, `/members`, `/tokens`)
сохранены как алиасы.

### Группы ADFS и приглашения

- `cms-platform-admin` — единственный способ получить `platform_admin` через
  SSO; по email или домену он не выдаётся.
- `cms-org-<org-slug>-org_admin` и `cms-org-<org-slug>-org_auditor` — членство
  организации.
- `cms-team-<org-slug>-<team-slug>-team_owner|issuer|reader|deployer` —
  членство команды. Слаги берутся из БД, неизвестные группы игнорируются.
- Синхронизация выполняется при каждом входе. Роли, выданные группами
  (`source=oidc`), обновляются и снимаются; ручные назначения (API, `/members`,
  приглашения) не затрагиваются. Пустой claim `groups` снимает OIDC-роли,
  отсутствие claim — оставляет как есть, чтобы ошибка ADFS не обнулила доступ.
- Приглашения: в `/members` есть формы «Пригласить в организацию/команду» и
  список ожидающих. Ссылка `/invite/{token}` действует 7 дней, принимается один
  раз, email входа должен совпасть с приглашением. API:
  `POST/GET/DELETE /api/v1/invitations` (PAT, организация берётся из токена).

### Сертификаты (задача 1.2c)

В навигации появился раздел «Сертификаты» (только платформенный администратор):

- `/certificates` — таблица: домены, статус, источник (`acme`/`import`),
  `not_after`, организация и команда; фильтры по источнику и статусу;
- `/certificates/new` — заявка на выпуск: организация, команда, домены
  (textarea, через запятую или с новой строки), issuer (select из issuer'ов
  организации) и тип ключа. Заявка создаётся с уникальным `Idempotency-Key`,
  работа выполняется воркером, после отправки — редирект на карточку;
- `/certificates/import` — импорт готовой пары: PEM (`cert`/`key`/`chain`) или
  PFX/P12 с паролем. ACME и DNS-учётные записи не используются;
- `/certificates/{id}` — карточка: сроки, `next_renewal_at`, issuer, серийный
  номер, источник, тип проверки, список версий, кнопки «Продлить», «Скачать
  zip», «Отозвать» (с причиной и подтверждением) и экспорт PEM/PFX/JKS;
- `POST /certificates/{id}/renew` — ручное продление (окно обслуживания не
  ограничивает), `GET /certificates/{id}/download` — zip `cert.pem`,
  `chain.pem`, `key.pem` с `Cache-Control: no-store` и аудитом
  `certificate.downloaded`;
- `POST /certificates/{id}/revoke` — отзыв ACME-сертификата либо локальная
  отметка для импортированного; `POST /certificates/{id}/export` — PEM-zip,
  PFX или JKS.

Ошибки форм показываются на той же странице: незакреплённый домен, чужой
issuer, пустой список доменов. Ключи и пароли в логи не попадают.

Cookie сессии — `HttpOnly`, `SameSite=Lax`, `Path=/`; за HTTPS включите
`CMS_COOKIE_SECURE=true`. Сессия абсолютная (`CMS_SESSION_TTL`, по умолчанию 12h),
idle-таймаута в 1.0 нет. Для API-only установок задайте `CMS_UI_ENABLED=false` —
маршруты UI не монтируются, `/api/v1` работает как раньше.

## API: персональные токены (PAT)

PAT выпускаются в UI `/tokens` (platform_admin и org_admin) или через API
`POST /api/v1/tokens`. Сырой токен показывается **один раз**, в БД хранится
только его SHA-256; ручной SQL для обычных токенов больше не нужен.

| Метод | Путь | Право |
|---|---|---|
| GET | `/api/v1/tokens` | `token.manage` |
| POST | `/api/v1/tokens` | `token.manage` |
| DELETE | `/api/v1/tokens/{id}` | `token.manage` |

```bash
# Создание: org_id берётся из токена, team_id — только команда этой организации
curl -sS -X POST https://cms.example.com/api/v1/tokens \
  -H "Authorization: Bearer $CMS_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"ci-agent","scopes":["cert:read","cert:issue"]}'
```

Ответ `201` содержит `token` (`cms_…`) — единственный раз; ответ помечен
`Cache-Control: no-store`. Дальше в списке и на странице токена поля `token`
нет, `token_hash` и `is_platform_admin` не отдаются никогда. `expires_at`
необязателен: по умолчанию 90 дней, явный срок — в будущем и не больше 365
дней. Scope `admin` может выдать только platform_admin или PAT со scope
`admin`; через API права не повышаются. `DELETE` идемпотентен: `revoked_at`
выставляется один раз, токен перестаёт аутентифицироваться сразу, повторный
вызов отвечает `204`. Чужая организация или команда — `404`, нет права —
`403`; список всегда ограничен организацией из токена.

UI `/tokens` доступен platform_admin и org_admin: таблица (имя, команда,
scopes, создан, истекает, последнее использование, статус
`active`/`revoked`/`expired`), форма создания (команда опционально, scopes
checkbox, срок 30/90/365 дней), одноразовое модальное окно с копированием и
отзыв с подтверждением. Raw-токен не попадает ни в URL, ни в cookie: после
создания он хранится в одноразовом серверном flash до следующего открытия
страницы.

Сценарий агента: `org_admin` открывает `/tokens`, создаёт токен со scope
`deploy:run` (при необходимости — на команду), копирует `cms_…` в
`/etc/cms-agent/agent.json` и больше токен не видит; pull-раздача работает как
раньше. Отозванный токен агента сразу получает `401`.

### Bootstrap platform_admin

Флаг `is_platform_admin` через UI и API не выдаётся — это осознанное
ограничение. Для первой установки платформенный токен по-прежнему создаётся
вручную: создайте организацию-владельца и вставьте PAT с этим флагом.

```powershell
# 1. Сырой токен и его SHA-256 (PowerShell 7+)
$raw  = 'cms_' + [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).TrimEnd('=').Replace('+','-').Replace('/','_')
$hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($raw))).ToLower()
"token: $raw"
"hash:  $hash"
```

```sql
-- 2. Организация-владелец и сам токен
INSERT INTO organizations (name, slug) VALUES ('Platform', 'platform')
ON CONFLICT (slug) DO NOTHING;

INSERT INTO api_tokens (org_id, name, token_hash, scopes, is_platform_admin)
SELECT id, 'bootstrap-platform', decode('<hash из шага 1>', 'hex'),
       ARRAY['admin'], true
FROM organizations WHERE slug = 'platform';
```

```bash
# 3. Создание организации с платформенным токеном
curl -sS -X POST http://127.0.0.1:8080/api/v1/organizations \
  -H "Authorization: Bearer $CMS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Acme","slug":"acme"}'
```

Ответ — `201 Created` с телом `{"id":"...","name":"Acme","slug":"acme","created_at":"..."}`.
Обычный PAT на этот запрос получает `403 forbidden`; без токена — `401 unauthorized`.

Подробности локальной настройки — [docs/dev-setup.md](docs/dev-setup.md).

## Выпуск сертификата (задача 1.1)

Ядро выпуска доступно из CLI: `issuer init` создаёт issuer и регистрирует
ACME-аккаунт, `cert issue` заказывает сертификат через DNS-01 (reg.ru).

```bash
export CMS_DB_DSN='postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
export CMS_KEK_FILE='./.secrets/kek.key'
export CMS_ACME_EMAIL='ssl-admin@example.com'

# 1. Issuer и ACME-аккаунт (идемпотентно)
go run ./cmd/cms issuer init -org <org-uuid> -name letsencrypt -email ssl@your-domain.ru
# staging:
go run ./cmd/cms issuer init -org <org-uuid> -name le-staging -email ssl@your-domain.ru -type letsencrypt_staging
# custom ACME / step-ca:
go run ./cmd/cms issuer init -org <org-uuid> -name custom-ca -type custom_acme \
  -email ssl@your-domain.ru -directory-url https://acme.example.com/directory

# 2. Учётная запись reg.ru (секрет читается из stdin, не из argv)
printf '%s\n' "$REGRU_API_PASSWORD" |
  go run ./cmd/cms dns-account create -org <org-uuid> \
    -provider regru -name regru-main -username user@example.ru -password-stdin -default

# 3. Домен и привязка учётной записи (по id или имени)
go run ./cmd/cms domain set-account -org <org-uuid> \
  -pattern "*.example.ru" -account regru-main

# или создание домена с выбором учётной записи
go run ./cmd/cms domain create -org <org-uuid> -team <team-uuid> \
  -pattern "*.example.ru" -account regru-main

# 4. Выпуск; домены должны быть закреплены в таблице domains
go run ./cmd/cms cert issue \
  -org <org-uuid> -team <team-uuid> \
  -domains "example.com,*.example.com" -issuer letsencrypt -key ec256
```

Команда печатает `certificate_id`, `not_after`, `domains` и `issuer`. При
`*.example.com` apex `example.com` добавляется автоматически; второй уровень
(`a.b.example.com`) wildcard не покрывает — его заказывают отдельно.
Ключ сертификата хранится только в зашифрованном виде (DEK/KEK, AES-256-GCM).

### Учётные записи DNS-провайдеров (задача 1.3.1)

Учётные записи DNS-провайдеров хранятся в таблице `dns_accounts` (org-scoped,
`provider_type`, секрет зашифрован DEK/KEK и write-only). Типы провайдеров —
first-class: reg.ru зарегистрирован в `internal/dnsprovider`, новые типы
добавляются регистрацией без миграции схемы. Учётную запись можно
переиспользовать для нескольких доменов. Приоритет выбора при выпуске:

1. `certificate.dns_account_id` — зафиксирован в заявке/продлении;
2. `domain.account_id` для всех SAN (должен быть один);
3. `dns_accounts.is_default` для организации и провайдера;
4. legacy `CMS_REGRU_USERNAME`/`CMS_REGRU_PASSWORD`.

Если SAN разрешаются в разные учётные записи, заявка отклоняется с
`409 dns_account_conflict`: один сертификат — одна учётная запись
(ограничение lego), поэтому такие домены выпускаются отдельными сертификатами.

В форме выпуска сертификата (`/certificates/new`) можно явно выбрать учётную
запись из `<select name="dns_account_id">` (варианты сгруппированы по
`provider.Title()`); выбранный DNS-провайдер показывается рядом. Пустой выбор —
авто-режим: domain → default → env. API принимает `dns_account_id` в
`POST /api/v1/certificates`.

```bash
# Список и удаление (секрет не показывается)
go run ./cmd/cms dns-account list -org <org-uuid>
go run ./cmd/cms dns-account delete -org <org-uuid> -id <account-uuid>
```

API: `GET/POST /api/v1/dns-accounts`, `GET/PUT/DELETE
/api/v1/dns-accounts/{id}`, `POST /api/v1/dns-accounts/{id}/default`
(scope `admin`); `GET /api/v1/domains` (`cert:read`) и `PATCH
/api/v1/domains/{id}` (`admin`, `{account_id}`). В ответах и UI только
метаданные — `secret`, `secret_enc`, `dek_enc`, `kek_id` не возвращаются.


## Асинхронный выпуск через API (задача 1.2b)

`POST /certificates` создаёт pending-сертификат и issue-задачу, воркер
(`CMS_WORKER_ENABLED=true`) выпускает сертификат в фоне. Нужен PAT со scope
`cert:issue`; `Idempotency-Key` обязателен.

```bash
# 1. Заявка на выпуск: 202 {certificate_id, job_id}
curl -sS -X POST http://127.0.0.1:8080/api/v1/certificates \
  -H "Authorization: Bearer $CMS_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: issue-example-com-1' \
  -d '{"team_id":"<team-uuid>","domains":["example.com","*.example.com"],
       "issuer":"letsencrypt","key_algorithm":"ec256"}'

# 2. Статус задачи или карточка сертификата (scope cert:read)
curl -sS http://127.0.0.1:8080/api/v1/jobs/<job-uuid> \
  -H "Authorization: Bearer $CMS_TOKEN"
curl -sS http://127.0.0.1:8080/api/v1/certificates/<cert-uuid> \
  -H "Authorization: Bearer $CMS_TOKEN"

# 3. Список с фильтрами и cursor-пагинацией
curl -sS 'http://127.0.0.1:8080/api/v1/certificates?status=active&domain=example.com&limit=50' \
  -H "Authorization: Bearer $CMS_TOKEN"

# 4. Принудительное продление (окно обслуживания не ограничивает)
curl -sS -X POST http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/renew \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"key_algorithm":"ec256"}'

# 5. Скачивание zip (cert.pem, chain.pem, key.pem); нужен scope cert:download
curl -sS -D - -o certificate.zip \
  http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/download \
  -H "Authorization: Bearer $CMS_TOKEN"
```

Ответ на повторный `POST` с тем же ключом и тем же телом возвращает те же
`certificate_id`/`job_id`; другой запрос с тем же ключом — `409
idempotency_conflict`. Без заголовка — `400 idempotency_key_required`. Ошибки —
RFC 9457 (`application/problem+json`) с полем `code`. Скачивание отдаётся с
`Cache-Control: no-store`, ключ расшифровывается только в памяти и не логируется.

## Импорт, отзыв и экспорт (задача 1.4)

Импорт принимает `multipart/form-data` (до 5 MiB): PEM-пару либо PFX/P12.
`org_id` берётся из PAT, `team_id` — из формы. Дубликат fingerprint среди
активных сертификатов организации даёт `409 certificate_exists`.

```bash
# Импорт PEM-пары (scope cert:issue)
curl -sS -X POST http://127.0.0.1:8080/api/v1/certificates/import \
  -H "Authorization: Bearer $CMS_TOKEN" \
  -F team_id=<team-uuid> \
  -F cert=@cert.pem -F key=@key.pem -F chain=@chain.pem

# Импорт PFX (key не нужен)
curl -sS -X POST http://127.0.0.1:8080/api/v1/certificates/import \
  -H "Authorization: Bearer $CMS_TOKEN" \
  -F team_id=<team-uuid> -F cert=@certificate.pfx -F password='secret123'

# Отзыв: ACME-сертификат отзывается в ACME, импортированный — только локально
curl -sS -X POST http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/revoke \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"reason":"key compromise"}'

# Экспорт: pem (zip), pfx или jks; пароль обязателен для pfx/jks (мин. 8)
curl -sS -X POST http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/export \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"format":"pfx","password":"secret123"}' -o certificate.pfx

curl -sS -X POST http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/export \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"format":"jks","password":"secret123","alias":"cms"}' -o certificate.jks
```

Ошибки: `invalid_certificate`, `certificate_expired`, `certificate_exists`,
`certificate_already_revoked`, `invalid_password`; ошибка ACME при отзыве —
`502 acme_failed`, при этом локальный статус не меняется. Экспорт и отзыв
пишут аудит (`certificate.downloaded` с `format`, `certificate.revoked`,
`certificate.imported`). Пароли и приватные ключи не попадают в логи и аудит,
ответы с ключом идут с `Cache-Control: no-store`.

## Issuer'ы через UI/API (задача 1.4.1)

UI `/issuers` показывает issuer'ы всех организаций и создаёт новые:
Let's Encrypt, Let's Encrypt staging, custom ACME и step-ca. Для custom/step-ca
нужен `directory_url` (только https, без localhost/приватных IP); для LE URL
выбирается автоматически. Ключи ACME-аккаунтов не возвращаются.

API (scope `admin`):

```bash
# Список issuer'ов организации (platform_admin может добавить ?org_id=)
curl -sS http://127.0.0.1:8080/api/v1/issuers \
  -H "Authorization: Bearer $CMS_TOKEN"

# Создание issuer: ACME-аккаунт регистрируется в сети
curl -sS -X POST http://127.0.0.1:8080/api/v1/issuers \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"le-staging","type":"letsencrypt_staging","email":"ssl@example.com"}'

curl -sS -X POST http://127.0.0.1:8080/api/v1/issuers \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"custom-ca","type":"custom_acme","email":"ssl@example.com",
       "directory_url":"https://acme.example.com/directory"}'

# Карточка
curl -sS http://127.0.0.1:8080/api/v1/issuers/<issuer-uuid> \
  -H "Authorization: Bearer $CMS_TOKEN"
```

Повторный `POST` с тем же именем/типом/URL идемпотентен; другое сочетание —
`409 issuer_conflict`. Ошибка регистрации ACME-аккаунта — `502 acme_failed`.
Аудит: `issuer.created` с именем, типом и URL, без ключей.

## Пробы и алерты (задача 1.5)

UI:

- `/probes` — список проб (host, порт, сертификат, статус, последняя проверка,
  downtime), форма создания и удаление;
- `/alerts` — открытые/закрытые алерты, фильтры по статусу и виду, кнопка
  Resolve;
- дашборд — карточки «истекают ≤30», «≤7», «ошибки проб», «открытые алерты»,
  ближайшие истечения и последние алерты.

API (scope `cert:read` для чтения, `admin` для изменения):

```bash
curl -sS 'http://127.0.0.1:8080/api/v1/probes?team_id=<team-uuid>' \
  -H "Authorization: Bearer $CMS_TOKEN"
curl -sS -X POST http://127.0.0.1:8080/api/v1/probes \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"certificate_id":"<cert-uuid>","host":"nginx.example.com","port":443,
       "servername":"nginx.example.com","interval_sec":300}'
curl -sS 'http://127.0.0.1:8080/api/v1/alerts?status=open&kind=expiry' \
  -H "Authorization: Bearer $CMS_TOKEN"
curl -sS -X POST http://127.0.0.1:8080/api/v1/alerts/<alert-uuid>/resolve \
  -H "Authorization: Bearer $CMS_TOKEN"
```

Каналы уведомлений глобальные, из env; пустое значение отключает канал:

| Переменная | Назначение |
|---|---|
| `CMS_SMTP_ADDR`, `CMS_SMTP_USER`, `CMS_SMTP_PASSWORD`, `CMS_SMTP_FROM` | e-mail через SMTP |
| `CMS_SMTP_TLS_MODE` | `starttls` (по умолчанию), `implicit` для 465, `none` только для localhost |
| `CMS_SMTP_INSECURE_SKIP_VERIFY` | `true` — не проверять TLS-сертификат SMTP; только для внутренних self-signed, по умолчанию `false` |
| `CMS_ALERTS_EMAIL_TO` | CSV получателей e-mail для алертов; без него SMTP-канал алертов выключен |
| `CMS_ALERT_WEBHOOK_URL` | JSON POST на HTTPS-webhook, 3 попытки с backoff |
| `CMS_MAX_WEBHOOK_URL` | JSON POST в MAX, 3 попытки с backoff |
| `CMS_PUBLIC_BASE_URL` | внешний адрес UI для ссылок приглашений; пусто — берётся из запроса |

Секреты и URL каналов не логируются и не попадают в тексты уведомлений.
Письма-приглашения отправляются через те же SMTP-настройки; ссылка имеет вид
`{CMS_PUBLIC_BASE_URL}/invite/{token}`. Если SMTP не настроен или отправка не
удалась, приглашение всё равно создаётся, а ссылка показывается в `/members`
сразу после создания. SMTP работает через STARTTLS; режимы `implicit`/`none`
появятся вместе с настройкой `smtp.tls_mode` в 3.2.1b.
Пороги expiry задаются `CMS_ALERT_THRESHOLDS` (по умолчанию `30,14,7,3,1`),
порог downtime — `CMS_MAX_RELOAD_DOWNTIME` (10m). Пробы приватных адресов по
умолчанию запрещены (SSRF); для внутренних nginx включите
`CMS_PROBE_ALLOW_PRIVATE=true`.

## Pull-раздача и агент (задача 1.6)

Раздача на этом этапе только pull: агент на хосте сам забирает бандл,
проверяет его, атомарно применяет и отправляет отчёт. Push (SSH/S3/webhook) —
этап 3. Сервер не присылает команды: `pre_command` и `reload_command` задаются
только в локальном конфиге агента.

API (org-scoped; чужой deployment → 404):

| Метод | Путь | Scope |
|---|---|---|
| GET | `/api/v1/deployments` | `cert:read` |
| POST | `/api/v1/deployments` | `admin` |
| GET | `/api/v1/deployments/{id}` | `cert:read` |
| DELETE | `/api/v1/deployments/{id}` | `admin` |
| POST | `/api/v1/deployments/{id}/bundle` | `deploy:run` |
| POST | `/api/v1/deployments/{id}/report` | `deploy:run` |

```bash
# Создать deployment (certificate_id + имя + формат)
curl -sS -X POST http://127.0.0.1:8080/api/v1/deployments \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"certificate_id":"<cert-uuid>","name":"nginx-site","format":"pem"}'

# Бандл: PEM — zip cert.pem/chain.pem/key.pem; pfx/jks — один файл.
# Пароль pfx/jks передаётся только в теле и не сохраняется.
curl -sS -D headers.txt -o bundle.zip \
  -X POST http://127.0.0.1:8080/api/v1/deployments/<dep-uuid>/bundle \
  -H "Authorization: Bearer $AGENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"format":"pem"}'
```

Ответ бандла: `Cache-Control: no-store`, `ETag` = SHA-256 текущей версии.
Повторный запрос с `If-None-Match` возвращает `304` без тела; агент в этом
случае не перезаписывает файлы и не делает reload. Каждый запрос бандла
пишется в аудит (`deployment.bundle`, deployment id + format, без ключей).

Агент — отдельный бинарник, тот же Go-модуль:

```bash
go build -trimpath -o bin/cms-agent ./cmd/cms-agent
```

`/etc/cms-agent/agent.json` (токен — PAT только со scope `deploy:run`):

```json
{
  "server": "https://cms.example.com",
  "token": "cms_...",
  "deployment_id": "00000000-0000-0000-0000-000000000000",
  "format": "pem",
  "cert_path": "/etc/nginx/ssl/site.crt",
  "key_path": "/etc/nginx/ssl/site.key",
  "chain_path": "/etc/nginx/ssl/site-chain.pem",
  "password_file": "",
  "pre_command": ["nginx", "-t"],
  "reload_command": ["nginx", "-s", "reload"],
  "interval": "6h",
  "state_path": "/var/lib/cms-agent/state.json",
  "expected_dns": "site.example.com"
}
```

- `cms-agent -config agent.json` — один цикл; `-watch` — сразу и далее с
  интервалом (`interval`, минимум 10s);
- агент проверяет, что сертификат парсится, `not_after > now`, SAN содержит
  `expected_dns` (если задан), а приватный ключ соответствует сертификату;
- запись атомарная (`tmp` + `rename`): сертификат/цепочка — `0644`, ключ —
  `0600`; при ошибке `pre_command`/`reload_command` файлы откатываются;
- состояние (`fingerprint`, `last_success`, `last_error`) хранится в
  `state_path`; ключи и пароль туда не попадают;
- сетевые ошибки и 5xx повторяются с экспоненциальным backoff (3 попытки).

Для nginx:

```json
"pre_command": ["nginx", "-t"],
"reload_command": ["nginx", "-s", "reload"]
```

Windows/IIS (Task Scheduler, запуск от администратора; тот же бинарник):

```json
{
  "server": "https://cms.example.com",
  "token": "cms_...",
  "deployment_id": "00000000-0000-0000-0000-000000000000",
  "format": "pfx",
  "cert_path": "C:\\inetpub\\cms\\site.pfx",
  "password_file": "C:\\ProgramData\\cms-agent\\pfx-password.txt",
  "pre_command": ["powershell", "-NoProfile", "-Command", "Test-Path C:\\inetpub\\cms\\site.pfx"],
  "reload_command": ["powershell", "-NoProfile", "-Command", "Restart-Service W3SVC -Force"],
  "interval": "6h",
  "state_path": "C:\\ProgramData\\cms-agent\\state.json"
}
```

Импорт PFX в IIS и привязку к сайту выполняйте отдельной локальной задачей
(`Import-PfxCertificate` + `netsh http add sslcert ...`) либо скриптом в
`reload_command`; сервер эти команды не знает. Для pfx/jks `cert_path` —
единственный файл бандла, он пишется с правами `0600` (на Windows ACL
дополните задачей планировщика, если требуется ограничить доступ).

## Push-раздача: SSH, S3, webhook (задача 3.3)

Кроме pull сервис умеет сам доставлять сертификат на цель: `ssh`, `s3` и
`webhook`. Pull-раздача и `cms-agent` работают как раньше.

`deployments.config` хранит только несекретные поля, секрет цели лежит в
`secret_enc` (DEK/KEK, как приватные ключи) и никогда не возвращается API/UI.
Push-доставка выполняется задачей `deploy` в очереди: ручной запуск — сразу,
автоматический (`auto_deploy = true`) — только в окне 02:00–04:00
(`CMS_MAINTENANCE_TZ`, по умолчанию `Asia/Yekaterinburg`). Ретраи — 1/5/15/60
минут, максимум 5 попыток.

### SSH

```bash
# SSH-цель: host_key_fingerprint обязателен, InsecureIgnoreHostKey не используется.
curl -sS -X POST http://127.0.0.1:8080/api/v1/deployments \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "certificate_id": "<cert-uuid>",
    "name": "nginx-site",
    "target_type": "ssh",
    "format": "pem",
    "auto_deploy": true,
    "config": {
      "host": "10.0.0.10",
      "port": "22",
      "user": "deployer",
      "remote_cert": "/etc/nginx/ssl/site.crt",
      "remote_key": "/etc/nginx/ssl/site.key",
      "remote_chain": "/etc/nginx/ssl/site-chain.pem",
      "host_key_fingerprint": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
      "pre_commands": [["nginx", "-t"]],
      "post_commands": [["nginx", "-s", "reload"]]
    },
    "secret": {"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n"}
  }'

# Ручной запуск (вне окна разрешён), идемпотентен по активной задаче.
curl -sS -X POST http://127.0.0.1:8080/api/v1/deployments/<dep-uuid>/run \
  -H "Authorization: Bearer $CMS_TOKEN"
# → 202 {"job_id":"...","status":"queued","created":true}
```

Отпечаток host key хоста:

```bash
ssh-keyscan -t ed25519 10.0.0.10 2>/dev/null | ssh-keygen -lf -
# 256 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU 10.0.0.10 (ED25519)
# в config — значение целиком, вместе с префиксом SHA256:
```

SSH-секрет — `private_key` и/или `password`. Сервер, у которого нет ни ключа, ни
пароля, отклоняется при создании цели.

### S3 (и MinIO)

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/deployments \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "certificate_id": "<cert-uuid>",
    "name": "s3-backup",
    "target_type": "s3",
    "format": "pem",
    "config": {
      "bucket": "certificates",
      "prefix": "prod/nginx",
      "region": "us-east-1",
      "endpoint": "http://127.0.0.1:9000",
      "path_style": true,
      "sse": "AES256"
    },
    "secret": {"access_key": "minioadmin", "secret_key": "minioadmin"}
  }'
```

- объекты: `<prefix>/<name>.crt`, `<prefix>/<name>.key`, `<prefix>/<name>-chain.pem`,
  где `<name>` — первый DNS-SAN сертификата (иначе CN, иначе `certificate`);
- `Content-Type: application/x-pem-file`; `sse: AES256` включает SSE-S3;
- `endpoint` нужен для MinIO и S3-совместимых хранилищ; `path_style: true`
  обязателен для MinIO. Без `endpoint` используется AWS S3;
- `http://` в endpoint разрешён только для loopback (локальный MinIO): ключи
  доступа идут в каждом запросе;
- загрузка всех объектов ограничена 2 минутами.

### Webhook

Webhook-цель принимает только `https://`, а хост должен быть в allowlist
`CMS_DEPLOY_ALLOWED_HOSTS` (csv; поддерживаются `host.example.com` и
`*.example.com`). Пустой allowlist запрещает webhook-цели — это осознанная
защита от SSRF. Приватные, loopback, link-local, CGNAT и служебные адреса по
умолчанию запрещены: литеральный IP проверяется при создании цели, а имя хоста
— на этапе подключения, поэтому DNS rebinding не проходит (соединение
открывается на уже проверенный IP). Для внутренних приёмников включите
`CMS_DEPLOY_ALLOW_PRIVATE=true`.

```bash
# CMS_DEPLOY_ALLOWED_HOSTS=hooks.example.com,*.internal.example.com
curl -sS -X POST http://127.0.0.1:8080/api/v1/deployments \
  -H "Authorization: Bearer $CMS_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "certificate_id": "<cert-uuid>",
    "name": "hook",
    "target_type": "webhook",
    "format": "pem",
    "auto_deploy": true,
    "config": {"url": "https://hooks.example.com/cms", "format": "json"},
    "secret": {"secret": "hmac-key"}
  }'
```

- тело — JSON `{certificate, chain, key, fingerprint}` либо zip
  (`config.format: zip`) с `cert.pem`, `chain.pem`, `key.pem` (ключ `0600`);
- заголовок `X-CMS-Signature: sha256=<hmac-sha256(body, secret)>` — получатель
  обязан проверять подпись;
- успех — любой 2xx; 3xx не преследуется и считается ошибкой; тело ответа не
  логируется и не попадает в ошибку;
- таймаут 30 секунд; в ошибке — только URL без query/fragment.

### UI

`/deployments`: создать/изменить deployment, тип цели, последний статус, кнопка
«Запустить» для push-целей, удаление, бандл для pull. Форма показывает поля
только выбранного типа; секрет — password/textarea, при изменении пустое поле
сохраняет текущий секрет. В карточке сертификата — блок раздачи с типом,
статусом, кнопкой запуска и историей последних запусков.

```bash
# История запусков — в карточке deployment.
curl -sS http://127.0.0.1:8080/api/v1/deployments/<dep-uuid> \
  -H "Authorization: Bearer $CMS_TOKEN"
```

Как выполняется доставка:

- SFTP пишет `remote_cert`, `remote_key` (режим `0600`) и `remote_chain` во
  временные файлы в той же директории, затем переименовывает их поверх цели;
  текущие файлы сохраняются как резервные копии;
- `pre_commands` выполняются до замены: ошибка отменяет доставку (временные
  файлы удаляются); ошибка `post_commands` откатывает замену из копий;
- команды — массив аргументов без шелла: допустимы только буквы, цифры и
  `._:/@%+=,~-`, поэтому интерполяция невозможна;
- S3-объекты и webhook-запросы описаны выше; таймауты — 2 минуты и 30 секунд;
- ошибки цели очищаются от секретов перед записью в историю, аудит и
  `certificate_jobs.last_error`;
- события аудита: `deployment.run`, `deployment.succeeded`, `deployment.failed`;
  метрика — `cms_deploy_total{type,status}`.

Ошибка постановки deploy-задачи не блокирует выпуск и продление: сертификат
сохраняется, а ошибка пишется в лог.

## ARI и выгрузка аудита в SIEM (задача 1.7)

### Продление по окну CA (ARI, RFC 9773)

Планировщик раз в прогон проверяет `active`/`expiring` ACME-сертификаты, у которых
`ari_checked_at` старше 6 часов (и при старте, пока значение NULL):

1. читает `renewalInfo` из ACME directory (`CMS_ACME_DIRECTORY_URL`) и делает
   `GET {renewalInfo}/{certID}`, где
   `certID = base64url(AKI keyIdentifier) + "." + base64url(DER serial)` без padding;
2. сохраняет `ari_window_start`/`ari_window_end`/`ari_checked_at` и ставит
   `next_renewal_at` в случайную точку окна (crypto/rand), но не раньше `now` и
   не позже `not_after - 24h`;
3. если `ari_window_start <= now`, renew-задача ставится в ближайшее окно
   обслуживания, не дожидаясь `next_renewal_at`;
4. при 404, отсутствии `renewalInfo`, таймауте или любом другом сбое ARI
   используется fallback `not_after - lifetime/3`, а `ari_window_*` очищаются.
   Ошибка ARI никогда не отменяет продление.

После выпуска/продления `ari_*` сбрасываются, и сервис сразу запрашивает ARI
заново. Источник окна виден в карточке сертификата (`ari` или `fallback`).
Метрика: `cms_ari_checks_total{result="ok|unsupported|error"}`.

Посмотреть окно в БД:

```sql
SELECT id, primary_domain, ari_checked_at, ari_window_start, ari_window_end, next_renewal_at
FROM certificates
WHERE source = 'acme' AND status IN ('active', 'expiring')
ORDER BY ari_checked_at DESC NULLS LAST;
```

### SIEM: syslog JSON (N13)

При `CMS_SIEM_ENABLED=true` каждое событие аудита, которое пишется в
`audit_events`, дополнительно уходит в syslog по RFC 5424:

```
<PRI>1 2026-01-15T12:00:00.123Z cms-01 cms 1234 certificate.issued - {"org_id":"...","actor_type":"user","actor_id":"...","action":"certificate.issued","resource_type":"certificate","resource_id":"...","ip":"192.0.2.10","user_agent":"...","details":{...},"created_at":"..."}
```

- `PRI = facility*8 + severity`; severity `info`=6, `warning`=4, `error`=3
  (берётся из `details.severity`, по умолчанию `info`);
- запись асинхронная (очередь 1024): при переполнении событие отбрасывается и
  увеличивается `cms_siem_dropped_total`, HTTP-запрос не блокируется;
- TCP переподключается с backoff (1s…30s), UDP отправляется без reconnect;
  UDP не гарантирует доставку и ограничен размером датаграммы — для production
  рекомендуется TCP;
- `Close` при shutdown ждёт отправки очереди до 6 секунд;
- секретов и приватных ключей в syslog нет: `details` формируются без них.

Включение:

```env
CMS_SIEM_ENABLED=true
CMS_SIEM_NETWORK=tcp
CMS_SIEM_ADDR=siem.example.com:514
CMS_SIEM_FACILITY=16
CMS_SIEM_APPNAME=cms
```

Проверить локально (UDP-приёмник на 5514) — см. `docs/dev-setup.md`.

## Горизонтальное масштабирование (задача 3.4)

API stateless: состояние (сессии, PAT, настройки, очередь) — в PostgreSQL,
поэтому N реплик работают за любым балансировщиком **без sticky sessions**.
Решение и обоснование — `docs/adr/0006-ha.md`.

| Что | Где запускается |
|---|---|
| API, `/healthz`, `/readyz`, `/metrics` | все реплики |
| Worker очереди `certificate_jobs` | все реплики (`FOR UPDATE SKIP LOCKED`) |
| Scheduler продления | только лидер `cms:scheduler` |
| TLS-пробы | только лидер `cms:probes` |
| Expiry monitor и алерты | только лидер `cms:alerts` |

Лидерство — сессионный advisory lock PostgreSQL на выделенном соединении: при
потере реплики блокировка снимается сервером, оставшиеся переизбираются за
5–15 секунд. Лидер не нужен API: без него HTTP и воркер работают, фоновые
циклы ждут блокировку. `/readyz` отвечает 200 при доступной БД независимо от
лидерства.

```env
CMS_INSTANCE_ID=cms-a          # по умолчанию hostname; в логах и cms_instance_info
CMS_WORKER_ENABLED=true        # воркер на всех репликах
CMS_WORKER_CONCURRENCY=2       # параллелизм на реплику
CMS_MONITORING_ENABLED=true    # пробы и мониторинг — только на лидере
```

Если реплика упала, её задачи остались в `running`. Воркер при старте и раз в
5 минут возвращает в `queued` задачи с `locked_at` старше 30 минут: попытка не
расходуется, `last_error` сохраняется. При штатной остановке реплика сама
возвращает свои незавершённые задачи в очередь (SIGTERM, ожидание до 30 с).

Метрики:

```
cms_leader{name="cms:scheduler"}            1|0   # кто лидер прямо сейчас
cms_leader_changes_total{name="cms:scheduler"}    # сколько раз брали lock
cms_jobs_requeued_total{reason="stale"}           # восстановление после падения
cms_jobs_requeued_total{reason="shutdown"}        # возврат при остановке
cms_instance_info{instance="cms-a"}         1
```

Локально две реплики за nginx:

```bash
make dev-kek
docker compose -f deploy/compose-ha.yaml up -d --build
curl -s http://127.0.0.1:8080/readyz
docker compose -f deploy/compose-ha.yaml logs cms-a cms-b | grep -E 'leader (acquired|lost)'
```

`deploy/nginx/cms.conf` — LB без sticky sessions; `deploy/systemd/cms@.service` —
шаблонный юнит для двух реплик на одном хосте (`systemctl enable --now cms@a cms@b`).
Ручной сценарий failover — `docs/dev-setup.md` §6.7.

## Команды

См. `make help`. Основные: `build`, `run`, `test`, `test-race`, `lint`, `migrate-up`,
`migrate-down`, `migrate-status`, `sqlc`, `dev-kek`, `docker-build`, `docker-up`,
`docker-down`, `smoke`.

## Структура

```
cmd/cms/        точка входа сервиса
cmd/cms-agent/  pull-агент
internal/       код приложения (config, httpapi, web, i18n, domain, store, deploy, agent, ...)
migrations/     goose-миграции
api/            OpenAPI 3.1
docs/           архитектура, домен, ADR, задачи
deploy/         systemd, docker-compose
```

## Документация

- `AGENTS.md` — правила разработки (в т.ч. для ИИ).
- `docs/architecture.md` — компоненты и потоки.
- `docs/domain.md` — сущности и инварианты.
- `api/openapi.yaml` — контракт API.
- `docs/tasks/stage-0.md` — задачи первого этапа.
- `docs/tasks/stage-1.md` — этап 1: UI-каркас, выпуск, очередь, автопродление,
  импорт/отзыв/экспорт, мониторинг, pull-раздача, ARI и SIEM.
- `docs/tasks/stage-3.md` — этап 3: RBAC, SSO, push-раздача, HA.
- `docs/adr/0004-rbac.md` — матрица ролей и прав, решение без Casbin.

## Лицензия

MIT. См. [LICENSE](LICENSE).
