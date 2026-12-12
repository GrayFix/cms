# Локальная настройка

Проверено на:

- Go 1.27.4 (windows/amd64)
- PostgreSQL 18
- `psql` — `C:\Program Files\PostgreSQL\18\bin\psql.exe`

## 1. База данных

Создать роль и базу (один раз):

```sql
CREATE ROLE cms LOGIN PASSWORD 'cms';
CREATE DATABASE cms OWNER cms;
```

Через `psql`:

```powershell
$env:PGPASSWORD = '<пароль postgres>'
psql -h 127.0.0.1 -U postgres -c "CREATE ROLE cms LOGIN PASSWORD 'cms';"
psql -h 127.0.0.1 -U postgres -c "CREATE DATABASE cms OWNER cms;"
```

DSN для приложения:

```
postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable
```

## 2. Миграции

goose встроен в бинарник cms: внешний CLI не нужен, миграции лежат в `migrations/`
и вкомпилированы через `embed`.

```powershell
$env:CMS_DB_DSN = 'postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
go run ./cmd/cms migrate up       # или make migrate-up
go run ./cmd/cms migrate status   # или make migrate-status
```

Проверка отката и повторного применения:

```powershell
go run ./cmd/cms migrate down     # откатывает последнюю миграцию
go run ./cmd/cms migrate up
```

`migrate` не читает конфигурацию сервера (KEK, OIDC и т.п.): достаточно
`CMS_DB_DSN` или флага `-dsn`. Таймаут задаётся флагом `-timeout` (по умолчанию 60s).

Новая миграция — файл `migrations/NNNNN_<name>.sql` с секциями `-- +goose Up`
и `-- +goose Down`; внешний goose CLI для этого не требуется.

## 3. ACME, reg.ru и staging

Для выпуска через DNS-01 задайте:

```powershell
$env:CMS_ACME_DIRECTORY_URL = 'https://acme-v02.api.letsencrypt.org/directory'
$env:CMS_ACME_EMAIL = 'ssl-admin@your-domain.ru'
$env:CMS_ACME_STAGING = 'false'
$env:CMS_ACME_TIMEOUT = '5m'
$env:CMS_ACME_DNS_SERVERS = ''          # csv host:port, например 1.1.1.1:53
$env:CMS_REGRU_USERNAME = '...'
$env:CMS_REGRU_PASSWORD = '...'
```

- `CMS_ACME_STAGING=true` подставляет staging directory URL, только если
  `CMS_ACME_DIRECTORY_URL` не задан явно.
- `CMS_ACME_EMAIL` имеет приоритет над legacy `CMS_LE_EMAIL`.
- Let's Encrypt отклоняет контактный e-mail на `example.com` (`invalidContact`).
  Для реальной регистрации укажите адрес на своём домене; значение
  `ssl-admin@example.com` из `.env.example` — только заполнитель.
- `CMS_ACME_DNS_SERVERS` — список `host:port` через запятую; он передаётся в
  DNS-клиент lego для проверки распространения TXT.
- `CMS_REGRU_USERNAME`/`CMS_REGRU_PASSWORD` — legacy-fallback. Основной режим —
  учётная запись в `dns_accounts`; env используется, только если для домена нет
  учётной записи и в организации не назначен default.
- `CMS_KEK_FILE` должен содержать ровно 32 байта, иначе старт/CLI завершится
  ошибкой. Создать dev-ключ: `make dev-kek`.

### 3.1. Локальный .env и тестовый домен

- `.env` в корне репозитория (gitignored) хранит `CMS_REGRU_*` и ACME-настройки.
  `make` подхватывает его через `include .env` и экспортирует в рецепты.
  Если `make` не установлен, загрузите вручную:
  `. .\scripts\load-env.ps1` (точка в начале обязательна), затем `go run ./cmd/cms`.
- Тестовый домен: `grayfix.ru`; авторитетные NS — `ns1.reg.ru`, `ns2.reg.ru`
  (поэтому `CMS_ACME_DNS_SERVERS=ns1.reg.ru:53,ns2.reg.ru:53`).
- Используйте **API-пароль reg.ru** (раздел API в панели), а не пароль аккаунта.
  Если есть возможность — ограничьте доступ по IP и заведите отдельный
  сервисный аккаунт.
- Проверка доступа к API: `make check-regru` (PowerShell,
  `scripts/check-regru.ps1`); секреты не печатаются.
- Если пароль передавался в чате или мессенджере — смените его.
- Начинайте со staging (`CMS_ACME_STAGING=true`), затем переключайтесь на
  production и отдельный production-issuer.

### 3.2. Учётная запись DNS-провайдера в БД (основной режим)

Секрет reg.ru хранится в `dns_accounts` зашифрованным (DEK/KEK) и никогда не
возвращается через API/UI. Завести учётную запись и привязать её к домену:

```powershell
# Секрет читается из stdin: не попадает в argv и историю команд
'<regru-api-password>' | go run ./cmd/cms dns-account create `
  -org <org-uuid> -provider regru -name regru-main `
  -username user@example.ru -password-stdin -default

go run ./cmd/cms dns-account list -org <org-uuid>

# Привязка к шаблону домена (id или имя учётной записи)
go run ./cmd/cms domain set-account -org <org-uuid> `
  -pattern "*.grayfix.ru" -account regru-main

# Создание домена сразу с учётной записью
go run ./cmd/cms domain create -org <org-uuid> -team <team-uuid> `
  -pattern "*.grayfix.ru" -account regru-main
```

Проверить в БД, что секрет зашифрован и привязка существует:

```sql
SELECT name, provider_type, username, length(secret_enc), is_default
FROM dns_accounts WHERE org_id = '<org-uuid>';

SELECT pattern, account_id FROM domains WHERE org_id = '<org-uuid>';
```

В UI: `/dns-accounts` — создание/список/default/удаление (выбор типа
провайдера и полей из registry), `/domains` — форма создания домена с командой
и `<select name="account_id">` (optgroup по провайдеру), а также привязка
учётной записи к существующему домену. В форме выпуска сертификата можно
выбрать `<select name="dns_account_id">` (optgroup по провайдеру; пусто —
авто-режим domain → default → env); выбранный DNS-провайдер показывается рядом.
Если SAN разрешаются в разные записи, выводится предупреждение и заявка
отклоняется с `409 dns_account_conflict` (один сертификат — одна учётная
запись). Для старых записей без `dns_account_id` запись выбирается по
`domain.account_id` → default → env.

Чтобы вернуться к legacy-режиму, не создавайте учётную запись/default и
оставьте `CMS_REGRU_USERNAME`/`CMS_REGRU_PASSWORD`: он используется как
последний fallback на время миграции.

Инициализация issuer и выпуск:

```powershell
go run ./cmd/cms issuer init -org <org-uuid> -email ssl@your-domain.ru -staging
go run ./cmd/cms cert issue -org <org-uuid> -team <team-uuid> `
  -domains "example.com,*.example.com" -issuer letsencrypt -key ec256
```

Перед выпуском домены должны быть закреплены за организацией/командой в таблице
`domains`. Для staging используйте отдельный issuer (`-staging`), чтобы не
расходовать лимиты production Let's Encrypt.

### 3.3. Issuer'ы через UI и custom ACME

UI `/issuers` (только платформенный администратор) показывает issuer'ы всех
организаций и создаёт новые. Форма поддерживает:

- Let's Encrypt production/staging — URL выбирается автоматически;
- custom ACME и step-ca — обязателен `directory_url` по https, без localhost и
  приватных IP; опционально `CMS_ACME_ALLOWED_DIRECTORY_HOSTS=acme.example.com,ca.internal`
  ограничивает допустимые хосты;
- e-mail ACME-аккаунта; ключ аккаунта шифруется KEK и не показывается.

То же через CLI:

```powershell
# Let's Encrypt staging
go run ./cmd/cms issuer init -org <org-uuid> -name le-staging `
  -email ssl@your-domain.ru -type letsencrypt_staging

# custom ACME
go run ./cmd/cms issuer init -org <org-uuid> -name custom-ca `
  -email ssl@your-domain.ru -type custom_acme `
  -directory-url https://acme.example.com/directory

# step-ca
go run ./cmd/cms issuer init -org <org-uuid> -name stepca `
  -email ssl@your-domain.ru -type stepca `
  -directory-url https://ca.example.com/acme/directory
```

Повторный запуск с теми же именем/типом/URL идемпотентен; при другом типе или
URL — `409 issuer_conflict`. В форме выпуска issuer выбирается из списка
организации; при её смене список перезагружается. Если issuer'ов нет, форма
показывает ссылку «Создать issuer», а submit заблокирован.

## 4. Администратор и веб-интерфейс

Создайте локального администратора после применения миграций:

```powershell
$env:CMS_DB_DSN = 'postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
'Correct-Horse-Battery-2026' | go run ./cmd/cms admin create -email admin@example.com -password-stdin
```

В bash:

```bash
printf '%s\n' 'Correct-Horse-Battery-2026' | go run ./cmd/cms admin create -email admin@example.com -password-stdin
```

Пароль должен быть не короче 12 и не длиннее 256 символов. Предпочтителен
`-password-stdin`; `-password` печатает предупреждение. Флаг `-name` задаёт
display name, `-platform-admin=false` создаёт обычного пользователя (UI ему
вернёт 403). Повторное создание с тем же email — ошибка.

После запуска сервера откройте `http://127.0.0.1:8080/login`, войдите и
проверьте: дашборд со счётчиками, создание организации, переход к командам,
создание команды, переключение RU/EN и выход.

### 4.1. Вход через ADFS локально

Для повседневной разработки OIDC можно не включать: по умолчанию
`CMS_OIDC_ENABLED=false`, и вход идёт по паролю
(`CMS_LOCAL_ADMIN_ENABLED=true`). Кнопка ADFS в этом режиме не показывается.

Если нужно проверить сам поток:

1. Поднимите OIDC-провайдер с discovery
   (`/.well-known/openid-configuration`), JWKS и token endpoint. Для отладки
   подойдёт тестовый сервер из `go test ./internal/auth -run OIDC -v` — он
   работает на `httptest` и в сеть не ходит.
2. Задайте `CMS_OIDC_ENABLED=true`,
   `CMS_OIDC_ISSUER=http://127.0.0.1:<port>`, `CMS_OIDC_CLIENT_ID=cms`,
   `CMS_OIDC_REDIRECT_URL=http://127.0.0.1:8080/auth/callback`.
3. `CMS_OIDC_CLIENT_SECRET` можно не задавать для public client с PKCE.
4. Для ADFS issuer — `https://<adfs>/adfs`. Discovery выполняется на старте:
   сервис не запустится, если ADFS недоступен.
5. Для проверки logout провайдер должен объявить `end_session_endpoint` в
   discovery; иначе logout просто вернёт на `/login`.
6. Группы: тестовый id_token должен содержать claim `groups` (массив строк),
   например `cms-platform-admin` или `cms-team-<org>-<team>-reader`. Слаги
   организации и команды должны существовать в БД; синхронизация выполняется
   при входе.
7. Приглашения можно проверить без OIDC: войдите локальным администратором,
   создайте приглашение в `/members`, откройте ссылку `/invite/{token}` в
   приватном окне и войдите пользователем с тем же email.

Тесты `internal/auth`, `internal/invitations` и `internal/web` поднимают
фейковый провайдер/сервисы и не требуют внешней сети; интеграционные тесты
приглашений и групп используют `CMS_TEST_DB_DSN`.

### 4.2. Выпуск PAT через UI

Обычный токен для агента или интеграции выпускается без SQL:

1. Войдите как platform_admin (или org_admin — он видит только свою
   организацию).
2. Откройте `/tokens` и выберите организацию.
3. В форме «Создать токен» задайте имя (1–128 символов), при необходимости
   команду, отметьте scopes (`cert:read`, `cert:issue`, `cert:download`,
   `deploy:run`; `admin` доступен только platform_admin) и срок 30/90/365 дней.
4. Нажмите «Создать токен» — откроется модальное окно с `cms_…` и кнопкой
   копирования. Токен показывается **один раз**; после закрытия/обновления
   страницы его уже не получить, в БД лежит только SHA-256.
5. Вставьте токен в конфиг агента или `Authorization: Bearer`. Строка «Отозвать»
   в таблице отзывает токен сразу (идемпотентно).

Проверка через API:

```powershell
# Список: без raw-токена и хеша
curl.exe -sS http://127.0.0.1:8080/api/v1/tokens -H "Authorization: Bearer $env:CMS_ADMIN_TOKEN"

# Создание: raw-токен только в ответе 201
curl.exe -sS -X POST http://127.0.0.1:8080/api/v1/tokens `
  -H "Authorization: Bearer $env:CMS_ADMIN_TOKEN" -H 'Content-Type: application/json' `
  -d '{"name":"local-agent","scopes":["deploy:run"]}'

# Отзыв: 204, повторный вызов тоже 204
curl.exe -sS -X DELETE http://127.0.0.1:8080/api/v1/tokens/<token-uuid> `
  -H "Authorization: Bearer $env:CMS_ADMIN_TOKEN"
```

Проверьте, что в БД лежит только хеш и что после отзыва запрос с токеном
получает `401`:

```powershell
psql -h 127.0.0.1 -U cms -d cms -c "SELECT name, scopes, revoked_at, last_used_at FROM api_tokens ORDER BY created_at DESC;"
curl.exe -sS -o NUL -w '%{http_code}\n' http://127.0.0.1:8080/api/v1/deployments -H "Authorization: Bearer $env:AGENT_TOKEN"
```

## 5. Docker

Нужны Docker Engine/Desktop и Compose v2. Ключ создаётся заранее, иначе `app`
не пройдёт валидацию конфига (на этапе 0 путь к KEK проверяется, но файл ещё не
читается — чтение появится вместе с шифрованием на этапе 1).

```bash
make dev-kek      # .secrets/kek.key, 0600, идемпотентно
make docker-up    # postgres -> migrate -> app, порт 8080
make smoke        # bash; Windows: make smoke (pwsh) или pwsh ./scripts/smoke.ps1
make docker-down  # down -v
```

Если установлен только Windows PowerShell 5.1 (без `pwsh`), smoke запускается
напрямую: `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\smoke.ps1`.

Отличия от локального запуска:

- DSN внутри сети compose: `postgres://cms:cms@postgres:5432/cms?sslmode=disable`;
- миграции выполняет отдельный сервис `migrate`, `app` ждёт его успешного завершения;
- `CMS_KEK_FILE=/secrets/kek.key`, каталог `./.secrets` монтируется в `/secrets`
  только в `app`;
- `migrate` не читает серверный конфиг и не требует KEK;
- образ distroless nonroot (uid 65532), без shell; версия задаётся build-args
  `VERSION`, `COMMIT`, `DATE` (`make docker-build`).

## 6. Локальный запуск

```powershell
$env:CMS_DB_DSN = 'postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
$env:CMS_KEK_FILE = '.\.secrets\kek.key'
$env:CMS_HTTP_ADDR = ':8080'
go run ./cmd/cms
```

Проверка:

```powershell
curl http://127.0.0.1:8080/healthz   # ok
curl http://127.0.0.1:8080/readyz    # ok, если БД доступна
```

`/readyz` пингует PostgreSQL; при недоступной БД возвращает 503. При старте
приложение делает ping и падает, если БД недоступна (fail fast).

## 6.1. Фоновый воркер и очередь

Воркер работает в процессе `cms serve` и обрабатывает таблицу
`certificate_jobs` (interim-очередь, см. `docs/adr/0003-db-queue.md`).

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `CMS_WORKER_ENABLED` | `true` | включить фоновый воркер |
| `CMS_WORKER_CONCURRENCY` | `2` | число параллельных обработчиков |

Свойства очереди:

- задача захватывается `FOR UPDATE SKIP LOCKED`, статусы `queued → running →
  succeeded | failed`;
- ошибка возвращает задачу в `queued` с задержкой 1, 5, 15, 60 минут; после
  исчерпания `max_attempts` (по умолчанию 5) — `failed` и текст в `last_error`;
- на пару `(certificate_id, type)` активна только одна задача;
- лидер выбирается `pg_try_advisory_lock`; второй экземпляр ждёт и не
  захватывает задачи;
- при остановке процесса текущая задача возвращается в `queued` без расхода
  попытки.

Посмотреть очередь:

```powershell
$env:PGPASSWORD = 'cms'
& 'C:\Program Files\PostgreSQL\18\bin\psql.exe' -h 127.0.0.1 -U cms -d cms -c `
  "SELECT type, status, attempts, max_attempts, run_after, left(last_error, 60) AS error FROM certificate_jobs ORDER BY created_at DESC LIMIT 20;"
```

Проверить воркер вручную: создать сертификат и задачу, затем смотреть логи
(`job worker started`, `job failed, retry scheduled`, `job failed permanently`,
`job returned to queue on shutdown`). Воркер регистрирует обработчики `issue` и
`renew` (`certificates.RegisterJobHandlers`): issue выпускает сертификат для
pending-записи, renew создаёт новую версию. Если обработчики не
зарегистрированы, воркер стартует и простаивает с предупреждением
`job worker has no registered handlers`.

Интеграционные тесты очереди и выпуска используют `CMS_TEST_DB_DSN`:

```powershell
$env:CMS_TEST_DB_DSN = 'postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
go test ./internal/jobs/ ./internal/certificates/ ./internal/schedule/ -v
```

### Окно обслуживания и автопродление

Планировщик запускается вместе с воркером (при `CMS_WORKER_ENABLED=true`):
первый прогон — сразу при старте, далее раз в час. Он выбирает сертификаты
`active`/`expiring` с `next_renewal_at <= now + jitter` (jitter ±10% от 30
суток, детерминирован от id), без активной renew-задачи, и ставит задачу с
`run_after = max(now, NextStart(now))`.

Окно задаётся `CMS_MAINTENANCE_WINDOW` (`02:00-04:00`) и
`CMS_MAINTENANCE_TZ` (`Asia/Yekaterinburg`). Плановое продление вне окна
воркер переносит на ближайший старт через `jobs.Deferral` — попытка при этом не
расходуется. Ручное продление (`POST /certificates/{id}/renew`) окном не
ограничено. Метрика `cms_certificates_total{status}` пересчитывается
планировщиком на каждом прогоне.

Проверить окно и планировщик:

```powershell
# время следующего старта окна
$env:PGPASSWORD = 'cms'
& 'C:\Program Files\PostgreSQL\18\bin\psql.exe' -h 127.0.0.1 -U cms -d cms -c `
  "SELECT type, status, attempts, run_after FROM certificate_jobs WHERE type='renew' ORDER BY created_at DESC;"

# метрики
curl.exe -sS http://127.0.0.1:8080/metrics | Select-String cms_certificates_total
```

Логи: `job deferred` (перенос по окну), `renewal jobs enqueued` (планировщик),
`job failed, retry scheduled` (ретрай).

## 6.2. Импорт, отзыв и экспорт

Самоподписанный сертификат для проверки импорта:

```powershell
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes `
  -keyout .tmp/self.key -out .tmp/self.crt -days 30 `
  -subj "/CN=self.example.com" -addext "subjectAltName=DNS:self.example.com"

# UI: /certificates/import -> выбрать организацию/команду, .tmp/self.crt и .tmp/self.key
# API:
curl.exe -sS -X POST http://127.0.0.1:8080/api/v1/certificates/import `
  -H "Authorization: Bearer $env:CMS_TOKEN" `
  -F team_id=<team-uuid> -F cert=@.tmp/self.crt -F key=@.tmp/self.key
```

PFX/JKS из карточки (`/certificates/{id}`) или через API:

```powershell
curl.exe -sS -X POST http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/export `
  -H "Authorization: Bearer $env:CMS_TOKEN" -H 'Content-Type: application/json' `
  -d '{"format":"pfx","password":"secret123"}' -o .tmp/cert.pfx

# Проверка PFX (пароль спрашивается интерактивно; ключ и цепочка должны читаться)
openssl pkcs12 -in .tmp/cert.pfx -info -noout
openssl pkcs12 -in .tmp/cert.pfx -nodes -passin pass:secret123 | openssl x509 -noout -subject -dates

curl.exe -sS -X POST http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/export `
  -H "Authorization: Bearer $env:CMS_TOKEN" -H 'Content-Type: application/json' `
  -d '{"format":"jks","password":"secret123","alias":"cms"}' -o .tmp/cert.jks

# Проверка JKS (если установлен keytool из JDK)
keytool -list -v -keystore .tmp/cert.jks -storepass secret123 -alias cms
```

Отзыв ACME-сертификата:

```powershell
curl.exe -sS -X POST http://127.0.0.1:8080/api/v1/certificates/<cert-uuid>/revoke `
  -H "Authorization: Bearer $env:CMS_TOKEN" -H 'Content-Type: application/json' `
  -d '{"reason":"key compromise"}'
```

Проверить статус и аудит:

```sql
SELECT id, status, revoked_at, revoke_reason, source
FROM certificates WHERE id = '<cert-uuid>';

SELECT action, actor_type, actor_id, details, created_at
FROM audit_events
WHERE resource_id = '<cert-uuid>'
ORDER BY created_at DESC LIMIT 10;
```

Импортированный сертификат отзывается только локально (`revoked_at`), ACME для
него не вызывается. Повторный отзыв даёт `409 certificate_already_revoked`;
ошибка ACME не меняет статус и возвращает `502 acme_failed`.

## 6.3. Пробы, алерты и уведомления (задача 1.5)

Фоновые компоненты запускаются вместе с `cms serve`, если
`CMS_MONITORING_ENABLED=true` (по умолчанию): TLS-пробы раз в
`CMS_PROBE_INTERVAL` (1m) и мониторинг сроков раз в час (первый прогон сразу).

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `CMS_MONITORING_ENABLED` | `true` | включить пробы и мониторинг сроков |
| `CMS_PROBE_INTERVAL` | `1m` | период опроса due-проб |
| `CMS_PROBE_TIMEOUT` | `10s` | таймаут TLS-handshake |
| `CMS_PROBE_ALLOW_PRIVATE` | `false` | разрешить приватные/loopback адреса |
| `CMS_SMTP_ADDR` | — | SMTP host:port; пусто — канал отключён |
| `CMS_SMTP_USER` / `CMS_SMTP_PASSWORD` | — | SMTP-аутентификация (пусто — без auth) |
| `CMS_SMTP_FROM` | — | адрес отправителя |
| `CMS_SMTP_TLS_MODE` | `starttls` | `starttls`, `implicit` (465), `none` (только localhost) |
| `CMS_SMTP_INSECURE_SKIP_VERIFY` | `false` | не проверять TLS-сертификат SMTP; только для внутренних self-signed |
| `CMS_ALERTS_EMAIL_TO` | — | CSV получателей алертов; пусто — e-mail для алертов отключён |
| `CMS_PUBLIC_BASE_URL` | — | внешний адрес UI для ссылок приглашений |
| `CMS_ALERT_WEBHOOK_URL` | — | HTTPS JSON-webhook; пусто — отключён |
| `CMS_MAX_WEBHOOK_URL` | — | HTTPS JSON POST в MAX; пусто — отключён |
| `CMS_ALERT_THRESHOLDS` | `30,14,7,3,1` | пороги expiry в днях (строго по убыванию) |
| `CMS_MAX_RELOAD_DOWNTIME` | `10m` | порог алерта downtime |

Проверка каналов без внешних сервисов:

- SMTP: поднимите Mailpit (`docker compose up -d mailpit`) и укажите
  `CMS_SMTP_ADDR=127.0.0.1:1025`, `CMS_SMTP_FROM=cms@example.com`,
  `CMS_ALERTS_EMAIL_TO=ops@example.com`, `CMS_PUBLIC_BASE_URL=http://127.0.0.1:8080`;
  письма алертов и приглашений видны в UI Mailpit.
- Приглашения: создайте приглашение в `/members`. Письмо уйдёт в Mailpit, а
  ссылка `/invite/{token}` будет показана на странице как fallback; откройте её
  в приватном окне и войдите пользователем с тем же email.
- Глобальные настройки: откройте `/settings` под platform_admin (пункт
  «Настройки» в навигации). Секции SMTP, ADFS/OIDC и мессенджеров сохраняются
  в БД (DB > env); секреты показаны как «задан/не задан», пустое поле не
  перезаписывает сохранённое. Кнопки «Проверить…» используют сохранённые
  значения. SMTP/вебхуки применяются сразу, OIDC — после рестарта
  (`requires_restart`). API `GET/PUT /api/v1/settings` доступен с PAT
  platform_admin.
- Webhook/MAX: HTTPS-эндпоинт должен отвечать 2xx; при 5xx выполняются не
  более 3 попыток с задержкой 0.5s/1s. HTTP и URL с userinfo отклоняются при
  старте. Секреты и URL не логируются.

Проверить пробу вручную:

```powershell
# 1. Создать пробу через UI /probes или API (нужен admin scope)
curl.exe -sS -X POST http://127.0.0.1:8080/api/v1/probes `
  -H "Authorization: Bearer $env:CMS_TOKEN" -H 'Content-Type: application/json' `
  -d '{"host":"nginx.example.com","port":443,"servername":"nginx.example.com","interval_sec":60}'

# 2. Через минуту посмотреть статус, отпечаток, срок и downtime
$env:PGPASSWORD = 'cms'
& 'C:\Program Files\PostgreSQL\18\bin\psql.exe' -h 127.0.0.1 -U cms -d cms -c `
  "SELECT host, port, status, last_checked_at, last_not_after, last_downtime_seconds, left(last_error, 80) FROM probes ORDER BY id;"

# 3. Метрики
curl.exe -sS http://127.0.0.1:8080/metrics | Select-String 'cms_probe_|cms_cert_expiry_days|cms_alerts_open'
```

Для локального TLS-эндпоинта на `127.0.0.1` включите
`CMS_PROBE_ALLOW_PRIVATE=true`; по умолчанию приватные адреса запрещены, чтобы
проба не стала SSRF-инструментом.

Алерты и их закрытие:

```sql
-- открытые алерты
SELECT kind, severity, dedup_key, message, created_at
FROM alert_events WHERE status = 'open' ORDER BY created_at DESC;

-- приблизить срок: у сертификата not_after = now() + interval '10 days'
UPDATE certificates SET not_after = now() + interval '10 days' WHERE id = '<cert-uuid>';
-- после ближайшего прогона монитора появятся expiry:<id>:30 и expiry:<id>:14
```

Успешное продление (или импорт новой версии через сервис) закрывает
`expiry:<id>:*` и `renewal_failed:<id>`; повторный `Resolve` идемпотентен.
Ошибка канала уведомлений не отменяет алерт — в логе будет
`alert notification failed`, в метриках `cms_alert_notify_failures_total`.

## 6.4. Pull-раздача и агент (задача 1.6)

Локальный сценарий проверяет полный путь: deployment → бандл → файлы →
reload → отчёт → 304 при повторном запуске.

```powershell
# 1. Deployment: через UI /deployments или API (нужен admin scope)
curl.exe -sS -X POST http://127.0.0.1:8080/api/v1/deployments `
  -H "Authorization: Bearer $env:CMS_ADMIN_TOKEN" -H 'Content-Type: application/json' `
  -d '{"certificate_id":"<cert-uuid>","name":"local-nginx","format":"pem"}'

# 2. PAT со scope deploy:run — в UI /tokens (platform_admin или org_admin):
#    «Создать токен» → имя, команда (опционально), scope deploy:run, срок 90 дней.
#    Токен cms_... показывается один раз в модальном окне; скопируйте его.
#    Автоматизация: POST /api/v1/tokens с PAT со scope admin (см. README).
$env:AGENT_TOKEN = '<вставьте cms_... из модального окна /tokens>'

# 3. Собрать агент и подготовить конфиг внутри проекта (AGENTS.md §3.1)
$dep = '<dep-uuid>'
go build -o .tmp\cms-agent.exe ./cmd/cms-agent
New-Item -ItemType Directory -Force .tmp\agent-tls | Out-Null
$config = @'
{
  "server": "http://127.0.0.1:8080",
  "token": "cms_...",
  "deployment_id": "<dep-uuid>",
  "format": "pem",
  "cert_path": ".tmp/agent-tls/site.crt",
  "key_path": ".tmp/agent-tls/site.key",
  "chain_path": ".tmp/agent-tls/site-chain.pem",
  "pre_command": ["powershell", "-NoProfile", "-Command", "Write-Output pre-ok"],
  "reload_command": ["powershell", "-NoProfile", "-Command", "Write-Output reload-ok"],
  "interval": "30s",
  "state_path": ".tmp/agent-state.json"
}
'@
$config.Replace('cms_...', $env:AGENT_TOKEN).Replace('<dep-uuid>', $dep) |
  Set-Content -Encoding utf8 .tmp\agent.json

# 4. Один цикл: файлы записаны, команды выполнены, отчёт отправлен
.tmp\cms-agent.exe -config .tmp\agent.json
Get-Content .tmp\agent-tls\site.crt | Select-Object -First 1
Get-Content .tmp\agent-state.json

# 5. Повторный запуск: сервер отвечает 304, reload не выполняется
.tmp\cms-agent.exe -config .tmp\agent.json

# 6. Отчёт в БД и UI
psql -h 127.0.0.1 -U cms -d cms -c `
  "SELECT last_status, last_run_at, last_error FROM deployments WHERE id = '$dep';"
psql -h 127.0.0.1 -U cms -d cms -c `
  "SELECT status, fingerprint, message, finished_at FROM deployment_runs WHERE deployment_id = '$dep' ORDER BY finished_at DESC;"
```

Ожидаемо: первый запуск пишет `site.crt`, `site.key` (права `0600` на Linux) и
`site-chain.pem`, вызывает `pre_command` и `reload_command`, затем
`deployment_runs.status = success`. Второй запуск получает `304` и создаёт
новый отчёт `success`, но не трогает файлы и не вызывает reload. Если
`reload_command` вернул ошибку, агент восстанавливает предыдущие файлы и
отправляет `failed`.

Для проверки отката замените `reload_command` на заведомо падающую команду
(`powershell -Command exit 1`) и запустите цикл повторно с новым сертификатом.

`cms-agent -watch` запускается сразу и затем раз в `interval`; остановка —
Ctrl+C / SIGTERM. На Windows тот же бинарник ставят в Task Scheduler с
триггером «при старте» и `-watch`, а reload настраивают через `powershell`
или `netsh` (см. README, раздел «Pull-раздача и агент»).

## 6.5. ARI и локальный syslog-приёмник (задача 1.7)

### Проверка ARI на staging Let's Encrypt

ARI-клиент берёт `renewalInfo` из directory, заданного `CMS_ACME_DIRECTORY_URL`
(или `CMS_ACME_STAGING=true`). Для staging-сертификата directory должен быть
staging, иначе CA ответит 404 и CMS уйдёт в fallback.

```powershell
# 1. Запустить CMS со staging directory и воркером
$env:CMS_ACME_STAGING = 'true'
$env:CMS_WORKER_ENABLED = 'true'
go run ./cmd/cms

# 2. Выпустить staging-сертификат (домен должен быть закреплён за командой)
go run ./cmd/cms cert issue -org <org-uuid> -team <team-uuid> `
  -domains ari-test.example.com

# 3. Посмотреть окно, которое предложил CA
$env:PGPASSWORD = 'cms'
& 'C:\Program Files\PostgreSQL\18\bin\psql.exe' -h 127.0.0.1 -U cms -d cms -c `
  "SELECT primary_domain, ari_checked_at, ari_window_start, ari_window_end, next_renewal_at
   FROM certificates WHERE primary_domain = 'ari-test.example.com';"
```

Ожидаемо: `ari_checked_at` заполнен, `ari_window_start/end` — окно LE,
`next_renewal_at` внутри окна. Если у CA нет ARI, `ari_window_*` будут NULL,
`next_renewal_at` — `not_after - lifetime/3`, а в логе будет один
`warn` на прогон `ARI unavailable, using one-third lifetime fallback`.
Метрика: `curl.exe -sS http://127.0.0.1:8080/metrics | Select-String cms_ari_checks_total`.

Ограничение: ARI-клиент `LegoClient` использует directory из
`CMS_ACME_DIRECTORY_URL`, а не `issuer.config.directory_url`. Для staging
проверки переключайте глобальный env; для production-сертификатов с отдельным
issuer'ом при несовпадении CA вернёт 404 и сработает безопасный fallback.

### Локальный syslog-приёмник (UDP)

```powershell
# Терминал 1: слушаем UDP 5514 и печатаем сообщения
$udp = [System.Net.Sockets.UdpClient]::new(5514)
$udp.Client.ReceiveTimeout = 0
while ($true) {
  $remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
  $bytes = $udp.Receive([ref]$remote)
  [System.Text.Encoding]::UTF8.GetString($bytes)
}

# Терминал 2: CMS с включённым SIEM
$env:CMS_SIEM_ENABLED = 'true'
$env:CMS_SIEM_NETWORK = 'udp'
$env:CMS_SIEM_ADDR = '127.0.0.1:5514'
$env:CMS_SIEM_FACILITY = '16'
$env:CMS_SIEM_APPNAME = 'cms'
go run ./cmd/cms

# Терминал 3: выполнить любое аудируемое действие —
# например, войти в UI и создать организацию.
```

В терминале 1 появится строка вида
`<134>1 2026-... host cms <pid> organization.created - {"org_id":...}`.
PRI `<134>` = local0 (16) × 8 + info (6); для `details.severity=warning`
будет `<132>`, для `error` — `<131>`.

Если приёмник не запущен, CMS продолжает работать: события теряются, растёт
`cms_siem_dropped_total`, в логе — `SIEM reconnect failed` (для TCP) или
`SIEM UDP send failed` (для UDP). Для TCP можно проверить reconnect, остановив
и снова запустив приёмник.

## 6.6. Push-раздача: локальный webhook-приёмник (задача 3.3)

Для проверки webhook-цели нужен HTTPS-приёмник в allowlist. Локальный приёмник
на `httptest`-подобном сервере с самоподписанным сертификатом не подойдёт:
webhook-цель принимает только `https://`, а сертификат должен быть доверенным
для процесса CMS. Проще всего поднять приёмник за доверенным TLS — например,
через `caddy`/`openssl` и локальный домен, либо использовать тестовый стенд.

В тестах вместо сети используется `httptest.NewTLSServer` (см.
`internal/deploy/webhook_test.go`): проверяются HMAC-подпись, формат тела,
allowlist, отсутствие redirects и таймаут.

### Вариант A: приёмник на Go с доверенным сертификатом

Внутри проекта (AGENTS.md §3.1) создайте `.tmp/hook/main.go`:

```go
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
)

func main() {
	secret := []byte("hook-secret")
	http.HandleFunc("/cms", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, secret)
		mac.Write(body)
		expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-CMS-Signature") != expected {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		fmt.Printf("delivery: %d bytes, content-type=%s\n", len(body), r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusNoContent)
	})
	log.Fatal(http.ListenAndServeTLS("127.0.0.1:9443", ".tmp/hook/tls.crt", ".tmp/hook/tls.key", nil))
}
```

```powershell
# Сертификат для localhost (доверьте его в системе или используйте mkcert)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 `
  -keyout .tmp/hook/tls.key -out .tmp/hook/tls.crt `
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

go run .tmp/hook/main.go
```

### Вариант B: проверка через тесты

```powershell
go test ./internal/deploy/ -run Webhook -v
```

Покрыты: только `https`, пустой allowlist, хост не из allowlist, HMAC,
json/zip тело, 4xx/5xx без тела ответа в ошибке, отсутствие redirects,
таймаут.

### Настройка CMS

```powershell
$env:CMS_DEPLOY_ALLOWED_HOSTS = 'localhost, hooks.example.com, *.internal.example.com'
# Локальный приёмник слушает loopback: по умолчанию такие адреса запрещены (SSRF).
$env:CMS_DEPLOY_ALLOW_PRIVATE = 'true'
$env:CMS_MAINTENANCE_WINDOW = '02:00-04:00'
$env:CMS_MAINTENANCE_TZ = 'Asia/Yekaterinburg'
go run ./cmd/cms
```

Дальше — UI `/deployments`: тип цели `webhook`, URL
`https://localhost:9443/cms`, формат `json` (или `zip`), секрет — HMAC-ключ.
Кнопка «Запустить» ставит задачу `deploy`; ручной запуск окном не ограничен.
Если allowlist пуст, создание webhook-цели отклоняется.

Проверка результата:

```powershell
# история запусков и last_error — в карточке deployment
curl -sS http://127.0.0.1:8080/api/v1/deployments/<dep-uuid> `
  -H "Authorization: Bearer $env:CMS_TOKEN"

# метрика доставок
curl -sS http://127.0.0.1:8080/metrics | Select-String cms_deploy_total
```

## 6.7. Две реплики, лидеры и failover (задача 3.4)

Реплики API взаимозаменяемы (сессии и PAT — в PostgreSQL), поэтому достаточно
второго процесса на другом порту. Лидеры (`cms:scheduler`, `cms:probes`,
`cms:alerts`) выбираются через advisory lock, воркер очереди работает на обеих
репликах. Подробности — `docs/adr/0006-ha.md`.

### Запуск двух экземпляров

```powershell
# терминал 1
$env:CMS_HTTP_ADDR = '127.0.0.1:8080'
$env:CMS_INSTANCE_ID = 'cms-a'
go run ./cmd/cms

# терминал 2 (та же БД и тот же KEK)
$env:CMS_HTTP_ADDR = '127.0.0.1:8081'
$env:CMS_INSTANCE_ID = 'cms-b'
go run ./cmd/cms
```

В логах обеих реплик есть `instance_id`. Лидеры распределяются между ними:

```
cms-a {"msg":"leader acquired","instance_id":"cms-a","name":"cms:scheduler"}
cms-b {"msg":"leader election started","instance_id":"cms-b","name":"cms:scheduler"}
```

Проверка метрик (по одной серии на реплику):

```powershell
curl -sS http://127.0.0.1:8080/metrics | Select-String 'cms_leader|cms_instance_info'
curl -sS http://127.0.0.1:8081/metrics | Select-String 'cms_leader|cms_instance_info'
# cms_leader{name="cms:scheduler"} 1 — только у лидера, у второй реплики 0
```

### Failover

1. Найдите лидера: `cms_leader{name="cms:scheduler"} 1` на одном из портов.
2. Остановите его (Ctrl+C в терминале) — в логе второй реплики появится
   `leader acquired` в течение 5–15 секунд.
3. `/readyz` второй реплики продолжает отвечать 200 — лидерство для
   готовности не требуется:

   ```powershell
   curl -sS -o NUL -w "%{http_code}`n" http://127.0.0.1:8081/readyz
   ```

4. Задачи, захваченные убитым процессом, вернутся в очередь: при штатной
   остановке — сразу (`job returned to queue on shutdown`), после `kill -9` /
   падения — через 30 минут stale recovery (`job requeued`, метрика
   `cms_jobs_requeued_total{reason="stale"}`). Для ускоренной проверки
   уменьшите `locked_at` вручную:

   ```sql
   UPDATE certificate_jobs
   SET locked_at = now() - interval '31 minutes'
   WHERE status = 'running';
   ```

### Проверка «задача выполняется один раз»

```powershell
$env:CMS_TEST_DB_DSN = 'postgres://cms:cms@127.0.0.1:5432/cms?sslmode=disable'
go test ./internal/jobs/ -run 'TestTwoInstancesRunJobOnce|TestRequeueStaleJobs' -v
go test ./internal/leader/ -v
go test ./internal/certificates/ -run TestSchedulerOnlyOnLeader -v
go test ./internal/httpapi/ -run TestReplicasReadyWithoutLeader -v
```

### Docker Compose: две реплики за nginx

```bash
make dev-kek
docker compose -f deploy/compose-ha.yaml up -d --build
curl -s http://127.0.0.1:8080/readyz          # LB → любая реплика
docker compose -f deploy/compose-ha.yaml logs cms-a cms-b | grep 'leader'
docker compose -f deploy/compose-ha.yaml stop cms-b   # лидер переизберётся
docker compose -f deploy/compose-ha.yaml down
```

## 7. Особенности окружения Windows

- Если Go не может писать в `%LOCALAPPDATA%\go-build`, задайте кэши в рабочую папку:

  ```powershell
  $env:GOCACHE = "$PWD\.cache\go-build"
  $env:GOMODCACHE = "$PWD\.cache\go-mod"
  $env:GOTMPDIR = "$PWD\.tmp"
  $env:GOBIN = "$PWD\.tools\bin"
  ```

  Эти пути задаются и в `Makefile` по умолчанию; все кэши и временные файлы
  должны оставаться внутри проекта (AGENTS.md §3.1).

- В этом окружении `GOSUMDB` может быть недоступен; для локальных `go install`
  допускается `GOSUMDB=off`. В CI проверка модулей остаётся включённой.
- `go test -race` требует cgo и C-компилятора (MinGW/gcc). На Windows без gcc
  используйте `go test ./...`; в CI (ubuntu) `-race` работает.

## 8. Результаты проверки

| Проверка | Результат |
|---|---|
| `go build ./...` | успешно |
| `go test ./...` | успешно |
| `go vet ./...` | успешно |
| `gofmt -l cmd internal migrations` | пусто |
| `cms migrate status` | версия 10 применена |
| миграция `00010` up/down/up | `deployment_runs` и `deployments.format` создаются и откатываются |
| `cms-agent -config` | бандл записан, reload вызван, `success` в `deployment_runs` |
| повторный `cms-agent -config` | `304`, файлы и reload не тронуты |
| `cms admin create` | создан `admin@example.com` (platform admin) |
| `cms dns-account create` | учётная запись создана, секрет в БД зашифрован |
| `cms domain create -account` | домен создан и привязан к учётной записи |
| `cms issuer init -staging` | issuer `letsencrypt` и staging ACME-аккаунт созданы; повторный запуск идемпотентен |
| `cms cert issue` без учётной записи reg.ru | exit 1 с `dns_account_missing`, запись не создана |
| `cms gen-kek` | 32 байта, повторный запуск без `-force` не меняет файл |
| `/healthz`, `/readyz` | 200 |
| `/login`, вход, организации, команды, RU/EN, выход | 200/303 по сценарию |
| smoke (`smoke.sh` / `smoke.ps1`) | healthz/readyz/openapi/metrics 200, без токена 401 |
| запуск с неверным DSN | exit 1 с ошибкой подключения |
| `/probes` (список, создание, удаление) | 200/303; проба сохраняется, статус обновляется раннером |
| `/alerts` (фильтры, Resolve) | 200/303; повторный Resolve идемпотентен |
| `cms migrate up` (00009) | alert_events и probes.certificate_id созданы; down/up обратимы |
