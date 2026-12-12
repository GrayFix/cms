# Этап 1 — сертификаты и эксплуатация

Цель этапа: перейти от административного каркаса к управлению сертификатами
(ACME, импорт, раздача, мониторинг). Первая задача этапа — UI-каркас, на котором
дальше будут появляться экраны сертификатов.

## Порядок и статус

| Задача | Статус | Примечание |
|---|---|---|
| 1.0a | выполнено | миграция, пароли, сессии, CLI, `/login`, layout, i18n |
| 1.0b | выполнено | организации/команды, аудит, тесты страниц |
| 1.1a | выполнено | миграция `00004`, keystore, sqlc-запросы и репозиторий |
| 1.1b | выполнено | ACME-клиент lego v5, DNS-01 reg.ru, `cms issuer init` |
| 1.1c | выполнено | сервис выпуска, `cms cert issue`, тесты |
| 1.2a | выполнено | миграция `00005`, очередь `certificate_jobs`, воркер, тесты |
| 1.2b | выполнено | `Request/ProcessIssue/ProcessRenew`, API сертификатов и jobs, идемпотентность, download, обработчики воркера |
| 1.2c | выполнено | окно обслуживания, планировщик автопродления, UI сертификатов, метрика `cms_certificates_total` |
| 1.4 | выполнено | импорт PEM/PFX, отзыв ACME/локальный, экспорт PEM/PFX/JKS, UI |
| 1.4.1 | выполнено | API/UI issuer'ов, типы LE/custom/step-ca, select issuer в выпуске |
| 1.5 | выполнено | миграция `00009`, TLS-пробы, алерты, уведомления, мониторинг сроков, метрики, API/UI |
| 1.6 | выполнено | миграция `00010`, pull-раздача, API, `cms-agent`, UI, аудит |
| 1.7 | выполнено | ARI (RFC 9773), окно CA, миграция `00011`, SIEM syslog JSON |

Задача 1.6 разделена на 1.6a–1.6c: миграция и API, агент, UI/документация.
Все части реализованы и проверены.

Задача 1.5 разделена на 1.5a–1.5c: полный объём (миграция, пробы, алерты,
уведомления, мониторинг, API/UI, тесты) превышает лимит 400 строк из
`AGENTS.md`. Все три части реализованы и проверены.

Задача 1.2 разделена на 1.2a–1.2c: полный объём (очередь, API, автопродление,
UI, тесты) заметно превышает лимит 400 строк из `AGENTS.md`. Все три части
1.2 реализованы и проверены.

Задача 1.0 разделена на два логических PR, потому что полный дифф превышает
лимит 400 строк из `AGENTS.md`. Задача 1.1 разделена на 1.1a–1.1c по той же
причине; код реализован одним изменением и может быть разрезан на три PR.

## 1.0. UI-каркас

**Требование:** первый интерфейс администратора (см. `docs/tasks/prompt-1.0.md`).

**Цель:** дать платформенному администратору вход по локальному паролю и
управление организациями/командами без внешних зависимостей и отдельных
frontend-инструментов.

**Входит:**

- миграция `00003` — `users.password_hash`, `users.is_platform_admin`, `sessions`;
- argon2id-хеширование паролей и серверные сессии с CSRF;
- `cms admin create` (пароль из stdin или флага);
- server-rendered UI на `html/template` + `embed`, собственный CSS;
- RU/EN i18n без внешних библиотек;
- cookie `cms_session` (`HttpOnly`, `SameSite=Lax`, `Secure` из конфига);
- маршруты `/login`, `/logout`, `/`, `/organizations`, команды, `/lang/{ru|en}`,
  `/static/*`; аудит входа, выхода, создания организации и команды;
- env `CMS_UI_ENABLED`, `CMS_COOKIE_SECURE`, `CMS_SESSION_TTL`.

**Не входит:** RBAC, OIDC, управление PAT и сертификатами через UI, HTMX и
клиентский JavaScript.

**Критерии приёмки:**

- [x] Администратор создаётся CLI и входит через `/login`.
- [x] Неверный пароль — 200 с ошибкой и без cookie; успешный — 303 и cookie.
- [x] GET без сессии — 302 на `/login?next=...`; POST без CSRF — 403.
- [x] Не-platform-admin получает 403.
- [x] Организация и команда создаются формами (PRG, 303) и попадают в аудит.
- [x] Невалидный slug — 400 с текстом ошибки.
- [x] RU/EN переключаются и сохраняются в cookie.
- [x] `go build/test/vet`, `gofmt` и миграция на PostgreSQL — зелёные.

**Статус:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18: миграция 00003,
`cms admin create`, вход, дашборд, создание `Acme Demo`/`Platform Team`,
переключение на EN и выход; `go test ./...` зелёный. `test-race` на Windows без
gcc не запускался.

## 1.1. Ядро выпуска Let's Encrypt

**Требование:** F1, F5, N5, N14 (выпуск wildcard/apex через DNS-01 reg.ru,
шифрованное хранение ключей, аудит, идемпотентность).

**Цель:** выпускать сертификаты из CLI через ACME и хранить приватные ключи
только в зашифрованном виде.

**Входит:**

- миграция `00004`: `acme_accounts.kek_id`, `certificates.last_error`,
  `renewal_attempts`, `next_renewal_at` и индекс продления;
- `internal/keystore`: AES-256-GCM DEK/KEK, `kek_id`, отдельный путь для ключа
  ACME-аккаунта;
- `internal/acme`: интерфейс `Client`, реализация на lego v5, DNS-01 reg.ru,
  нормализация доменов (lowercase/Punycode/apex для wildcard), маппинг ошибок,
  регистрация аккаунта ECDSA P-256;
- `internal/certificates`: нормализация, проверка домена/команды, advisory lock,
  выпуск, разбор x509, транзакционная запись ключа/сертификата/версии/аудита;
- `cms issuer init` и `cms cert issue`, диспетчер `main.go`;
- конфигурация ACME/reg.ru, документация и тесты (keystore, ACME, сервис,
  PostgreSQL-интеграция).

**Не входит (1.2):** `POST /certificates`, асинхронная очередь River,
автопродление по `next_renewal_at`, UI-страницы сертификатов, отзыв.

**Критерии приёмки:**

- [x] `go build ./...`, `go test ./...`, `go vet ./...`, `gofmt -l cmd internal migrations` — зелёные.
- [x] Миграция `00004` применяется и откатывается; `schema/schema.sql` и sqlc синхронизированы.
- [x] Roundtrip шифрования, повреждённый шифротекст, неверный KEK/`kek_id`, длина KEK.
- [x] `*.example.com` нормализуется вместе с apex; второй уровень не покрывается.
- [x] Незакреплённый домен → `domain.ErrForbidden`; занятый advisory lock → `issue_in_progress`.
- [x] Успешный выпуск создаёт `private_keys`, `certificates`, `certificate_versions` и `certificate.issued`.
- [x] Повторный выпуск создаёт новую версию, `is_current` остаётся ровно у одной.
- [x] Ошибка ACME не создаёт запись сертификата.

**Статус:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18.7: миграция 00004,
`go test ./...` (включая интеграционные тесты с `CMS_TEST_DB_DSN`) и
`cms issuer init`/`cms cert issue` на фейковом ACME-клиенте. Реальный выпуск
требует reg.ru API-креды и закреплённый домен; для CI используется фейковый
`acme.Client`.

## 1.2. Асинхронный выпуск, очередь и автопродление

**Требование:** F1.5–F1.8, F2.6, F2.8, F5.1, F5.3, F5.7, N14, N16.

**Цель:** выпуск и продление через API выполняются фоновым воркером; заявки
идемпотентны, продление автоматическое в окне обслуживания, сертификаты
доступны в API и UI, ключ можно скачать только с отдельным scope.

**1.2a — очередь и воркер (выполнено):**

- миграция `00005`: `certificate_jobs` (частичный индекс захвата, уникальность
  активной задачи на `(certificate_id, type)`, триггер `updated_at`) и
  `idempotency_keys`;
- `schema/schema.sql` синхронизирован; слой `internal/store` (запросы
  `jobs.sql`) добавлен вручную в формате sqlc v1.31.1 — бинарник `sqlc` в
  окружении недоступен, перегенерация выполняется на CI/разработчике;
- `internal/jobs`: `Runner`, `Register`, `Run`, claim через
  `FOR UPDATE SKIP LOCKED`, backoff 1/5/15/60 минут, `failed` после
  `max_attempts`, graceful shutdown с возвратом задачи в `queued`, singleton
  через `pg_try_advisory_lock`;
- конфиг `CMS_WORKER_ENABLED` (true) и `CMS_WORKER_CONCURRENCY` (2), запуск
  воркера в `cms serve`, метрики `cms_jobs_total` и
  `cms_jobs_duration_seconds`;
- тесты `internal/jobs/runner_test.go` на реальном PostgreSQL.

**1.2b — API (выполнено):**

- `certificates.Request`/`ProcessIssue`/`ProcessRenew` с общим кодом выпуска и
  идемпотентностью по `Idempotency-Key` (таблица `idempotency_keys`, таблица
  `certificate_jobs`, частичный уникальный индекс активной задачи);
- `POST/GET /api/v1/certificates`, `GET /certificates/{id}`,
  `POST /certificates/{id}/renew`, `GET /certificates/{id}/download`
  (zip: cert/chain/key, `no-store`, аудит `certificate.downloaded`),
  `GET /api/v1/jobs/{id}`;
- фильтры списка `team_id`/`status`/`domain`, cursor `(created_at, id)`;
- scope-проверки `cert:read`, `cert:issue`, `cert:download`; ошибки RFC 9457
  с кодами `idempotency_key_required`, `idempotency_conflict`,
  `certificate_not_found`, `issue_in_progress`;
- аудит `certificate.requested` (в транзакции заявки) и `certificate.issued`/
  `certificate.renewed` (при записи версии);
- регистрация обработчиков `issue`/`renew` в воркере (`RegisterJobHandlers`);
- `api/openapi.yaml` (Job: `certificate_id`, `attempts`, `max_attempts`,
  `run_after`; download — zip) и README с curl-примерами;
- тесты `internal/httpapi/certificates_test.go` (стабы) и интеграционный
  `internal/certificates/flow_test.go` (pending → обработчик воркера → active →
  renew с фейковым ACME и реальным PostgreSQL).

**1.2c — автопродление, окно и UI (выполнено):**

- `internal/schedule`: `Window`, `ParseWindow(raw, tz)`, `Contains`, `NextStart`
  (переход через полночь, разные TZ, границы окна);
- планировщик раз в час: кандидаты `next_renewal_at <= now + jitter` без
  активной renew-задачи; jitter ±10% от 30 суток, детерминированный от id;
  `run_after = max(now, NextStart(now))`;
- воркер перед плановым renew проверяет окно и возвращает `jobs.Deferral`:
  `run_after` переносится на следующий старт, попытка не расходуется; ручное
  продление (`manual: true` в payload) окном не ограничено;
- UI: `/certificates`, `/certificates/new`, карточка `/certificates/{id}`,
  renew и download, пункт навигации, формы с ошибками на странице;
- метрика `cms_certificates_total{status}` обновляется планировщиком;
- тесты `schedule/window_test.go`, `certificates/scheduler_test.go`,
  `jobs` (deferral), `web/certificates_test.go`.

**Критерии приёмки 1.2c:**

- [x] `ParseWindow`/`Contains`/`NextStart`: границы 02:00–04:00, полночь,
  разные таймзоны.
- [x] Планировщик ставит renew только для due-сертификатов без активной задачи,
  jitter детерминирован, `run_after` — ближайший старт окна.
- [x] Вне окна renew-задача переносится без расхода попытки; ручное продление
  не ограничено.
- [x] UI-страницы сертификатов доступны платформенному администратору, форма
  создаёт заявку и редиректит на карточку, ошибки рендерятся.
- [x] Download из UI отдаёт zip с `no-store` и пишет аудит.
- [x] `cms_certificates_total{status}` появляется в `/metrics`.
- [x] `go build/vet/test`, `gofmt` — зелёные.

**Критерии приёмки 1.2a:**

- [x] `go build ./...`, `go test ./...`, `go vet ./...`, `gofmt -l` — зелёные.
- [x] Миграция `00005` применяется на PostgreSQL 18; `schema.sql` синхронизирован.
- [x] Успешная задача → `succeeded`; ошибка → `queued` с backoff; после
  `max_attempts` → `failed` с `last_error`.
- [x] `FOR UPDATE SKIP LOCKED` не отдаёт заблокированную задачу второму воркеру.
- [x] Отмена контекста возвращает задачу в `queued` и не тратит попытку.
- [x] Воркер стартует в `serve` и управляется `CMS_WORKER_*`.

**Критерии приёмки 1.2b:**

- [x] `POST /certificates` → 202 `{certificate_id, job_id}`; без
  `Idempotency-Key` → 400 `idempotency_key_required`.
- [x] Тот же ключ и хеш → те же идентификаторы; другой хеш → 409
  `idempotency_conflict`.
- [x] 401 без токена, 403 без scope, 404 на чужую команду/сертификат.
- [x] Список фильтруется по `team_id`, `status`, `domain`; cursor работает.
- [x] Download отдаёт zip из 3 файлов с `Cache-Control: no-store` и пишет
  `certificate.downloaded`.
- [x] pending → обработчик воркера → active: версия, `next_renewal_at`, ключ
  расшифровывается, аудит `certificate.issued`; renew создаёт вторую версию и
  `certificate.renewed`.

**Статус 1.2a:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18.7:
миграция 00005, `go test ./...` (включая `internal/jobs` с
`CMS_TEST_DB_DSN`), запуск `cms serve` с воркером.

**Статус 1.2b:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18.7:
`go build/vet/test ./...` зелёные (включая `httpapi/certificates` на стабах и
`certificates/flow_test.go` с `CMS_TEST_DB_DSN`), ручной сценарий через
`cms serve` + curl: заявка → воркер → active → download zip с расшифровкой
ключа. Реальный ACME требует reg.ru; в тестах — фейковый `acme.Client`.

**Статус 1.2c:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18.7:
`go build/vet/test ./...` зелёные (schedule, scheduler, jobs deferral, web),
ручной сценарий на `cms serve`: UI-страницы списка/формы/карточки, создание
заявки, планировщик поставил renew с `run_after` на старт окна, воркер перенёс
внеоконную задачу без расхода попытки, download из UI отдал zip и записал аудит.

## 1.3.1. Учётные записи и типы DNS-провайдеров

**Требование:** F1.13.

**Цель:** DNS-провайдеры — first-class типы; учётные данные хранятся в БД как
«учётные записи», переиспользуются доменами и фиксируются в сертификате; UI
создаёт домен с выбором учётной записи из списка.

**1.3.1a — миграция 00007 и переименование (выполнено):**

- `dns_credentials` → `dns_accounts`, `provider` → `provider_type`,
  `domains.credential_id` → `account_id`,
  `certificates.dns_credential_id` → `dns_account_id`; переименованы индексы и
  триггер, данные сохраняются (RENAME, не пересоздание);
- `schema/schema.sql`, sqlc-запросы (`CreateDNSAccount`, `ListDNSAccounts`,
  `GetDNSAccount`, `UpdateDNSAccount`, `DeleteDNSAccount`,
  `SetDefaultDNSAccount`, `GetDefaultDNSAccount`) и сгенерированный слой
  обновлены;
- `internal/dnscreds` → `internal/dnsaccounts`, `Credential` → `Account`,
  `Resolved.Provider` → `ProviderType`; репозиторий `DNSAccountRepository`;
  ошибки `dns_account_missing`, `dns_account_conflict`,
  `dns_account_not_found`;
- CLI: `cms dns-account create|list|delete` (старый `dns-cred` — alias с
  предупреждением), `cms domain create|set-account`.

**1.3.1b — dnsprovider и ACME (выполнено):**

- `internal/dnsprovider`: `Provider`/`Field`/`Registry`; reg.ru вынесен из
  `internal/acme`, поля `username`/`secret`, неизвестный тип →
  `dns_provider_unknown`; новый провайдер добавляется файлом и регистрацией;
- ACME `ObtainRequest.DNSProvider challenge.Provider`; `LegoClient.Obtain`
  использует переданный провайдер, legacy-ветка собирает reg.ru через registry
  из `CMS_REGRU_*`; `dns_account_missing` без учётной записи/legacy;
- certificates: `DNSAccountID` в hash/сохранении/продлении; `processCertificate`
  берёт зафиксированную учётную запись, для старых записей — резолв по SAN.

**1.3.1c — API, UI, тесты (выполнено):**

- API: `GET /api/v1/dns-providers`, `GET/POST /api/v1/dns-accounts`,
  `GET/PUT/DELETE /api/v1/dns-accounts/{id}`,
  `POST /api/v1/dns-accounts/{id}/default` (admin); `GET /api/v1/domains`
  (`cert:read`), `POST /api/v1/domains`, `PATCH /api/v1/domains/{id}` (admin);
  ответы без секретов; аудит `dns_account.created/updated/deleted`,
  `domain.created`, `domain.account_assigned`;
- UI: `/dns-accounts` (заголовок «Учётные записи», выбор типа провайдера),
  `/domains` — создание домена с командой и `<select name="account_id">` с
  `optgroup` по `provider.Title()`, привязка учётной записи к существующему
  домену; в форме выпуска — `<select name="dns_account_id">` (optgroup по
  провайдеру), выбранный DNS-провайдер и предупреждение о конфликте SAN;
- тесты `dnsprovider`, `dnsaccounts`, `acme`, `certificates`, `httpapi`, `web`,
  миграция 00007 up/down/up с существующей учётной записью;
- OpenAPI, README, dev-setup обновлены.

**Статус 1.3.1:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18.7:
`go build ./...`, `go test ./...` (включая интеграционные с `CMS_TEST_DB_DSN`),
`go vet ./...`, `gofmt -l .`; миграция 00007 применена, down/up с данными
проверены: учётная запись сохраняется при переименовании таблицы/колонок.

## 1.4. Импорт, отзыв и экспорт сертификатов

**Требование:** F1.12, F2.5, F4, F5.2.

**Цель:** принимать готовые сертификаты (PEM или PFX), отзывать ACME и
импортированные сертификаты и отдавать материалы в PEM/PFX/JKS.

**1.4a — миграция и импорт (выполнено):**

- миграция `00008`: `certificates.revoked_at`, `revoke_reason`, частичный
  индекс `certificates_revoked_idx`; `schema/schema.sql` и sqlc синхронизированы
  (`GetActiveCertificateByFingerprint`, `CreateImportedCertificate`,
  `UpdateCertificateRevoked`, фильтр `source`);
- `certificates.Import`: определение PEM/PFX по содержимому, `pkcs12.DecodeChain`,
  PKCS#8/PKCS#1/EC-ключи, проверка соответствия ключа и сертификата, срока
  `not_after > now`, непустых SAN/CN, классификация self-signed/EV/OV/DV по
  policy OID, шифрование ключа DEK/KEK, транзакционная запись
  `private_keys` + `certificates(source=import)` + `certificate_versions` +
  аудит `certificate.imported`, дубликат fingerprint → 409
  `certificate_exists`;
- API `POST /api/v1/certificates/import` (multipart ≤ 5 MiB, scope `cert:issue`,
  `org_id` из principal) и UI `/certificates/import`.

**1.4b — отзыв (выполнено):**

- `acme.Revoker`/`RevokeRequest`, `LegoClient.Revoke`; ошибки: already revoked →
  идемпотентный успех, rate limit → `acme_rate_limited`, иначе `acme_failed`;
- `certificates.Revoke`/`RevokeWithActor`: ACME-сертификат отзывается с
  issuer/account, импортированный (или без `issuer_id`) — только локальная
  отметка; успех пишет `status=revoked`, `revoked_at`, `revoke_reason` и аудит
  `certificate.revoked`; ошибка ACME статус не меняет; повторный отзыв → 409
  `certificate_already_revoked`;
- API `POST /api/v1/certificates/{id}/revoke` (scope `cert:issue`, 404/409/502),
  UI-кнопка с причиной и подтверждением; продление отозванных и импортированных
  запрещено.

**1.4c — экспорт и UI (выполнено):**

- `certificates.Export`: PEM-zip, PFX (`pkcs12.Modern.Encode`), JKS
  (`keystore-go/v4`, alias `cms`), пароль PFX/JKS ≥ 8 символов, `no-store`,
  аудит `certificate.downloaded` с `format`;
- API `POST /api/v1/certificates/{id}/export` (scope `cert:download`);
  `GET /download` сохранён для PEM;
- UI: форма импорта, бейдж `imported`, отзыв только локальный для импортированных,
  select формата и пароль/alias, фильтры списка по `source` и `status`,
  навигация «Импорт»;
- OpenAPI, README, dev-setup; тесты `import_test.go`, `revoke_test.go`,
  `export_test.go`, API/UI-тесты.

**Критерии приёмки:**

- [x] Импорт self-signed/DV/OV/EV и PFX; несоответствие ключа → 400
  `invalid_certificate`; истёкший → `certificate_expired`; дубликат → 409
  `certificate_exists`.
- [x] Ключ в БД зашифрован, `source=import`, `issuer_id=NULL`, версия current,
  `next_renewal_at = not_after - lifetime/3`.
- [x] ACME-сертификат → `Revoke` вызван, статус revoked; импортированный — ACME
  не вызван; повторный отзыв → 409; ошибка ACME статус не меняет.
- [x] PFX декодируется `pkcs12.DecodeChain`, JKS читается `keystore-go`,
  PEM-zip содержит 3 файла.
- [x] Импорт/отзыв/экспорт доступны в API и UI, ответы с ключом — `no-store`,
  403/404 проверены.
- [x] `go build/vet/test`, `gofmt` — зелёные; миграция 00008 применяется.

**Статус 1.4:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18.7:
`go build ./...`, `go test ./...`, `go vet ./...`, `gofmt -l .`; миграция
00008 up/down/up. Интеграционный тест `TestImportRevokeIntegration`: импорт
self-signed в БД, шифрование ключа, дубликат fingerprint, исключение импорта из
автопродления, экспорт PFX с `DecodeChain`, локальный отзыв и аудит. PFX/JKS
дополнительно проверяются unit-тестами; реальный ACME-отзыв требует issuer и
сетевого ACME (в тестах — фейковый `acme.Revoker`).

## 1.4.1. Issuer'ы через UI/API и выбор issuer'а

**Требование:** F1.4, F1.9, F7.2.

**Цель:** создавать issuer'ы (Let's Encrypt, staging, custom ACME, step-ca) из
UI/API и выбирать issuer в форме выпуска из списка организации, а не вводить
текстом.

**1.4.1a — InitIssuer и API (выполнено):**

- `InitIssuerRequest.Type`: `letsencrypt`, `letsencrypt_staging`, `custom_acme`,
  `stepca`; пустой тип означает `letsencrypt`, `Staging` оставлен legacy-флагом;
- для custom/step-ca обязателен `directory_url` (https, без userinfo,
  localhost и приватных IP), опциональный allowlist
  `CMS_ACME_ALLOWED_DIRECTORY_HOSTS`; для LE пользовательский URL игнорируется,
  staging URL переключает тип на `letsencrypt_staging`;
- валидация имени `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$` и e-mail; idempotency по
  `(name)`: тот же тип/URL возвращает существующий issuer, другое сочетание —
  `409 issuer_conflict`; ACME-аккаунт не дублируется;
- аудит `issuer.created` (org, name, type, directory_url; без ключей);
- API `GET/POST /api/v1/issuers`, `GET /api/v1/issuers/{id}` (scope `admin`),
  DTO без `account_key_enc`, `kek_id`, `registration_url`; platform_admin может
  передать `org_id`; ошибки 400/403/404/409/502;
- CLI `cms issuer init` получил `-type` и `-directory-url`, старые флаги
  сохранены.

**1.4.1b — UI и форма выпуска (выполнено):**

- `/issuers`: список по организациям (name, type, directory URL, created) и
  форма создания (организация, name, type, email, directory URL для custom/step-ca);
  PRG на `/issuers`, ошибки рендерятся, секреты не показываются;
- навигация «Issuer'ы»; в форме `/certificates/new` текстовый input заменён на
  `<select name="issuer">` из `ListIssuerInfos(orgID)`; при смене организации
  список перезагружается, при пустом списке показывается ссылка на создание,
  submit заблокирован;
- js `static/app.js` показывает/скрывает directory URL и обновляет issuer'ы при
  смене организации.

**Критерии приёмки:**

- [x] LE prod/staging, custom_acme и stepca создаются; небезопасный URL → 400.
- [x] Повторный init идемпотентен; другой тип/URL с тем же именем → 409.
- [x] ACME-аккаунт зашифрован, ключи не возвращаются в API/UI.
- [x] API list/create/get, 403 без scope, 404 чужой/несуществующий issuer.
- [x] UI `/issuers` и `<select name="issuer">` в форме выпуска.
- [x] `go build/vet/test`, `gofmt` — зелёные; интеграционный тест с
  `CMS_TEST_DB_DSN`.

**Статус 1.4.1:** выполнено. Проверено на Go 1.27.4 / PostgreSQL 18.7:
`go build ./...`, `go test ./...`, `go vet ./...`, `gofmt -l .`; интеграционный
`TestInitIssuerIntegration` создаёт custom issuer, проверяет config,
зашифрованный ACME-аккаунт, идемпотентность и аудит. Новых миграций нет.




## 1.5. Мониторинг, пробы и алерты

**Требование:** F3, F5, N6, N14–N16.

**Цель:** проверять фактические TLS-эндпоинты, отслеживать сроки сертификатов
и неудачные продления, открывать дедуплицированные алерты и отправлять их в
e-mail/webhook/MAX, показывать состояние в API, UI и Prometheus.

**1.5a — миграция, пробы, API/UI (выполнено):**

- миграция `00009`: `probes.certificate_id`, `probes.last_error`,
  `probes.last_downtime_seconds`, индексы due/certificate, таблица
  `alert_events` с частичным уникальным индексом открытых алертов;
  `schema/schema.sql` и sqlc синхронизированы;
- `internal/probe`: `TLSProber` (`tls.Client` + `HandshakeContext`,
  `InsecureSkipVerify` для чтения сертификата, отдельный `x509.Verify` с
  системными корнями, SHA-256 отпечаток, классификация ошибок
  connect/tls/timeout, SSRF-защита приватных адресов);
- `probe.Runner`: due-пробы `last_checked_at IS NULL OR last_checked_at +
  interval_sec <= now()`, захват `FOR UPDATE SKIP LOCKED`, конкурентность 4,
  статусы `ok/expiring/mismatch/error`, накопление downtime от предыдущей
  проверки, graceful shutdown;
- `probe.Service`: CRUD с валидацией host/port/interval/servername и проверкой
  организации сертификата;
- API `GET/POST /api/v1/probes`, `GET/DELETE /api/v1/probes/{id}`;
  UI `/probes` (список, форма, удаление), навигация;
- OpenAPI обновлён.

**1.5b — алерты, уведомления, сроки и продления (выполнено):**

- `internal/notify`: SMTP (`net/smtp`), HTTPS webhook и MAX (JSON POST,
  3 попытки, экспоненциальный backoff), `Multi`; пустой адрес/URL отключает
  канал, секреты и URL не логируются;
- `internal/alerts`: `Open` с `ON CONFLICT ... DO NOTHING`, уведомление только
  при вставке, `Resolve`/`ResolvePrefix`, `OpenForOrg`, метрики открытых
  алертов; ошибка notifier не отменяет алерт;
- `internal/monitor`: пороги `CMS_ALERT_THRESHOLDS`, статусы
  `active/expiring/expired`, `cms_cert_expiry_days`, `window_missed` для
  `run_after` вне окна 02:00–04:00;
- `certificates.Service`: `AlertSink` — при успешном выпуске/продлении
  закрываются `expiry:<id>:*` и `renewal_failed:<id>`; воркер после
  исчерпания попыток открывает `renewal_failed`;
- метрики `cms_renewal_failures_total`, `cms_alerts_open`,
  `cms_alert_notify_failures_total`;
- API `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/resolve`.

**1.5c — метрики, дашборд, тесты, документация (выполнено):**

- метрики `cms_probe_failures_total{reason}`,
  `cms_probe_downtime_seconds{probe}`, `cms_cert_expiry_days{org,domain}`;
- UI `/alerts` (фильтры, Resolve), дашборд с карточками и списками;
- unit-тесты: TLS-проба/отпечаток/mismatch/ошибка/таймаут/downtime,
  дедупликация и resolve алертов, ошибка notifier, webhook retry/timeout,
  пороги 30/14/7/3/1 и expired, `window_missed`, метрики, API CRUD проб и
  алертов, UI-страницы;
- интеграционные тесты миграции `00009` up/down (`CMS_TEST_DB_DSN`,
  `CMS_TEST_MIGRATE_DSN`).

**Критерии приёмки:**

- [x] Проба читает сертификат и отпечаток, пишет статус, срок и downtime.
- [x] Алерты дедуплицируются, закрываются повторно безопасно, уведомления
  уходят только при открытии.
- [x] Пороги expiry и `renewal_failed` работают, успешное продление закрывает
  алерты.
- [x] API/UI показывают пробы и алерты; дашборд содержит счётчики и списки.
- [x] Метрики появляются после вызовов; метки org/domain — из БД.
- [x] `go build ./...`, `go test ./...`, `go vet ./...`, `gofmt -l .` —
  зелёные; миграция `00009` up/down.

**Статус 1.5:** выполнено. Задача разбита на 1.5a–1.5c, как и 1.2, потому что
полный дифф превышает лимит 400 строк; все части реализованы и проверены.

## 1.6. Pull-раздача сертификатов и агент

**Требование:** F5.1–F5.7, N14–N16.

**Цель:** агент на хосте сам забирает бандл, проверяет и применяет его,
отчитывается о статусе; CMS хранит deployment'ы и историю запусков. Push
(SSH/S3/webhook) в 1.6 не входит — это этап 3.

**1.6a — миграция и API (выполнено):**

- миграция `00010`: `deployments.format` (`pem|pfx|jks`) и таблица
  `deployment_runs` (status, fingerprint, message, started/finished) с
  индексом `(deployment_id, finished_at DESC)`; `schema/schema.sql` и sqlc
  синхронизированы;
- `internal/deploy`: CRUD deployment'ов с проверкой организации сертификата,
  сборка бандла (PEM-zip либо PFX/JKS через `certificates.Export`), запись
  отчёта одной SQL-транзакцией (обновление `deployments.last_*` + insert в
  `deployment_runs`), история запусков;
- API `GET/POST /api/v1/deployments`, `GET/DELETE /api/v1/deployments/{id}`,
  `POST /api/v1/deployments/{id}/bundle`, `POST /api/v1/deployments/{id}/report`;
  `org_id` из principal, чужой deployment — 404, scopes `cert:read`, `admin`,
  `deploy:run`;
- `bundle`: PEM-zip `cert.pem`/`chain.pem`/`key.pem`, PFX/JKS с паролем в теле,
  `Cache-Control: no-store`, `ETag` = SHA-256 текущей версии, `If-None-Match`
  → 304 без тела и без расшифровки ключа; пароль не сохраняется и не логируется;
- аудит `deployment.bundle` (id, format, без ключей), `deployment.reported`
  (status, fingerprint), а также `deployment.created`/`deleted`;
- OpenAPI обновлён.

**1.6b — агент (выполнено):**

- `internal/agent` + `cmd/cms-agent`: JSON-конфиг, разовый цикл и `-watch`,
  Bearer PAT, `If-None-Match` по state fingerprint, 304 → отчёт `success` без
  записи и reload;
- проверка сертификата (парсинг, `not_after > now`, опциональный
  `expected_dns`, соответствие ключа), PEM-zip/PFX/JKS;
- атомарная запись (`tmp` + `rename`), ключ `0600`, откат предыдущих файлов при
  ошибке `pre_command`/`reload_command`; команды берутся только из локального
  конфига, без shell;
- отчёт после успеха/ошибки, retry сетевых ошибок и 5xx с экспоненциальным
  backoff, state (`fingerprint`, `last_success`, `last_error`) без ключей,
  graceful shutdown по SIGINT/SIGTERM.

**1.6c — UI и документация (выполнено):**

- `/deployments` — список (сертификат, имя, организация, формат, последний
  статус/время), форма создания, ручной Bundle и удаление;
- карточка сертификата — блок «Раздача» со списком deployment'ов и статусом;
- навигация «Раздача», RU/EN-словари;
- README (конфиг агента, nginx/IIS reload), `docs/dev-setup.md` (локальный
  сценарий), `AGENTS.md` не менялся.

**Критерии приёмки:**

- [x] Миграция `00010` применяется и откатывается, `deployment_runs` и
  `deployments.format` восстанавливаются после down/up.
- [x] API создаёт/читает/удаляет deployment, отдаёт PEM/PFX/JKS, возвращает
  304 по ETag и 404 для чужой организации; report обновляет `last_*` и пишет
  run.
- [x] Агент пишет файлы, вызывает локальные pre/reload-команды, отчитывается;
  повторный запуск с 304 не трогает файлы; mismatch ключа и ошибка reload дают
  `failed` и откат.
- [x] Bundle отдаётся с `no-store` и аудитом; пароли PFX/JKS не сохраняются.
- [x] UI показывает раздачу и статусы; документация описывает локальный
  сценарий и Windows reload.
- [x] `go build ./...`, `go test ./...`, `go vet ./...`,
  `gofmt -l cmd internal migrations` — зелёные; миграция `00010` up/down/up
  проверена на PostgreSQL 18.

**Статус 1.6:** выполнено. Задача разбита на 1.6a–1.6c, потому что полный дифф
превышает лимит 400 строк; все части реализованы и проверены.

## 1.7. ARI и выгрузка аудита в SIEM

**Требование:** F1.5 (учёт ARI), N6, N13 (syslog JSON).

**Цель:** продлевать сертификаты по окну, которое предлагает CA (RFC 9773), а не
только по «1/3 срока», и передавать события аудита в SIEM по syslog без влияния
на БД и HTTP-запросы.

**1.7a — ARI-клиент, миграция и планировщик (выполнено):**

- миграция `00011`: `certificates.ari_checked_at`, `ari_window_start`,
  `ari_window_end` и частичный индекс `certificates_ari_idx`; `schema/schema.sql`
  и sqlc синхронизированы;
- `internal/acme/ari.go`: `ARIProvider`/`RenewalInfo`, `CertID` по RFC 9773
  (`base64url(AKI).base64url(DER serial)` без padding), directory-кэш
  `renewalInfo`, `Accept: application/json`, `Retry-After`, таймаут 10s;
  404/нет `renewalInfo` → `ErrARINotSupported`; `LegoClient` реализует
  `ARIProvider`;
- планировщик: раз в прогон проверяет сертификаты со `ari_checked_at` старше 6h,
  сохраняет окно и `next_renewal_at = random(start,end)` (crypto/rand, не раньше
  now, не позже `not_after-24h`); ошибка/`ErrARINotSupported` → fallback
  `not_after - lifetime/3`, `ari_window_* = NULL`, один `warn` на прогон;
  открытое окно (`ari_window_start <= now`) ставит renew-задачу немедленно;
- при продлении `UpdateCertificateIssued` сбрасывает `ari_*`, сервис сразу
  запрашивает ARI заново (ошибка не отменяет продление);
- метрика `cms_ari_checks_total{result="ok|unsupported|error"}`.

**1.7b — SIEM writer и интеграция (выполнено):**

- `internal/audit/siem.go`: RFC 5424 `<PRI>1 timestamp host app pid msgid - JSON`,
  JSON-поля `org_id`, `actor_type`, `actor_id`, `action`, `resource_type`,
  `resource_id`, `ip`, `user_agent`, `details`, `created_at`; severity из
  `details.severity` (info/warning/error), иначе info;
- асинхронная очередь 1024, отдельная goroutine, при переполнении — drop и
  `cms_siem_dropped_total`, запрос не блокируется; TCP — reconnect с backoff,
  UDP — без reconnect; `Close` ждёт очередь с таймаутом;
- `audit.MultiWriter` пишет в БД и SIEM; ошибка SIEM не мешает аудиту;
- env `CMS_SIEM_ENABLED`, `CMS_SIEM_NETWORK`, `CMS_SIEM_ADDR`,
  `CMS_SIEM_FACILITY`, `CMS_SIEM_APPNAME`, `CMS_SIEM_HOSTNAME`; `Enabled=false`
  writer не создаёт; `cmd/cms` закрывает writer при shutdown.

**1.7c — UI, метрики и документация (выполнено):**

- карточка сертификата показывает окно ARI (start/end) и источник `ari`/
  `fallback`, если проверка выполнялась;
- метрики `cms_ari_checks_total`, `cms_siem_dropped_total`;
- README (ARI и `CMS_SIEM_*`), `docs/dev-setup.md` (проверка ARI на staging LE,
  локальный syslog-приёмник), `AGENTS.md` не менялся.

**Критерии приёмки:**

- [x] `certID` совпадает с примером RFC 9773; 404 и directory без
  `renewalInfo` дают `ErrARINotSupported`; `Retry-After` разбирается.
- [x] Окно ARI даёт `next_renewal_at` внутри окна; ошибка ARI — fallback 1/3;
  открытое окно ставит renew немедленно; срок не уходит за `not_after-24h`.
- [x] Продление сбрасывает `ari_*`; ARI-ошибка не ломает продление.
- [x] UDP-приёмник получает RFC 5424 + JSON; переполнение очереди не блокирует
  запрос и увеличивает `cms_siem_dropped_total`.
- [x] `go build ./...`, `go test ./...`, `go vet ./...`, `gofmt -l .` —
  зелёные; миграция `00011` up/down проверена на PostgreSQL 18.

**Статус 1.7:** выполнено. Полный дифф превышает 400 строк, поэтому изменение
разложено на 1.7a–1.7c; все части реализованы и проверены.
