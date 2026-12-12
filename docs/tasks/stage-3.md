# Этап 3 — SSO/RBAC, push-раздача и HA

Одна фаза — один PR; после каждой фазы проверка и остановка. Исходные
формулировки — `docs/tasks/prompt-3.1.md` … `prompt-3.5-api-tokens.md`.

| Фаза | Содержание | Статус |
|---|---|---|
| 3.1 | RBAC: роли, права, проверки, участники | готово (3.1a + 3.1b) |
| 3.2 | OIDC/ADFS SSO, группы, приглашения | готово (3.2a + 3.2b) |
| 3.2.1 | Глобальные настройки в UI: SMTP, OIDC/ADFS, мессенджеры | готово (3.2.1a + b + c) |
| 3.3 | push-раздача: SSH, S3, webhook | готово (3.3a + 3.3b + 3.3c) |
| 3.4 | HA: реплики API, leader election | готово (3.4a + 3.4b) |
| 3.5 | Управление API-токенами: API + UI, выдача/отзыв, scopes | готово |

## 3.1 RBAC

### 3.1a — пакет и матрица

- `internal/rbac`: роли, права, `Principal`, `Resource`, `PermissionsFor`,
  `Allowed`; platform bypass с обязательным контекстом ресурса; изоляция
  организаций и команд; маппинг scopes PAT; deny для неизвестных ролей/прав.
- `matrix_test.go`: все роли × все права и все scopes PAT.
- `authorize_test.go`: platform bypass, org/team isolation, PAT scopes,
  привязка токена к команде.
- `docs/adr/0004-rbac.md`: матрица и обоснование без Casbin.

### 3.1b — загрузка ролей, HTTP/UI и участники

- `auth.AccessService` + `members.Repository.ListUserAccess`: один запрос
  членств на запрос, `TeamRoles` на каждую команду, кэш в контексте.
- HTTP middleware `Require`/`RequireAny`/`RequireOrg`; маршруты переведены с
  проверок scope на права; чужая org → 404, нехватка права → 403 `forbidden`.
- Проверки в сервисах `certificates`, `deploy`, `dnsaccounts`, `members`;
  команда ресурса проверяется по `team_id` сертификата/deployment/домена.
- API участников: GET/POST/DELETE для организаций и команд, роли проверяются
  по уровню, последнего `org_admin` удалить/понизить нельзя, platform_admin
  назначает `org_admin`.
- UI `/members`: выбор организации, участники организации и команд, добавление
  по email, смена роли, удаление; ошибки рендерятся на странице.
- Аудит `member.added`, `member.removed`, `member.role_changed` (org, user,
  role, team).
- Тесты: middleware 403/404, HTTP-маршруты участников, UI platform-admin и
  org_admin, загрузка ролей, интеграционный тест членств с `CMS_TEST_DB_DSN`.
- `api/openapi.yaml`: пути и схемы участников. `README.md`: роли, участники,
  совместимость PAT.

#### Ограничения 3.1

- Без OIDC и приглашений — это 3.2.
- `platform_admin` может назначать `org_admin`; последнего `org_admin`
  организации удалить или понизить нельзя.
- Старые PAT совместимы: `admin` даёт org-права без `platform.manage`,
  `cert:issue` по-прежнему позволяет отзыв, `cert:read` сохранён для чтения
  deployment/domains.
- UI остальных разделов администратора пока закрыт platform_admin; роли
  применяются к API и странице `/members`. OIDC-группы и полноценный
  переключатель организаций — 3.2.

## 3.2 OIDC/ADFS, группы и приглашения

Фаза разделена: полный объём не помещается в лимит PR (400 строк). В 3.2a —
вход через ADFS, в 3.2b — группы и приглашения.

### 3.2a — вход через ADFS (готово)

- Конфиг: `CMS_OIDC_ENABLED`, `CMS_OIDC_ISSUER`, `CMS_OIDC_CLIENT_ID`,
  `CMS_OIDC_CLIENT_SECRET`, `CMS_OIDC_REDIRECT_URL`, `CMS_OIDC_SCOPES`,
  `CMS_OIDC_GROUPS_CLAIM`, `CMS_LOCAL_ADMIN_ENABLED`; проверка обязательных
  полей при старте, секрет не логируется.
- `internal/auth/oidc.go`: discovery и `oidc.NewProvider`, PKCE S256,
  `state`/`nonce`/`code_verifier` в HttpOnly-cookie на 10 минут, проверка
  ID token (`iss`, `aud`, `exp`, `nonce`).
- `/auth/login`, `/auth/callback`, logout через `end_session_endpoint`;
  `next` — только локальный путь.
- Пользователь: поиск по `oidc_subject`, затем по email, создание при
  отсутствии, синхронизация `display_name`/email; `platform_admin` по email не
  выдаётся.
- Сессия — общий `SessionService`; аудит `auth.login` с `actor_type=oidc`.
- UI `/login`: кнопка «Войти через ADFS» и локальная форма по
  `CMS_LOCAL_ADMIN_ENABLED`; email пользователя в навигации.
- Тесты: фейковый OIDC-провайдер (`httptest`), успешный вход и повторный вход,
  неверные `nonce`/`aud`/PKCE, привязка по email, отключённый пользователь,
  чужой subject, open redirect, журнал аудита.
- `docs/adr/0005-oidc.md`, README, dev-setup.

### 3.2b — группы и приглашения (готово)

- Маппинг `cms-platform-admin`, `cms-org-<org>-<role>`,
  `cms-team-<org>-<team>-<role>` при входе; неизвестные группы и слаги
  игнорируются, конфликт групп разрешается в пользу старшей роли.
- Миграция 00012: источники членств (`manual`/`oidc`), источник
  `platform_admin`, таблица `invitations` и индексы.
- Синхронизация групп: OIDC-членства заменяются при входе, ручные не
  затрагиваются; `platform_admin` снимается при удалении группы
  `cms-platform-admin`; отсутствие claim `groups` не снимает роли.
- Приглашения: одноразовый токен 32 байта (SHA-256, 7 дней),
  `/invite/{token}`, API `POST/GET/DELETE /api/v1/invitations`, формы и список
  ожидающих в `/members`, аудит `invitation.created/accepted/revoked`.
- Тесты: парсер и синхронизация групп, приглашения (создание, роли, чужой
  email, истёкший токен, одноразовость), API, UI, интеграционные с
  `CMS_TEST_DB_DSN` (миграция 00012 up).
- `docs/adr/0005-oidc.md`, README, dev-setup, OpenAPI.

## 3.2.1 Глобальные настройки в UI

**Требование:** F7.2 (глобальные настройки — platform_admin), F6.1, N13.

**Цель:** platform_admin настраивает почтовый сервер, ADFS/OIDC и мессенджеры
через `/settings`, без правки `.env` и перезапуска. Секреты — write-only,
в БД только шифротекст.

**Порядок:**

- **3.2.1a — почта и приглашения (готово):** `notify.Message.To`, SMTP `RCPT TO`
  каждому получателю, заголовок `To` через запятую, пустой `To` — ошибка;
  `CMS_ALERTS_EMAIL_TO` для алертов; `InvitationMailer` и письмо со ссылкой
  `/invite/{token}`; `CMS_PUBLIC_BASE_URL`; UI-fallback со ссылкой после
  создания приглашения. TLS mode оставлен STARTTLS (implicit/none — в 3.2.1b
  вместе с `smtp.tls_mode`).
- **3.2.1b — settings backend (готово):** миграция 00013 `system_settings`
  (key, `value_enc`, `is_secret`, `updated_by`), сервис `internal/settings`,
  merge DB > env, валидация, шифрование keystore (DEK/KEK), API
  `GET/PUT /api/v1/settings` и test-эндпоинты, аудит `settings.updated`.
  Hot reload: SMTP/алерты/webhook/public_base_url; OIDC — через рестарт с
  `requires_restart`.
- **3.2.1c — UI `/settings` (готово):** секции «Почта», «ADFS/OIDC»,
  «Мессенджеры», «Прочее»; маскирование секретов (пустое — не менять,
  webhook можно очистить чекбоксом), источник `db`/`env`/`default`, кнопки
  проверки SMTP/discovery/webhook, PRG с сообщением, аудит
  `settings.updated`, только platform_admin; баннер «требуется перезапуск»
  для OIDC.

**Критерии:**

- [x] platform_admin меняет SMTP/OIDC/MAX без перезапуска (или видит
      «требуется перезапуск», если reload невозможен).
- [x] Секреты не возвращаются API/UI, в БД — шифротекст.
- [x] Тест SMTP/ADFS/webhook до сохранения; ошибка не ломает текущую работу.
- [x] Приглашение приходит письмом; ссылка доступна в UI как fallback.
- [x] Env остаётся bootstrap/fallback; приоритет DB.
- [x] Аудит изменений без значений секретов.

**Промпт:** `docs/tasks/prompt-3.2.1.md`.

## 3.3 Push-раздача: SSH, S3, webhook

**Требование:** F5.2–F5.7, N14.

Фаза разделена по лимиту PR: в 3.3a — SSH-доставка и задачная инфраструктура,
в 3.3b — S3, webhook и UI.

### 3.3a — миграция, registry, SSH, job и API (готово)

- Миграция 00017: `deployments.secret_enc`, `dek_enc`, `kek_id`, `auto_deploy`;
  `certificate_jobs.type` допускает `deploy`. `schema/schema.sql` и `sqlc`
  перегенерированы.
- `internal/deploy/target.go`: `Bundle{CertPEM, ChainPEM, KeyPEM, Fingerprint}`,
  интерфейс `Target` (`Type`/`Validate`/`Deliver`), `Registry` push-типов;
  `pull` в registry не входит, бандл агента собирается прежним путём
  (`AgentBundle`).
- SSH: `golang.org/x/crypto/ssh` + `pkg/sftp`, обязательный
  `host_key_fingerprint` (SHA256, сверка с `ssh.FingerprintSHA256`,
  `InsecureIgnoreHostKey` не используется), таймаут 2 минуты, загрузка во
  временные файлы рядом с целью, ключ `0600`, атомарный `rename`, резервные
  копии и откат при ошибке `post_commands`; `pre_commands`/`post_commands` —
  массивы аргументов с безопасным набором символов (без шелла).
- Секрет цели шифруется DEK/KEK при создании и расшифровывается только перед
  `Deliver`; ошибки цели очищаются от секретов перед записью в историю, аудит,
  очередь и логи.
- Задача `deploy` (payload `{deployment_id, certificate_id, manual}`):
  загрузка текущей версии, доставка, `deployment_runs`, `last_*`, ретраи
  1/5/15/60 минут (максимум 5), автоматический запуск только при
  `auto_deploy = true` в окне 02:00–04:00, ручной — вне окна.
- Аудит `deployment.run`/`deployment.succeeded`/`deployment.failed`, метрика
  `cms_deploy_total{type,status}`; ошибка постановки deploy не блокирует
  выпуск и продление.
- API: `POST /api/v1/deployments` принимает `target_type`, `config`, `secret`
  (write-only), `auto_deploy`; `POST /api/v1/deployments/{id}/run` ставит
  задачу (202). Ответы не содержат `secret_enc`, `dek_enc`, `kek_id`.
- Тесты: flatten конфигурации, registry/Validate, fingerprint host key,
  режимы файлов, очистка ошибок, job (окно/ручной/статусы/auto-deploy),
  API (секреты не в JSON, 403/404, запуск).

### 3.3b — S3, webhook, UI (готово)

- S3: `aws-sdk-go-v2` (`config`, `credentials`, `service/s3`), `endpoint` для
  MinIO/S3-совместимых хранилищ (http — только loopback), `path_style`,
  `region` (по умолчанию `us-east-1`), `prefix`, `sse` (SSE-S3 `AES256`).
  Объекты `<prefix>/<name>.crt|.key|-chain.pem`, где `<name>` — первый DNS-SAN
  сертификата (иначе CN, иначе `certificate`); `Content-Type:
  application/x-pem-file`; таймаут 2 минуты; ключ не логируется.
- Webhook: только `https://`; allowlist `CMS_DEPLOY_ALLOWED_HOSTS` (csv, точные
  хосты и `*.example.com`), пустой allowlist запрещает webhook-цели; POST JSON
  `{certificate, chain, key, fingerprint}` или zip по `config.format`; заголовок
  `X-CMS-Signature: sha256=<hmac(secret, body)>`; таймаут 30s; успех — 2xx;
  redirects не выполняются; тело ответа не логируется; в ошибке URL без
  query/fragment.
- API: `PUT /api/v1/deployments/{id}` — частичное изменение; пустой секрет
  сохраняет текущий, смена `target_type` требует новый секрет, переход на pull
  очищает секретные поля. Ответы по-прежнему без `secret_enc/dek_enc/kek_id`.
- UI `/deployments`: форма создания/изменения с полями по типу цели (SSH/S3/
  webhook), секрет — password/textarea (пустое поле при изменении сохраняет
  секрет), тип цели и последний статус в списке, кнопка «Запустить» для push.
  В карточке сертификата — тип, авто-доставка, кнопка запуска и история
  последних запусков.
- Тесты: S3 (config, объекты, SSE, отсутствие утечки секрета, имя объекта),
  webhook (`httptest`: HMAC, json/zip, allowlist, 4xx без тела, redirect,
  timeout), registry с тремя типами, сервисные тесты создания/изменения
  (шифротекст, смена типа, pull очищает секрет), API `PUT`, UI-тесты формы,
  редактирования и запуска.
- `docs/dev-setup.md`: локальный webhook-приёмник и `CMS_DEPLOY_ALLOWED_HOSTS`;
  README: примеры S3/webhook и UI.

### 3.3c — закрытие замечаний 3.3a/3.3b (готово)

- Миграция 00018: уникальность активной deploy-задачи привязана к deployment
  (`certificate_id, type, COALESCE(payload->>'deployment_id','')`), поэтому
  несколько push-целей одного сертификата доставляются независимо. Для
  issue/renew ключ дедупликации не изменился. Down оставляет по одной активной
  deploy-задаче на сертификат (иначе старый индекс не создать) и возвращает
  прежний индекс. Проверено на PostgreSQL 18: up, down, повторный up.
- `sqlc` перегенерирован целиком: закрыт предсуществующий дрейф
  `renewal_paused` (00015) в `models.go`, `ari.sql.go`, `certificates.sql.go`.
- Webhook SSRF: `CMS_DEPLOY_ALLOW_PRIVATE` (по умолчанию `false`) запрещает
  приватные, loopback, link-local, CGNAT и служебные адреса; литеральный IP
  проверяется при создании цели, имя хоста — на этапе `dial` (защита от DNS
  rebinding), соединение идёт на проверенный IP; прокси для webhook отключён.
- Тесты миграций сделаны версионно-независимыми (`TestDownAndUp`,
  `TestDNSAccountMigrationDown`), добавлены `TestDeployJobDedupeMigrationUp/Down`;
  интеграционный тест deploy проверяет две задачи на один сертификат.
- Тесты: `TestWebhookRejectsPrivateAddressAtDial`, `TestIsPublicIP`,
  `TestWebhookValidateRejectsPrivateLiteralIP`, конфиг
  `CMS_DEPLOY_ALLOW_PRIVATE`.
- README/dev-setup/.env.example: allowlist, приватные адреса и локальный
  приёмник.

## 3.4 Горизонтальное масштабирование (готово, 3.4a + 3.4b)

**Требование:** D5 (несколько экземпляров API), N14 (фоновые компоненты не
дублируются). Решение — `docs/adr/0006-ha.md`.

Фаза разбита по лимиту PR: 3.4a — пакет выборов лидера, 3.4b — интеграция,
воркер без лидера, stale recovery и документация.

### 3.4a — `internal/leader` и метрики (готово)

- `leader.Elector`: `New(pool, name, logger)`, `Run(ctx, onLeader)`,
  `IsLeader()`, `Close()`; сессионный `pg_try_advisory_lock` на выделенном
  соединении (`pool.Acquire`), ключ — `hash/fnv` от имени (`cms:scheduler`,
  `cms:probes`, `cms:alerts`); блокирующий `pg_advisory_lock` не используется.
- Лидер запускает `onLeader` в отдельной goroutine; живость соединения
  проверяется `Ping` (15 с), при разрыве callback отменяется, блокировка
  снимается, переизбрание — с паузой 5–15 с (jitter). `Close` ждёт текущую
  итерацию до 30 с; при неудачном `pg_advisory_unlock` соединение закрывается
  физически, чтобы блокировка не осталась в пуле.
- Метрики `cms_leader{name}`, `cms_leader_changes_total{name}`; логи
  `leader acquired` / `leader lost` с `instance_id`, `name`.
- Тесты: ключ и границы backoff, ровно один лидер на двух пулах, failover,
  отмена контекста, потеря соединения (`pg_terminate_backend`), `Close`,
  скрейп метрик.

### 3.4b — интеграция, воркер на всех репликах, stale recovery (готово)

- `CMS_INSTANCE_ID` (по умолчанию hostname) — атрибут всех логов и метрика
  `cms_instance_info{instance}`.
- `cmd/cms`: scheduler renew — под `cms:scheduler`, probe runner — под
  `cms:probes`, expiry monitor — под `cms:alerts`; при выключенных
  `CMS_WORKER_ENABLED`/`CMS_MONITORING_ENABLED` лидер не создаётся. Лидер не
  нужен API: без него работают HTTP и воркер, фоновые циклы ждут блокировку.
- Worker очереди — всегда на всех экземплярах: `acquireLeader`/`releaseLeader`
  удалены, `ClaimJobs` (`FOR UPDATE SKIP LOCKED`) коммитится до handler.
- Stale recovery: при старте и раз в 5 минут задачи, оставшиеся в `running`
  дольше 30 минут (`staleJobThreshold`), возвращаются в `queued` без расхода
  попытки и без затирания `last_error`; лог `job requeued` с `job_id`.
- Graceful shutdown: `srv.Shutdown` → лидеры снимают блокировки и дожидаются
  итераций → воркер ждёт текущие задачи (до 30 с) и возвращает свои
  незавершённые в `queued` → закрытие пула.
- Метрика `cms_jobs_requeued_total{reason=stale|shutdown}`.
- `/readyz` не требует лидерства; две реплики без лидера отвечают 200 и
  обслуживают API (sticky sessions не нужны — сессия в БД).
- SQL: `RequeueStaleJobs` в `internal/store/queries/jobs.sql`, sqlc
  перегенерирован; миграций нет (схема не менялась).
- Тесты: задача выполняется один раз на двух воркерах, stale возвращается /
  fresh не трогается, `last_error` и попытка сохраняются, scheduler под
  лидером не дублирует renew, `/readyz` 200 без лидера.
- `docs/adr/0006-ha.md`, README, dev-setup, `deploy/compose-ha.yaml`,
  `deploy/systemd/cms@.service`; поверхность compose — 2 реплики + nginx LB.

## 3.5 Управление API-токенами (готово)

Фаза закрывает разрыв, который был до неё: PAT для агентов и интеграций
приходилось создавать вручную SQL-запросом, а в UI не было страницы токенов.

Подробное задание — `docs/tasks/prompt-3.5-api-tokens.md`.

### Объём

- API `GET/POST/DELETE /api/v1/tokens`: список, создание, отзыв.
- Сырой токен возвращается **один раз** при создании; в БД — только SHA-256.
- UI `/tokens` для `platform_admin` и `org_admin`:
  - список: имя, команда, scopes, срок, последнее использование, статус;
  - создание: имя, команда (опционально), scopes, срок действия;
  - показ raw-токена в модальном окне с копированием;
  - отзыв с подтверждением.
- Scopes — allowlist (`cert:read`, `cert:issue`, `cert:download`,
  `deploy:run`, `admin`), проверка при создании.
- Привязка к организации всегда из сессии/PAT; команда — только своя.
- Аудит `token.created`, `token.revoked` (без raw-токена и хеша).
- Отозванный/истёкший токен перестаёт проходить аутентификацию сразу.
- Тесты: одноразовая выдача, хеширование, scopes, команда, срок, отзыв,
  изоляция организаций, RBAC, UI, аудит.

### Реализация (готово)

- `internal/tokens`: единый сервис выдачи, списка и отзыва. Проверяет
  `token.manage`, принадлежность команды организации, allowlist scopes,
  `admin` только для platform_admin или PAT со scope `admin`, срок 90 дней по
  умолчанию и 365 максимум; `is_platform_admin` всегда `false`; raw-токен
  возвращается один раз из `auth.Service.Create`.
- `sqlc`: `ListTokensByOrg` без `token_hash` и `is_platform_admin`;
  `RevokeToken` с `COALESCE(revoked_at, now())`, поэтому повторный отзыв не
  меняет время; `sqlc` перегенерирован (`tokens.sql.go`, `querier.go`).
- API `GET/POST/DELETE /api/v1/tokens`: организация из Principal, ответ
  создания `201` с `token` и `Cache-Control: no-store`, список без raw-токена
  и хеша, `revoked_at` и `status`, 400/403/404 по правилам, аудит
  `token.created`/`token.revoked` без секретов.
- UI `/tokens` для platform_admin и org_admin: таблица (имя, команда, scopes,
  создан, истекает, последнее использование, статус), форма (команда, scopes,
  срок 30/90/365), одноразовое модальное окно с копированием, отзыв с
  подтверждением, CSRF, PRG через серверный flash (raw-токен не в URL и не в
  cookie), пустое состояние и ошибки формы.
- Тесты: `internal/tokens` (валидация, scopes/admin/team/expiry, изоляция,
  идемпотентный отзыв), API (401 после отзыва, scopes, команда, RBAC, аудит),
  UI (создание, модалка, одноразовость, отзыв, ошибки, 403/404).
- OpenAPI: `/tokens`, `Token` (+`org_id`, `status`, `revoked_at`),
  `TokenCreate`, `TokenCreated`; README и `docs/dev-setup.md` обновлены.

### Ограничения

- Нет OIDC token exchange, mTLS и автоматической ротации.
- Существующие PAT не мигрируются; отзыв — только через `revoked_at`.
- `is_platform_admin` через API/UI не выдаётся; bootstrap-токен платформенного
  администратора по-прежнему создаётся вручную в БД (README).
- Одноразовый показ raw-токена в UI — PRG с серверным flash в памяти
  экземпляра. При нескольких репликах redirect должен попасть на тот же
  экземпляр (session affinity); иначе токен нужно создать заново — секрет в
  cookie/URL не кладётся сознательно.
- Push-раздача (3.3) и HA (3.4) остаются отдельными фазами; 3.5 можно
  выполнять независимо.

