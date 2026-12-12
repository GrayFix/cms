# Промпт 3.3 — push-раздача: SSH, S3, webhook

Скопировать целиком в DeepSeek. Выполнять после 3.1/3.2. Фаза 3.5 (PAT UI)
не блокирует 3.3. Отдельный PR; после него остановись.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни **фазу 3.3** — push-доставку сертификатов на цели. Pull-раздачу и
`cms-agent` не ломай.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/domain.md`, `docs/architecture.md`.
- `../TZ-cert-service.md` — F5.2–F5.7, N14.
- `migrations/` — актуальная последняя миграция **00016**; следующая — 00017.
- `schema/schema.sql`.
- `internal/certificates/` — `Download`, `Export`, `certificate_jobs`.
- `internal/deploy/` — текущая pull-раздача, `deployment_runs`.
- `internal/keystore/`, `internal/jobs/`, `internal/schedule/`.
- `internal/web/`, `internal/httpapi/`, `internal/rbac/`, `internal/audit/`.

## Что уже есть

- `deployments.target_type` уже допускает `pull`, `ssh`, `s3`, `webhook`.
- Реализован только `pull`: `POST /api/v1/deployments/{id}/bundle`, ETag,
  `deployment_runs`, UI-карточка deployment.
- `deployments.config` — jsonb; `format` — `pem|pfx|jks`.
- `certificate_jobs` поддерживает только `issue` и `renew`.
- Секреты шифруются через `internal/keystore` (DEK/KEK).
- RBAC: `deploy.read`, `deploy.run`; организация/команда проверяются.
- Управление PAT — фаза 3.5; здесь используются существующие PAT.

## Цель

1. Типы `ssh`, `s3`, `webhook` рядом с `pull`.
2. Секреты целей — только в шифротексте.
3. Job `deploy`, ретраи, окно, аудит, статус.
4. API/UI создания, запуска и просмотра истории.

## 1. Миграция 00017

```sql
-- +goose Up
ALTER TABLE deployments ADD COLUMN secret_enc bytea;
ALTER TABLE deployments ADD COLUMN dek_enc bytea;
ALTER TABLE deployments ADD COLUMN kek_id text;
ALTER TABLE deployments ADD COLUMN auto_deploy boolean NOT NULL DEFAULT false;

ALTER TABLE certificate_jobs DROP CONSTRAINT IF EXISTS certificate_jobs_type_check;
ALTER TABLE certificate_jobs ADD CONSTRAINT certificate_jobs_type_check
    CHECK (type IN ('issue', 'renew', 'deploy'));

-- +goose Down
ALTER TABLE certificate_jobs DROP CONSTRAINT IF EXISTS certificate_jobs_type_check;
ALTER TABLE certificate_jobs ADD CONSTRAINT certificate_jobs_type_check
    CHECK (type IN ('issue', 'renew'));
ALTER TABLE deployments DROP COLUMN IF EXISTS auto_deploy;
ALTER TABLE deployments DROP COLUMN IF EXISTS kek_id;
ALTER TABLE deployments DROP COLUMN IF EXISTS dek_enc;
ALTER TABLE deployments DROP COLUMN IF EXISTS secret_enc;
```

Обновить `schema/schema.sql` и `sqlc generate`.

- `config` — только несекретные поля: host, port, пути, bucket, URL,
  fingerprint, флаги.
- `secret_enc` — SSH-ключ/пароль, S3 access/secret, webhook secret.
- `dek_enc` + `kek_id` — как у приватных ключей.
- Pull-deployments остаются с `NULL` в секретных полях.

## 2. Пакет `internal/deploy`

Расширить существующий сервис, не создавать второй.

```go
type Bundle struct {
    CertPEM     string
    ChainPEM    string
    KeyPEM      string
    Fingerprint string
}

type Target interface {
    Type() string
    Validate(config map[string]string) error
    Deliver(ctx context.Context, b Bundle) error
}

type Registry struct { ... }
func NewRegistry() *Registry // ssh, s3, webhook
```

- `pull` не регистрируется в push-registry; его bundle-путь остаётся как есть.
- Секрет расшифровывается только перед `Deliver`, не логируется.
- Ошибки target не должны содержать секреты.

### SSH

- `golang.org/x/crypto/ssh` + `github.com/pkg/sftp` (согласовано).
- config: `host`, `port`, `user`, `remote_cert`, `remote_key`,
  `remote_chain`, `host_key_fingerprint`, `pre_commands`, `post_commands`.
- `host_key_fingerprint` обязателен: SHA256, сверка с `ssh.FingerprintSHA256`;
  пустой fingerprint — ошибка конфигурации, `InsecureIgnoreHostKey` запрещён.
- Приватный ключ и/или пароль — из `secret_enc`.
- Загрузка через SFTP во временные файлы в той же директории, `chmod 0600`
  для ключа, затем атомарный `rename`.
- `pre_commands`/`post_commands` — массивы аргументов, без shell и
  интерполяции; ошибка pre → откат.
- Таймаут 2 минуты.

### S3

- `github.com/aws/aws-sdk-go-v2` (`config`, `credentials`, `service/s3`) —
  согласовано; MinIO через `endpoint`.
- config: `endpoint`, `region`, `bucket`, `prefix`, `path_style`,
  `sse` (опционально).
- secret: access key + secret key.
- Объекты: `<prefix>/<name>.crt`, `<prefix>/<name>.key`,
  `<prefix>/<name>-chain.pem`; корректный `ContentType`.
- Приватный ключ не логировать; SSE-S3, если настроено.
- Таймаут 2 минуты.

### Webhook

- Только `https://`.
- Allowlist `CMS_DEPLOY_ALLOWED_HOSTS` (csv); пустой allowlist — отказ.
- POST JSON `{certificate, chain, key, fingerprint}` или zip по
  `config.format`.
- Заголовок `X-CMS-Signature: sha256=<hmac(secret, body)>`.
- Таймаут 30s; успех — 2xx; тело ответа не логировать; redirects не
  выполнять.

## 3. Job `deploy`

- `POST /api/v1/deployments/{id}/run` проверяет `deploy.run` и создаёт job
  `deploy` с payload `{deployment_id, certificate_id}`.
- Воркер: загрузить certificate + current version, расшифровать ключ,
  собрать `Bundle`, вызвать target, записать `deployment_runs` и обновить
  `last_*`.
- Ретраи: 1/5/15/60 минут, максимум 5 попыток.
- Автоматический запуск — только при `auto_deploy = true` после успешного
  issue/renew; в окне 02:00–04:00 Asia/Yekaterinburg.
- Ручной запуск — вне окна.
- Аудит: `deployment.run`, `deployment.succeeded`, `deployment.failed`.
- Метрики: `cms_deploy_total{type,status}`.
- Не блокировать issue/renew при ошибке постановки deploy; логировать.

## 4. API/UI

| Метод | Путь | Право |
|---|---|---|
| GET/POST | `/api/v1/deployments` | `deploy.read` / `deploy.run` |
| GET/DELETE | `/api/v1/deployments/{id}` | `deploy.read` / `deploy.run` |
| POST | `/api/v1/deployments/{id}/run` | `deploy.run` |

- Создание: certificate, name, target_type, format, config-поля, секрет
  write-only.
- Ответы **никогда** не содержат `secret_enc`, `dek_enc`, `kek_id`.
- UI `/deployments`: список, тип, последний статус, кнопка Run.
- Форма: поля по типу (SSH/S3/webhook), секрет — password input, при
  редактировании пустое поле = не менять.
- В карточке сертификата — блок push-deployment'ов и история.

## 5. Безопасность

- Секреты только в `secret_enc`; ключ KEK не в БД.
- Запрещены секреты в логах, ошибках, audit details и метриках.
- SSH host key обязателен.
- Webhook: HTTPS + allowlist, защита от SSRF, без redirects.
- Проверка `org_id`/`team_id` до любого действия.
- Таймауты на все сетевые операции.

## 6. Тесты

- Registry/Validate: обязательные поля, неизвестный тип, http webhook.
- SSH: unit-тест fingerprint, фейковый Target; реальный SSH — опционально.
- S3: `httptest` S3-совместимый endpoint или фейковый клиент.
- Webhook: httptest, HMAC, allowlist, 2xx/4xx/timeout, redirect.
- Job: retry/окно/статус, auto-deploy hook, отсутствие блокировки issue.
- API/UI: секреты не в JSON, 403/404, создание/запуск.
- Интеграционные с `CMS_TEST_DB_DSN`, миграция 00017 up/down.

## 7. Документация

- `docs/tasks/stage-3.md`: отметить 3.3.
- `README.md`: примеры SSH/S3/webhook, host key fingerprint.
- `docs/dev-setup.md`: локальный webhook-приёмник.
- `AGENTS.md`: добавить `aws-sdk-go-v2`, `pkg/sftp` в согласованные.

## Ограничения

- Новые зависимости: `aws-sdk-go-v2` (3 модуля), `pkg/sftp` — согласованы.
- Миграция только 00017; 00001–00016 не менять.
- Pull и `cms-agent` не трогать.
- Один PR ≤ 400 строк; разбей:
  - **3.3a**: миграция + registry + SSH + job/API;
  - **3.3b**: S3 + webhook + UI + тесты.
- Если не влезает — остановись после 3.3a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00017.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: SSH host key, утечка ключей в webhook, S3-совместимость.
