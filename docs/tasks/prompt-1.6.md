# Промпт: задача 1.6 — pull-раздача и агент

Скопировать целиком в DeepSeek. Выполнять после 1.4.1.
1.5 (мониторинг) может идти параллельно; 1.6 от неё не зависит.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.6**: pull-раздача сертификатов на хосты через агент,
с идемпотентностью, отчётом о статусе и аудитом.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/architecture.md`, `docs/domain.md`.
- `../TZ-cert-service.md` — F5.1–F5.7, N14–N16.
- `migrations/` (до 00009), `schema/schema.sql`.
- `internal/certificates/` — download/export уже есть.
- `internal/httpapi/`, `internal/web/`, `cmd/cms/`.
- Таблица `deployments` уже есть (`target_type`, `config`, `last_*`).

## Что уже есть

- API скачивания по `certificate_id` (PEM-zip, PFX/JKS через export).
- Очередь, окно обслуживания, UI сертификатов, аудит.
- `deployments` не используется: нет API, агента, истории запусков.

## Границы

В 1.6 входит **только pull**: агент на хосте сам забирает бандл и применяет.
Push (SSH/S3/webhook) — этап 3. Мониторинг проб — 1.5.

## 1. Миграция 00010

```sql
-- +goose Up
ALTER TABLE deployments ADD COLUMN format text NOT NULL DEFAULT 'pem'
    CHECK (format IN ('pem', 'pfx', 'jks'));

CREATE TABLE deployment_runs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id uuid NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    org_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    status        text NOT NULL CHECK (status IN ('success', 'failed')),
    fingerprint   text NOT NULL DEFAULT '',
    message       text NOT NULL DEFAULT '',
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX deployment_runs_deployment_idx
    ON deployment_runs (deployment_id, finished_at DESC);

-- +goose Down
DROP TABLE IF EXISTS deployment_runs;
ALTER TABLE deployments DROP COLUMN IF EXISTS format;
```

Обновить `schema/schema.sql`, `sqlc generate`.
`deployments.config` — необязательный JSON (например, `{"alias":"cms"}`),
без секретов и без команд.

## 2. API раздачи

| Метод | Путь | Scope | Примечание |
|---|---|---|---|
| GET | `/api/v1/deployments` | `cert:read` | список org |
| POST | `/api/v1/deployments` | `admin` | `{certificate_id, name, format}` |
| GET | `/api/v1/deployments/{id}` | `cert:read` | карточка |
| DELETE | `/api/v1/deployments/{id}` | `admin` | 204 |
| POST | `/api/v1/deployments/{id}/bundle` | `deploy:run` | `{format, password?}` → бинарь |
| POST | `/api/v1/deployments/{id}/report` | `deploy:run` | `{status, fingerprint, message}` |

Правила:

- `org_id` из principal; deployment чужой организации → 404;
- `bundle`:
  - `pem` — zip `cert.pem`, `chain.pem`, `key.pem`;
  - `pfx`/`jks` — как в 1.4, пароль в теле, не в query;
  - `Cache-Control: no-store`, `ETag` = fingerprint текущей версии;
  - `If-None-Match` → 304 без тела;
  - аудит `deployment.bundle` (deployment id, format; без ключей);
- `report`:
  - обновляет `deployments.last_run_at/status/error`,
  - пишет `deployment_runs`,
  - аудит `deployment.reported` (status, fingerprint; без секретов);
- OpenAPI обновить; `deploy:run` уже есть в scopes.

## 3. Агент — `cmd/cms-agent`

Отдельный бинарник (один модуль, два `cmd`), stdlib JSON-конфиг:

```json
{
  "server": "https://cms.example.com",
  "token": "cms_...",
  "deployment_id": "uuid",
  "format": "pem",
  "cert_path": "/etc/nginx/ssl/site.crt",
  "key_path": "/etc/nginx/ssl/site.key",
  "chain_path": "/etc/nginx/ssl/site-chain.pem",
  "password_file": "",
  "pre_command": ["nginx", "-t"],
  "reload_command": ["nginx", "-s", "reload"],
  "interval": "6h",
  "state_path": "/var/lib/cms-agent/state.json"
}
```

- `cms-agent -config agent.json` — один цикл; `-watch` — цикл с интервалом;
- запрос `POST /deployments/{id}/bundle` с Bearer PAT;
- `If-None-Match` по state fingerprint; 304 → отчёт `success` без reload;
- проверка: сертификат парсится, `not_after > now`, SAN содержит ожидаемый
  host (опционально `expected_dns`), ключ соответствует;
- запись атомарная (`tmp` + `rename`), права `0600` для ключа;
- `pre_command` (например, `nginx -t`) и `reload_command` (`nginx -s reload`) —
  **локально из конфига**, не с сервера; ошибка reload → report `failed`,
  файлы откатываются на предыдущие;
- `report` после успеха/ошибки; сетевые ошибки — retry с backoff;
- state: fingerprint, last_success, last_error; не хранить ключи;
- Windows: тот же бинарник, запуск через Task Scheduler; reload —
  `powershell`/`netsh` (пример в docs);
- graceful shutdown по SIGINT/SIGTERM.

## 4. UI

- `/deployments` — список: certificate, name, format, last status/at,
  кнопка «Bundle» (скачать вручную), «Удалить»;
- форма создания: certificate select, name, format;
- карточка сертификата: блок «Раздача» со списком deployments и последним
  статусом;
- навигация «Раздача».

## 5. Безопасность

- агентский PAT — только `deploy:run`, привязан к организации;
- bundle отдаёт ключи — `no-store`, аудит каждого запроса;
- пароль PFX/JKS не логируется и не сохраняется на сервере;
- reload-команды выполняются только локально агентом; сервер их не присылает;
- ETag/304 снижает нагрузку и лишние reload;
- отчёт агента не может поменять сертификат, только статус deployment.

## 6. Тесты

- API: create/list/delete, bundle PEM/PFX/JKS, 304 по ETag, 403/404,
  report обновляет last_* и пишет run;
- агент:
  - httptest-сервер отдаёт zip; агент пишет файлы, вызывает reload,
    отправляет report;
  - 304 → без записи/reload;
  - несоответствие ключа/сертификата → failed, файлы не меняются;
  - ошибка reload → откат и report failed;
  - повторный запуск идемпотентен;
- интеграционные — `CMS_TEST_DB_DSN`, миграция 00010 up/down.

## 7. Документация

- `docs/tasks/stage-1.md`: 1.6.
- `README.md`: `cms-agent`, пример конфига, nginx/IIS reload;
- `docs/dev-setup.md`: локальный сценарий агента;
- `AGENTS.md`: без изменений.

## Ограничения

- Новых зависимостей нет (stdlib JSON, zip, exec).
- Не менять миграции 00001–00009; только 00010.
- Push SSH/S3/webhook — не входит.
- Один PR ≤ 400 строк; разбей:
  - 1.6a: миграция + API deployments/bundle/report;
  - 1.6b: агент + тесты;
  - 1.6c: UI + документация.
- Если не влезает — остановись после 1.6a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
```

Ручной сценарий: создать deployment, запустить `cms-agent -config`, увидеть
запись файлов и reload, повторный запуск — 304 без reload, отчёт в UI.

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00010.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: откат при reload, пароли PFX, права файлов.
