# Промпт: задача 1.3.1 — «Учётные записи» и типы DNS-провайдеров

Скопировать целиком в DeepSeek. Выполнять после 1.3: 1.3 уже реализована
под старыми именами, это **рефакторинг**, а не переписывание с нуля.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.3.1** — правки дизайна перед 1.4:

1. DNS-провайдеров в будущем несколько — типы провайдеров должны быть
   first-class, без хардкода reg.ru.
2. «DNS-креды» переименовать в **«Учётные записи»** (учётные записи
   DNS-провайдеров).
3. При создании домена в UI — выпадающий список учётных записей, не текстовый
   ввод.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/domain.md` (раздел 3.1), `docs/architecture.md`.
- `migrations/00006_dns_credentials.sql` — текущая схема.
- `internal/dnscreds/`, `internal/acme/`, `internal/certificates/`,
  `internal/repository/`, `internal/httpapi/`, `internal/web/`,
  `cmd/cms/dnscred.go`.
- `internal/web/templates/domains.html`, `internal/web/dnscredentials.go`.
- `docs/dev-setup.md`, `docs/tasks/stage-1.md` — там старые имена.

## Что уже есть (и что переименовываем)

| Сейчас | Станет |
|---|---|
| таблица `dns_credentials` | `dns_accounts` |
| колонка `provider` | `provider_type` |
| `domains.credential_id` | `domains.account_id` |
| `certificates.dns_credential_id` | `certificates.dns_account_id` |
| пакет `internal/dnscreds` | `internal/dnsaccounts` |
| тип `Credential` | `Account` |
| API `/api/v1/dns-credentials` | `/api/v1/dns-accounts` |
| CLI `cms dns-cred` | `cms dns-account` |
| UI `/dns-credentials` | `/dns-accounts`, заголовок «Учётные записи» |
| коды `dns_credentials_*` | `dns_account_*` |

Данные миграции сохраняются: это `RENAME`, а не пересоздание таблицы.

## 1. Миграция 00007

```sql
-- +goose Up
ALTER TABLE dns_credentials RENAME TO dns_accounts;
ALTER TABLE dns_accounts RENAME COLUMN provider TO provider_type;
ALTER TABLE domains RENAME COLUMN credential_id TO account_id;
ALTER TABLE certificates RENAME COLUMN dns_credential_id TO dns_account_id;

ALTER INDEX dns_credentials_org_idx RENAME TO dns_accounts_org_idx;
ALTER INDEX dns_credentials_one_default RENAME TO dns_accounts_one_default;
ALTER INDEX domains_credential_idx RENAME TO domains_account_idx;
ALTER INDEX certificates_dns_credential_idx RENAME TO certificates_dns_account_idx;

ALTER TRIGGER dns_credentials_set_updated_at ON dns_accounts
    RENAME TO dns_accounts_set_updated_at;

-- +goose Down
ALTER TRIGGER dns_accounts_set_updated_at ON dns_accounts
    RENAME TO dns_credentials_set_updated_at;

ALTER INDEX certificates_dns_account_idx RENAME TO certificates_dns_credential_idx;
ALTER INDEX domains_account_idx RENAME TO domains_credential_idx;
ALTER INDEX dns_accounts_one_default RENAME TO dns_credentials_one_default;
ALTER INDEX dns_accounts_org_idx RENAME TO dns_credentials_org_idx;

ALTER TABLE certificates RENAME COLUMN dns_account_id TO dns_credential_id;
ALTER TABLE domains RENAME COLUMN account_id TO credential_id;
ALTER TABLE dns_accounts RENAME COLUMN provider_type TO provider;
ALTER TABLE dns_accounts RENAME TO dns_credentials;
```

- обновить `schema/schema.sql`, `sqlc generate`;
- имена constraints можно не переименовывать (косметика), но индексы/триггер — да;
- проверить `migrate up/down/up` на данных (создать учётную запись до отката).

## 2. Типы провайдеров — `internal/dnsprovider`

```go
type Field struct {
    Key      string
    Label    string
    Secret   bool
    Required bool
}

type Provider interface {
    Type() string
    Title() string
    Fields() []Field
    Validate(config map[string]string) error
    Challenge(config map[string]string) (challenge.Provider, error)
}

type Registry struct { ... }

func NewRegistry() *Registry // regru зарегистрирован
func (r *Registry) Get(providerType string) (Provider, error)
func (r *Registry) List() []Provider
```

- реализация `regru` переезжает из `internal/acme/lego.go` в
  `internal/dnsprovider` (использует lego regru);
- поля: `username` («Логин/аккаунт»), `secret` («Пароль/токен»);
- неизвестный тип — `domain.ValidationCode("dns_provider_unknown", ...)`;
- `Challenge` собирает `challenge.Provider` по конфигу;
- новые провайдеры добавляются файлом + регистрацией, без миграции схемы.

`internal/acme`:

- `ObtainRequest` получает `DNSProvider challenge.Provider` (nil — legacy env);
- `LegoClient.Obtain` вызывает `SetDNS01Provider(req.DNSProvider)`, если задан;
- legacy-ветка строит regru через `dnsprovider` (или оставляет локальный
  fallback, но без новых провайдеров);
- ACHE-код больше не импортирует `providers/dns/regru` напрямую, кроме legacy.

## 3. Переименование сервиса

- `internal/dnscreds` → `internal/dnsaccounts`;
- `Credential` → `Account`; `Resolved.Provider` → `ProviderType`;
- `CreateRequest.Provider` → `ProviderType`; поля `Username`/`Password`
  оставить (в UI подписать «Логин» и «Секрет»), либо переименовать в
  `Login`/`Secret` — выбери и сделай консистентно;
- `ResolveForDomains` использует registry для валидации типа;
- репозиторий: `DNSAccountRepository`, sqlc-запросы `CreateDNSAccount` и т.д.;
- ошибки: `dns_account_missing`, `dns_account_conflict`,
  `dns_account_not_found`;
- `certificates`: поля `DNSCredentialID` → `DNSAccountID`, SQL-колонки,
  `requestHash`, тесты;
- `cmd/cms`: файл `dnscred.go` → `dnsaccount.go`, команда `dns-account`
  (старый `dns-cred` можно оставить alias'ом с предупреждением);
- API: `/dns-accounts`; старый `/dns-credentials` — 301/alias на один релиз
  (опционально, но не ломай тесты);
- i18n: «DNS-креды» → «Учётные записи», «DNS credentials» → «Accounts»;
- аудит: `dns_account.created/updated/deleted`, `domain.account_assigned`.

## 4. Создание домена в UI — выбор из списка

Сейчас `/domains` умеет только привязывать учётную запись к существующему
домену. Нужно добавить **создание домена** с выбором:

- `GET /domains` — форма:
  - организация (select, как сейчас),
  - команда (select; команды выбранной организации),
  - pattern (input),
  - **учётная запись — `<select name="account_id">`**:
    - пустой option «по умолчанию организации»;
    - `<optgroup label="reg.ru">` и т.п. по `provider.Title()`;
    - value — id учётной записи, label — `name (login)`;
    - если записей нет — ссылка «Создать учётную запись», select пустой;
  - кнопка «Создать домен».
- `POST /domains/create` (или `POST /domains` с признаком `action=create`):
  - создать домен через сервис, привязать `account_id` (если выбран);
  - PRG-редирект на `/domains?org=...`.
- `POST /domains` — существующая привязка к домену (`domain_id`), оставить.
- Текстового поля для id/имени учётной записи быть не должно.

Backend:

- `DomainService` в `internal/web` расширить `Create(ctx, orgID, teamID,
  pattern, accountID)`;
- `internal/repository/domains.go` — `Create` + SQL-запрос;
- API: `POST /api/v1/domains` с `{pattern, team_id, account_id}`;
- валидация: команда организации, pattern, account той же организации;
- аудит `domain.created`.

## 5. API — обновить

| Метод | Путь | Права |
|---|---|---|
| GET | `/api/v1/dns-providers` | `admin` |
| GET/POST | `/api/v1/dns-accounts` | `admin` |
| GET/PUT/DELETE | `/api/v1/dns-accounts/{id}` | `admin` |
| POST | `/api/v1/dns-accounts/{id}/default` | `admin` |
| GET | `/api/v1/domains` | `cert:read` |
| POST | `/api/v1/domains` | `admin` |
| PATCH | `/api/v1/domains/{id}` | `admin` |

Ответы — без `config_enc`/`secret_enc`/`dek_enc`/`kek_id`.
OpenAPI обновить (пути, схемы, `account_id`).

## 6. CLI

```bash
cms dns-account create -org <uuid> -provider regru -name regru-main \
  -username user@example.ru -password-stdin [-default]
cms dns-account list -org <uuid>
cms dns-account delete -org <uuid> -id <uuid>
cms domain create -org <uuid> -team <uuid> -pattern "*.example.ru" \
  -account <id|name>
```

- `-provider` обязателен, значение проверяется registry;
- `-account` — id или имя учётной записи (не свободный текст в UI);
- `domain create` проверяет принадлежность команды и учётной записи.

## 7. Документация

- `docs/dev-setup.md`: заменить `dns_credentials`/`dns-cred`/`dns-credentials`
  на новые имена; описать создание домена через UI с выбором.
- `docs/tasks/stage-1.md`: переписать раздел 1.3 на 1.3.1 (новые имена и
  типы провайдеров).
- `README.md`: команды `dns-account`, `domain create`.
- `docs/domain.md` уже обновлён — сверить.

## 8. Тесты

- миграция 00007 up/down/up с существующей учётной записью;
- registry: regru fields/validate/challenge, неизвестный тип;
- dnsaccounts: rename-пути, resolve domain/default/env, conflict;
- ACME: используется переданный `DNSProvider`, legacy — regru;
- certificates: `DNSAccountID` в hash/сохранении/продлении;
- API: `/dns-accounts`, `/dns-providers`, домены с `account_id`, секрет не в JSON;
- UI: форма `/domains` содержит `<select name="account_id">` с optgroup,
  создание домена с выбранной записью; текстового input для account нет;
- i18n: заголовок «Учётные записи».

## Ограничения

- Новых зависимостей нет.
- Только миграция 00007; 00001–00006 не менять.
- Секреты не логировать; API/UI — только метаданные.
- Один сертификат — одна учётная запись (ограничение lego); конфликт → 409.
- Один PR ≤ 400 строк; разбей:
  - 1.3.1a: миграция 00007 + переименование пакета/репозитория/sqlc/CLI;
  - 1.3.1b: `dnsprovider` + ACME + certificates;
  - 1.3.1c: API + UI создания домена + тесты.
- Если не влезает — остановись после 1.3.1a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
go run ./cmd/cms migrate down
go run ./cmd/cms migrate up
```

Ручной сценарий: создать учётную запись, открыть `/domains`, создать домен
через select, выпустить сертификат; проверить, что в API нет секретов.

## Формат ответа

1. План (7–9 пунктов).
2. Файлы и миграция 00007.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: переименование API, обратная совместимость, ограничение «одна
   учётная запись на сертификат».
