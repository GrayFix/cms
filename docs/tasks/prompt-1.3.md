# Промпт: задача 1.3 — учётные записи DNS-провайдеров

> **Устарело.** 1.3 реализована под старыми именами (`dns_credentials`,
> `/dns-credentials`, `cms dns-cred`). Актуальные правки — `prompt-1.3.1.md`
> (переименование в «Учётные записи», типы провайдеров, выбор в UI).

Скопировать целиком в DeepSeek. Выполнять после 1.2.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.3**: учётные записи DNS-провайдеров хранятся в БД,
типизированы по провайдеру, могут быть свои на каждый домен и переиспользоваться.
В UI домен создаётся с выбором учётной записи из списка, не текстом.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/domain.md` — сущности, инварианты, приоритет учётных записей.
- `docs/architecture.md` — поток выпуска.
- `../TZ-cert-service.md` — F1.13.
- `migrations/` (до 00005), `schema/schema.sql`, `sqlc.yaml`.
- `internal/acme/`, `internal/certificates/`, `internal/repository/`,
  `internal/keystore/`, `internal/httpapi/`, `internal/web/`.

## Что уже есть

- `acme.Config` содержит глобальные `RegruUsername`/`RegruPassword` из env.
- `LegoClient.Obtain` жёстко конфигурирует reg.ru-провайдер.
- `certificates.processCertificate` не выбирает учётную запись.
- `domains`/`certificates` не знают, чей аккаунт провайдера использовать.
- `keystore` умеет шифровать секреты (DEK/KEK).

## Цель

1. Таблица `dns_accounts` (org-scoped): `provider_type`, имя, зашифрованный
   `config`, `login_hint`, `is_default`.
2. Типы провайдеров — first-class: реестр `internal/dnsprovider`, а не хардкод
   reg.ru. Новый провайдер добавляется реализацией интерфейса, без миграции схемы.
3. `domains.account_id` и `certificates.dns_account_id`.
4. Выпуск/продление используют учётную запись, env — только legacy-fallback.
5. API/CLI/UI; в форме домена — выпадающий список учётных записей.
6. Секрет write-only, в API/UI не возвращается.

## 1. Миграция 00006

```sql
-- +goose Up
CREATE TABLE dns_accounts (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider_type text NOT NULL CHECK (provider_type <> ''),
    name          text NOT NULL,
    login_hint    text NOT NULL DEFAULT '',
    config_enc    bytea NOT NULL,
    dek_enc       bytea NOT NULL,
    kek_id        text NOT NULL,
    is_default    boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider_type, name)
);

CREATE UNIQUE INDEX dns_accounts_one_default
    ON dns_accounts (org_id, provider_type)
    WHERE is_default;

ALTER TABLE domains
    ADD COLUMN account_id uuid REFERENCES dns_accounts(id) ON DELETE SET NULL;

ALTER TABLE certificates
    ADD COLUMN dns_account_id uuid REFERENCES dns_accounts(id) ON DELETE SET NULL;

-- +goose Down
ALTER TABLE certificates DROP COLUMN IF EXISTS dns_account_id;
ALTER TABLE domains DROP COLUMN IF EXISTS account_id;
DROP TABLE IF EXISTS dns_accounts;
```

- обновить `schema/schema.sql`, `sqlc generate`;
- триггер `updated_at` для `dns_accounts`;
- индексы на `org_id`, `account_id`, `dns_account_id`.

`config_enc` — зашифрованный JSON с полями конкретного провайдера
(для reg.ru: `{"username":"...","password":"..."}`). `login_hint` — не секрет,
для отображения (username/email/account id).

## 2. Реестр провайдеров — `internal/dnsprovider`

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

func NewRegistry() *Registry // регистрирует regru
func (r *Registry) Get(providerType string) (Provider, error)
func (r *Registry) List() []Provider
```

- `regru` — реализация через `github.com/go-acme/lego/v5/providers/dns/regru`
  (поля `username`, `password`);
- неизвестный тип → `domain.ValidationCode("dns_provider_unknown", ...)`;
- реестр не знает про БД и HTTP; добавление провайдера = новый файл + регистрация;
- ошибки не содержат секретов.

## 3. Сервис учётных записей — `internal/dnsaccounts`

```go
type Account struct {
    ID           uuid.UUID
    OrgID        uuid.UUID
    ProviderType string
    Name         string
    LoginHint    string
    IsDefault    bool
}

type Service struct { ... }

func NewService(repo Repository, keys keystore.KeyStore, providers *dnsprovider.Registry) *Service
func (s *Service) Create(ctx context.Context, req CreateRequest) (Account, error)
func (s *Service) List(ctx context.Context, orgID uuid.UUID) ([]Account, error)
func (s *Service) Get(ctx context.Context, orgID, id uuid.UUID) (Account, error)
func (s *Service) Update(ctx context.Context, req UpdateRequest) (Account, error)
func (s *Service) Delete(ctx context.Context, orgID, id uuid.UUID) error
func (s *Service) SetDefault(ctx context.Context, orgID, id uuid.UUID) error
func (s *Service) ResolveForDomains(ctx context.Context, orgID uuid.UUID, domains []string) (Resolved, error)

type Resolved struct {
    ID           *uuid.UUID
    ProviderType string
    Config       map[string]string
    LoginHint    string
    Source       string // "domain", "default", "env"
}
```

- `CreateRequest`: `ProviderType`, `Name`, `LoginHint`, `Config`, `IsDefault`;
- валидация через `providers.Get(...).Validate(config)`;
- конфиг шифруется `KeyStore.Encrypt` → `config_enc`, `dek_enc`, `kek_id`;
- `login_hint` по умолчанию — `config["username"]`/`config["token"]`, без секрета;
- `Update`: пустой `Config` — не менять; смена `provider_type` запрещена;
- `SetDefault`: снять прошлый default в рамках `(org, provider_type)`;
- `ResolveForDomains`:
  1. по каждому домену найти `domains.account_id`;
  2. если уникальных account_id > 1 — `domain.Conflict("dns_account_conflict", ...)`;
  3. если один — расшифровать (`source=domain`);
  4. иначе default для `(org, provider_type)` (`source=default`);
  5. иначе env `CMS_REGRU_*` → provider `regru` (`source=env`, ID=nil);
  6. иначе `domain.ValidationCode("dns_account_missing", ...)`.

Репозиторий/запросы: `CreateDNSAccount`, `ListDNSAccounts`, `GetDNSAccount`,
`UpdateDNSAccount`, `DeleteDNSAccount`, `SetDefaultDNSAccount`,
`GetDefaultDNSAccount`.

## 4. ACME — провайдер на заказ

`internal/acme/acme.go`:

```go
type ObtainRequest struct {
    ...
    // DNSProvider — готовый challenge.Provider, построенный по учётной записи.
    // nil — legacy-режим через env (regru).
    DNSProvider challenge.Provider
}
```

`LegoClient.Obtain`:

- если `req.DNSProvider != nil` — `client.Challenge.SetDNS01Provider(req.DNSProvider)`;
- иначе — legacy: собрать regru-провайдер из `c.cfg.RegruUsername/RegruPassword`
  (через `dnsprovider` или локально);
- если ничего нет — `dns_account_missing`;
- секрет не попадает в ошибки/логи.

## 5. Сервис сертификатов

- `preparedIssue` получает `Resolved` и `DNSAccountID *uuid.UUID`;
- `CreateRequestedRequest`/`EnsureCertificateRequest` — `DNSAccountID`;
  SQL вставляет `certificates.dns_account_id`;
- `requestHash` включает `dns_account_id` (смена учётной записи = другой запрос);
- `Deps` получает `DNSAccounts *dnsaccounts.Service` и
  `DNSProviders *dnsprovider.Registry`;
- `processCertificate`:
  - если `certificate.dns_account_id` задан — `DNSAccounts.ResolveByID`
    (или Get + decrypt);
  - иначе `ResolveForDomains` по `certificate.Sans`;
  - `providers.Get(resolved.ProviderType).Challenge(resolved.Config)` → `DNSProvider`;
  - передать в `ACME.Obtain`;
  - `dns_account_conflict` → 409, задача не выполняется;
- продление использует зафиксированный `dns_account_id`.

## 6. API

| Метод | Путь | Права | Примечание |
|---|---|---|---|
| GET | `/api/v1/dns-providers` | `admin` | типы, title, поля (без секретов) |
| GET | `/api/v1/dns-accounts` | `admin` | без конфига |
| POST | `/api/v1/dns-accounts` | `admin` | `{provider_type, name, login_hint, config, is_default}` |
| GET | `/api/v1/dns-accounts/{id}` | `admin` | без конфига |
| PUT | `/api/v1/dns-accounts/{id}` | `admin` | конфиг опционален |
| DELETE | `/api/v1/dns-accounts/{id}` | `admin` | 204 |
| POST | `/api/v1/dns-accounts/{id}/default` | `admin` | сделать default |
| GET | `/api/v1/domains` | `cert:read` | с `account_id` и именем учётной записи |
| POST | `/api/v1/domains` | `admin` | `{pattern, team_id, account_id}` |
| PATCH | `/api/v1/domains/{id}` | `admin` | `{account_id}` |

- `org_id` — из principal; чужая организация → 404;
- ответы никогда не содержат `config_enc`, `dek_enc`, `kek_id`, `config`;
- при создании домена `account_id` обязателен? Нет: пусто = default организации;
  но UI предлагает список, а не текст;
- аудит: `dns_account.created/updated/deleted`, `domain.created`,
  `domain.account_assigned` (без секретов);
- OpenAPI обновить.

## 7. UI

- `GET /dns-accounts` — список: name, provider title, login_hint, default;
  форма создания:
  - select `provider_type` (из `/dns-providers`),
  - поля из `Fields()` провайдера (secret — password input),
  - name, login_hint, checkbox default;
- `POST /dns-accounts`, `POST /dns-accounts/{id}/default`,
  `POST /dns-accounts/{id}/delete`;
- `GET /domains` — список; форма создания домена:
  - pattern, select команды,
  - **select учётной записи** (`<optgroup>` по provider title, value = id),
  - пустой option «по умолчанию организации»;
  - если учётных записей нет — ссылка «Создать учётную запись»;
- `POST /domains`, `POST /domains/{id}/account`;
- форма выпуска сертификата показывает выбранную учётную запись (read-only)
  или предупреждение о конфликте.

Текстового ввода id/имени учётной записи в форме домена быть не должно.

## 8. CLI

```bash
cms dns-account create -org <uuid> -provider regru -name regru-main \
  -username user@example.ru -password-stdin [-default] [-login-hint ...]
cms dns-account list -org <uuid>
cms dns-account delete -org <uuid> -id <uuid>
cms domain create -org <uuid> -team <uuid> -pattern "*.example.ru" \
  -account <id|name>
cms domain set-account -org <uuid> -pattern "*.example.ru" -account <id|name>
```

- `-password-stdin` читает секрет из stdin, не из argv;
- для будущих провайдеров — повторяемый `-config key=value`;
- `domain` проверяет, что учётная запись принадлежит организации.

## 9. Тесты

- `internal/dnsprovider/registry_test.go`: regru fields/validate/challenge;
  неизвестный тип.
- `internal/dnsaccounts/service_test.go` (фейковый repo + keystore):
  create/list/get, конфиг не возвращается; update без конфига; default;
  Resolve: domain > default > env; конфликт; чужой org.
- `internal/acme/client_test.go`: `Obtain` использует переданный `DNSProvider`;
  без него — legacy env; пусто — `dns_account_missing`.
- `internal/certificates/service_test.go` (фейковый ACME):
  issue передаёт provider, renew использует `dns_account_id`;
  разные учётные записи для SAN → conflict.
- `internal/httpapi/dns_accounts_test.go`: CRUD, конфиг не в JSON, 403/404.
- `internal/web/domains_test.go`: форма домена содержит `select` учётных
  записей; создание с `account_id`.
- Интеграционные — `CMS_TEST_DB_DSN`, миграция 00006 up/down.

## 10. Документация

- `docs/tasks/stage-1.md`: 1.3.
- `README.md`: `cms dns-account`, приоритет учётных записей.
- `docs/dev-setup.md`: как завести учётную запись и привязать к домену;
  env — legacy.
- `AGENTS.md`: без изменений.

## Ограничения

- Новых зависимостей нет (lego/keystore/pgx/uuid уже есть).
- Не менять миграции 00001–00005; только 00006.
- Не логировать секреты; в API/UI — только метаданные.
- Один сертификат — одна учётная запись (ограничение lego); при разных
  учётных записях в SAN — 409 и предложение выпустить отдельные сертификаты.
- Один PR ≤ 400 строк; разбей:
  - 1.3a: миграция + repo + dnsaccounts service + CLI;
  - 1.3b: dnsprovider + ACME + certificates;
  - 1.3c: API + UI + тесты.
- Если не влезает — остановись после 1.3a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
```

Ручной сценарий: создать учётную запись regru, привязать к `*.grayfix.ru`,
выпустить сертификат, проверить TXT от нужного аккаунта; сменить учётную запись
и убедиться, что продление использует новую.

## Формат ответа

1. План (7–9 пунктов).
2. Файлы и миграция 00006.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: миграция env → БД, ограничение «одна учётная запись на сертификат».
