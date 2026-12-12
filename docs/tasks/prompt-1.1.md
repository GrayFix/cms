# Промпт: задача 1.1 — ядро выпуска Let's Encrypt

Скопировать целиком в DeepSeek. Выполнять после 0.12 и 1.0.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.1 «Ядро выпуска Let's Encrypt»**: выпуск wildcard и обычных
сертификатов через DNS-01 (reg.ru), хранение ключей в зашифрованном виде.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/architecture.md`, `docs/domain.md` — потоки выпуска и сущности.
- `../TZ-cert-service.md` — F1, F5, N5, N14.
- `migrations/`, `schema/schema.sql`, `sqlc.yaml`.
- `internal/config/`, `internal/db/`, `internal/store/`, `internal/repository/`.
- `internal/domain/errors.go`, `internal/auth/`, `internal/audit/`.

## Что уже есть

- Схема: `issuers`, `acme_accounts`, `private_keys`, `certificates`,
  `certificate_versions`.
- Конфиг, БД, миграции, sqlc, репозитории организаций/команд, аудит, UI.
- ACME-кода, keystore и выпуска сертификатов ещё нет.

## Границы задачи

В 1.1 входит **только ядро выпуска** и CLI. API `POST /certificates`, асинхронная
очередь, автопродление и UI-страницы сертификатов — задача 1.2.

## 1. Миграция 00004

Не менять 00001–00003.

```sql
-- +goose Up
ALTER TABLE acme_accounts ADD COLUMN kek_id text;

ALTER TABLE certificates ADD COLUMN last_error text;
ALTER TABLE certificates ADD COLUMN renewal_attempts integer NOT NULL DEFAULT 0;
ALTER TABLE certificates ADD COLUMN next_renewal_at timestamptz;

CREATE INDEX certificates_next_renewal_idx
    ON certificates (next_renewal_at)
    WHERE status IN ('active', 'expiring');

-- +goose Down
DROP INDEX IF EXISTS certificates_next_renewal_idx;
ALTER TABLE certificates DROP COLUMN IF EXISTS next_renewal_at;
ALTER TABLE certificates DROP COLUMN IF EXISTS renewal_attempts;
ALTER TABLE certificates DROP COLUMN IF EXISTS last_error;
ALTER TABLE acme_accounts DROP COLUMN IF EXISTS kek_id;
```

Обновить `schema/schema.sql`, `sqlc generate`.

## 2. Keystore — `internal/keystore`

```go
type KeyStore interface {
    Encrypt(ctx context.Context, plaintext []byte) (ciphertext []byte, dekEnc []byte, kekID string, err error)
    Decrypt(ctx context.Context, ciphertext, dekEnc []byte, kekID string) ([]byte, error)
}

func NewFromFile(path, kekID string) (KeyStore, error)
```

- KEK — ровно 32 байта из `CMS_KEK_FILE`; иначе ошибка старта.
- DEK — 32 случайных байта на вызов; `key_enc = AES-256-GCM(DEK, key)`,
  `dek_enc = AES-256-GCM(KEK, DEK)`; nonce префиксом.
- `kek_id` сохраняется в `private_keys.kek_id` / `acme_accounts.kek_id`.
- Для аккаунта ACME допустимо шифровать ключ напрямую KEK (без DEK):
  `account_key_enc = AES-GCM(KEK, key)`, `kek_id` заполняется.
- Ошибки — без утечки ключей; тесты: roundtrip, неверный KEK, повреждённый
  шифротекст, неверная длина KEK.

## 3. ACME-клиент — `internal/acme`

### 3.1. Интерфейс (для тестов)

```go
type Client interface {
    Obtain(ctx context.Context, req ObtainRequest) (ObtainResult, error)
}

type ObtainRequest struct {
    Domains []string
    KeyType certcrypto.KeyType
    Account Account
}

type ObtainResult struct {
    CertPEM  string
    ChainPEM string
    KeyPEM   string
    OrderURL string
}
```

### 3.2. Реализация на lego v5

- `github.com/go-acme/lego/v5`;
- перед кодом проверь API: `go doc github.com/go-acme/lego/v5`,
  `go doc github.com/go-acme/lego/v5/certificate`,
  `go doc github.com/go-acme/lego/v5/providers/dns/regru`.
- DNS-01 через провайдер `regru`:
  `dns.NewDNSChallengeProviderByName("regru")`;
  переменные окружения провайдера взять из `CMS_REGRU_USERNAME`/`CMS_REGRU_PASSWORD`
  (сверь точные имена в lego; если другие — замапь).
- `CMS_ACME_DNS_SERVERS` (csv host:port) → `dns01.SetDefaultClient`
  для проверки распространения по авторитетным NS.
- Directory URL, email, staging — из конфига.
- Таймаут выпуска — `CMS_ACME_TIMEOUT` (по умолчанию 5m).
- Ошибки маппить в доменные:
  - rate limit → `domain.Conflict("acme_rate_limited", ...)`;
  - ошибка валидации → `domain.Error` с кодом `acme_validation_failed`;
  - сеть/прочее → `acme_failed`.
- Приватные ключи и токены не логировать.

### 3.3. Аккаунт

```go
type Account struct {
    Email string
    KeyPEM []byte
    RegistrationURL string
}
```

- Загрузка/создание аккаунта: таблица `acme_accounts` (шифрованный ключ + `kek_id`);
- повторная регистрация не создаётся, если аккаунт уже есть;
- ключ аккаунта — ECDSA P-256, PEM.

## 4. Сервис выпуска — `internal/certificates`

```go
type Service struct { ... }

func NewService(deps Deps) *Service

func (s *Service) Issue(ctx context.Context, req IssueRequest) (Result, error)

type IssueRequest struct {
    OrgID  uuid.UUID
    TeamID uuid.UUID
    Issuer string   // имя issuer, по умолчанию "letsencrypt"
    Domains []string
    KeyType certcrypto.KeyType
}

type Result struct {
    CertificateID uuid.UUID
    NotAfter      time.Time
    Issuer        string
    Domains       []string
}
```

Правила:

1. Нормализация доменов: lowercase, punycode, trim, дедупликация.
2. Wildcard: `*.example.com` автоматически добавляет `example.com`;
   предупредить (лог), что второй уровень не покрывается.
3. Проверка: домены закреплены за организацией/командой (таблица `domains`),
   команда принадлежит организации.
4. Advisory lock на `(issuer, sorted(domains))` — против параллельных заказов
   (`pg_try_advisory_lock`); при занятом локе — `domain.Conflict("issue_in_progress")`.
5. Получить issuer и аккаунт; выпустить через `acme.Client`.
6. Разобрать сертификат (`x509`): SAN, срок, серийник, отпечаток, ключ.
7. Транзакция:
   - `private_keys` (шифрованный ключ, DEK, `kek_id`, алгоритм);
   - `certificates` (`source=acme`, `status=active`, `validation_type=DV`,
     `issuer_id`, `not_before/after`, `serial`, `fingerprint_sha256`,
     `key_algorithm`, `next_renewal_at = not_after - lifetime/3`);
   - `certificate_versions` (`is_current=true`, прошлые версии — `false`);
   - `audit` событие `certificate.issued` (actor `system`/`user`, org/team).
8. Вернуть результат.

Идемпотентность: повторный выпуск создаёт новую версию, но не дублирует
параллельно (advisory lock). Ошибки: сертификат не создаётся, но
`certificates.last_error`/`renewal_attempts` можно писать только если запись уже
существует; для CLI достаточно вернуть ошибку.

## 5. CLI

### `cms issuer init`

```
cms issuer init -org <uuid> -name letsencrypt -email ssl@example.com [-staging]
```

- создаёт `issuers` (type `letsencrypt`/`letsencrypt_staging`, config jsonb:
  `directory_url`, `staging`);
- регистрирует ACME-аккаунт, сохраняет ключ зашифрованным;
- идемпотентно: если issuer/account есть — сообщает и выходит 0.

### `cms cert issue`

```
cms cert issue -org <uuid> -team <uuid> \
  -domains "example.com,*.example.com" -issuer letsencrypt -key ec256
```

- вызывает `Service.Issue`, печатает `certificate_id`, `not_after`, `domains`;
- таймаут 5 минут, контекст с отменой по SIGINT;
- при ошибке — понятное сообщение и exit 1.

Тестовый домен: `grayfix.ru`; креды reg.ru — в локальном `.env`
(`CMS_REGRU_*`), не в репозитории. Проверка доступа — `scripts/check-regru.ps1`.

Добавить в диспетчер `main.go`.

## 6. Конфигурация

Добавить в `internal/config` и `.env.example`:

```env
CMS_ACME_DIRECTORY_URL=https://acme-v02.api.letsencrypt.org/directory
CMS_ACME_EMAIL=ssl-admin@example.com
CMS_ACME_STAGING=false
CMS_ACME_TIMEOUT=5m
CMS_ACME_DNS_SERVERS=
CMS_REGRU_USERNAME=
CMS_REGRU_PASSWORD=
```

- `CMS_ACME_STAGING=true` → directory URL LE staging, если URL не задан явно;
- email: `CMS_ACME_EMAIL`, fallback на существующий `CMS_LE_EMAIL`;
- валидация: email, timeout > 0, ровно 32 байта KEK.

## 7. Тесты

- `internal/keystore/keystore_test.go` — roundtrip, ошибки.
- `internal/acme/client_test.go` — маппинг ошибок, нормализация доменов
  (без сети, фейковый транспорт/интерфейс).
- `internal/certificates/service_test.go` — фейковый `acme.Client`:
  - успешный выпуск сохраняет сертификат, версию и зашифрованный ключ;
  - wildcard+apex нормализуются;
  - домен не закреплён → `domain.ErrForbidden`/`domain.NotFound`;
  - ошибка ACME → ошибка, запись не создаётся;
  - параллельный выпуск → `issue_in_progress`.
- Интеграционные тесты — с `CMS_TEST_DB_DSN`, иначе `t.Skip`; перед тестом
  `migrate.Up`.
- Pebble-тест — опционально, не блокирует PR: если задан `CMS_TEST_PEBBLE_URL`,
  проверить регистрацию аккаунта (без DNS-01).

## 8. Документация

- `docs/tasks/stage-1.md`: добавить 1.1 со статусом.
- `README.md`: примеры `issuer init` и `cert issue`.
- `docs/dev-setup.md`: переменные ACME/reg.ru, staging.
- `AGENTS.md`: ничего не менять (lego уже в стеке).

## Ограничения

- Новые зависимости: только `github.com/go-acme/lego/v5` (уже в стеке).
- Не менять API-контракт, UI, миграции 00001–00003; только 00004.
- Не логировать приватные ключи, токены ACME, пароль reg.ru.
- Один PR ≤ 400 строк. Если не влезает — раздели:
  - 1.1a: keystore + миграция + репозитории;
  - 1.1b: ACME-клиент + issuer init;
  - 1.1c: сервис выпуска + CLI + тесты.
- Если API lego v5 не совпадает с ожидаемым — покажи `go doc` и предложи
  рабочий вариант, не угадывай.

## Проверка (выполнить и показать вывод)

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
go run ./cmd/cms issuer init -org <uuid> -email <email> -staging
go run ./cmd/cms cert issue -org <uuid> -team <uuid> -domains "example.com" -key ec256
```

Для реального выпуска нужны reg.ru API-креды и домен; для CI — фейковый клиент.

## Формат ответа

1. План (6–8 пунктов).
2. Файлы и миграция 00004.
3. Код/дифф, SQL-запросы, сгенерированный sqlc.
4. Вывод проверок.
5. Риски и что осталось (API, очередь, автопродление, UI — 1.2).
