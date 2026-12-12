# Промпт: задача 1.4 — импорт, отзыв и экспорт сертификатов

Скопировать целиком в DeepSeek. Выполнять после 1.3.1 (новые имена
`dns_accounts`, `/dns-accounts`).

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.4**: импорт готовых сертификатов, отзыв и экспорт в PFX/JKS.
Это закрывает функциональность этапа 1 по сертификатам (кроме мониторинга).

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/domain.md`, `docs/architecture.md`.
- `../TZ-cert-service.md` — F1.12, F2.5, F4, F5.2.
- `api/openapi.yaml` — `/certificates/import`, `/certificates/{id}/revoke`,
  `/certificates/{id}/download`.
- `migrations/` (до 00007), `schema/schema.sql`.
- `internal/certificates/`, `internal/acme/`, `internal/keystore/`,
  `internal/httpapi/certificates.go`, `internal/web/`.

## Что уже есть

- Выпуск/продление/скачивание PEM-zip, очередь, UI сертификатов.
- `certificates.Service` умеет `Request/ProcessIssue/ProcessRenew/Download`.
- `acme.Client` умеет только `Obtain`.
- Импорта, отзыва и PFX/JKS нет.

## Границы

В 1.4 входят: импорт PEM/PFX (DV/self-signed), отзыв ACME и локальный,
экспорт PEM/PFX/JKS, UI-формы. Мониторинг/алерты и раздача — 1.5/этап 2.

## 1. Миграция 00008

```sql
-- +goose Up
ALTER TABLE certificates ADD COLUMN revoked_at timestamptz;
ALTER TABLE certificates ADD COLUMN revoke_reason text;

CREATE INDEX certificates_revoked_idx
    ON certificates (revoked_at)
    WHERE revoked_at IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS certificates_revoked_idx;
ALTER TABLE certificates DROP COLUMN IF EXISTS revoke_reason;
ALTER TABLE certificates DROP COLUMN IF EXISTS revoked_at;
```

Обновить `schema/schema.sql`, `sqlc generate`.
Статус `revoked` уже есть в CHECK; `revoked_at` фиксирует факт и время.

## 2. Импорт — `internal/certificates/import.go`

```go
type ImportRequest struct {
    OrgID   uuid.UUID
    TeamID  uuid.UUID
    CertPEM []byte
    KeyPEM  []byte
    ChainPEM []byte
    Password string // для PFX
    ActorType string
    ActorID   string
}

func (s *Service) Import(ctx context.Context, req ImportRequest) (ImportResult, error)
```

Правила:

- вход: PEM (`cert` + `key`, `chain` опционально) или PFX/P12 (`password`);
  определять по содержимому (PEM-заголовок vs DER);
- PFX: `software.sslmate.com/src/go-pkcs12` — `DecodeChain`; извлечь cert,
  chain, private key;
- ключ: PKCS#8/PKCS#1/EC; проверить соответствие сертификату
  (переиспользовать `verifyKeyMatchesCertificate`);
- проверки: срок `not_after > now`, иначе `certificate_expired`;
  SAN/CN непустые; ключ не пустой;
- классификация:
  - self-signed: `cert.CheckSignatureFrom(cert) == nil`;
  - EV: policy OID `2.23.140.1.1`;
  - OV: `2.23.140.1.2.2`;
  - DV: `2.23.140.1.2.1`;
  - иначе DV (для публичных CA);
- сохранить в транзакции:
  - `private_keys` (шифрованный ключ, DEK/KEK),
  - `certificates` (`source=import`, `issuer_id=NULL`, `status=active`,
    `validation_type`, `not_before/after`, `serial`, `fingerprint_sha256`,
    `key_algorithm`, `next_renewal_at = not_after - lifetime/3`),
  - `certificate_versions` (`is_current=true`),
  - аудит `certificate.imported`;
- дубликат по `(org_id, fingerprint_sha256)` среди активных — 409
  `certificate_exists` (или вернуть существующий, но явно опиши выбор);
- импорт не вызывает ACME и не требует DNS-кредов.

## 3. Отзыв

`acme.Client` расширить:

```go
type RevokeRequest struct {
    CertPEM      string
    Account      Account
    DirectoryURL string
    Reason       string
}

type Revoker interface {
    Revoke(ctx context.Context, req RevokeRequest) error
}
```

- lego: `client.Certificate.Revoke(ctx, certPEM)` с account/directory;
- ошибки маппить: already revoked → `revoked` (идемпотентно), rate limit →
  `acme_rate_limited`, иначе `acme_failed`.

`certificates.Service.Revoke`:

```go
func (s *Service) Revoke(ctx context.Context, orgID, certificateID uuid.UUID, reason string) (Certificate, error)
```

- загрузить сертификат организации + текущую версию;
- если `status=revoked` → 409 `certificate_already_revoked`;
- если `source=import` или `issuer_id IS NULL` — только локальная отметка
  (ACME не вызывается);
- иначе: issuer + account, расшифровать ключ аккаунта, вызвать `Revoke`;
- при успехе: `status=revoked`, `revoked_at=now()`, `revoke_reason`, аудит
  `certificate.revoked`; при ошибке ACME статус не менять;
- `is_current` версии оставить (история), но новые продления запрещены.

API: `POST /api/v1/certificates/{id}/revoke` `{reason?}` → 200 карточка;
ошибки 404/409/502.

## 4. Экспорт PFX/JKS

Текущий `GET /certificates/{id}/download` отдаёт PEM-zip. Добавить:

```go
type ExportRequest struct {
    Format   string // pem | pfx | jks
    Password string
    Alias    string
}
func (s *Service) Export(ctx context.Context, orgID, certificateID uuid.UUID, req ExportRequest) (ExportResult, error)
```

- `pem`: zip с `cert.pem`, `chain.pem`, `key.pem` (как сейчас);
- `pfx`: `pkcs12.Encode` (modern), `Content-Type: application/x-pkcs12`,
  имя файла `<primary>.pfx`; пароль обязателен (мин. 8 символов);
- `jks`: `github.com/pavlo-v-chernykh/keystore-go/v4` (согласован для задачи),
  alias по умолчанию `cms`; `application/x-java-keystore`;
- ключ расшифровывается только в памяти; `Cache-Control: no-store`;
- аудит `certificate.downloaded` с `format` (без пароля).

API: `POST /api/v1/certificates/{id}/export` (JSON) → бинарный ответ.
`GET /download` оставить для PEM (обратная совместимость).

## 5. API

| Метод | Путь | Scope | Примечание |
|---|---|---|---|
| POST | `/api/v1/certificates/import` | `cert:issue` | multipart: cert, key, chain, password, team_id |
| POST | `/api/v1/certificates/{id}/revoke` | `cert:issue` | `{reason?}` |
| POST | `/api/v1/certificates/{id}/export` | `cert:download` | `{format, password, alias}` |

- `org_id` из principal; team — организации;
- размер загрузки ≤ 5 MiB (`http.MaxBytesReader`);
- ошибки RFC 9457: `invalid_certificate`, `certificate_expired`,
  `certificate_exists`, `certificate_already_revoked`, `invalid_password`;
- OpenAPI обновить.

## 6. UI

- `/certificates/import` — форма: команда, файлы cert/key/chain, password
  (для PFX), кнопка Import; ошибки рендерятся;
- карточка сертификата:
  - кнопка Revoke (confirm, поле reason),
  - Export: select формата + password (для pfx/jks) + alias,
  - для импортированных — бейдж «imported», revoke только локальный;
- список: фильтр по `source`, статус revoked;
- навигация: «Импорт сертификата».

## 7. Тесты

- `internal/certificates/import_test.go`:
  - импорт self-signed PEM, DV-подобного, PFX;
  - несоответствие ключа → 400;
  - истёкший → `certificate_expired`;
  - дубликат fingerprint → 409;
  - ключ в БД зашифрован, `source=import`, версия current.
- `revoke_test.go` (фейковый ACME):
  - ACME-сертификат → Revoke вызван, статус revoked;
  - импортированный → ACME не вызван;
  - повторный revoke → 409;
  - ошибка ACME → статус не меняется.
- `export_test.go`:
  - PFX декодируется `pkcs12.DecodeChain`, ключ совпадает;
  - JKS читается `keystore-go`;
  - PEM-zip содержит 3 файла;
  - audit `certificate.downloaded` с форматом.
- API/UI тесты: импорт, revoke, export, `no-store`, 403/404.
- Интеграционные — `CMS_TEST_DB_DSN`.

## 8. Документация

- `docs/tasks/stage-1.md`: 1.4.
- `README.md`: примеры `curl` import/revoke/export.
- `docs/dev-setup.md`: импорт самоподписанного, проверка PFX/JKS.
- `AGENTS.md`: добавить `keystore-go` в стек (согласовано).

## Ограничения

- Новые зависимости: `github.com/pavlo-v-chernykh/keystore-go/v4`
  (согласовано); `go-pkcs12` уже есть.
- Не менять миграции 00001–00007; только 00008.
- Не логировать ключи и пароли; ответы с ключами — `no-store`.
- Один PR ≤ 400 строк; разбей:
  - 1.4a: миграция + импорт + тесты;
  - 1.4b: revoke (ACME + локальный) + API;
  - 1.4c: export PFX/JKS + UI + тесты.
- Если не влезает — остановись после 1.4a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
go run ./cmd/cms migrate up
```

Ручной сценарий: импортировать self-signed, скачать PFX и открыть его,
экспортировать JKS, отозвать ACME-сертификат и проверить статус/аудит.

## Формат ответа

1. План (7–9 пунктов).
2. Файлы и миграция 00008.
3. Код/дифф, SQL, sqlc.
4. Вывод проверок.
5. Риски: классификация DV/OV/EV, revoke для импортированных, пароли в экспорте.
