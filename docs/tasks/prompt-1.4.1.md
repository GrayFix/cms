# Промпт: задача 1.4.1 — страница issuer'ов и выбор CA

Скопировать целиком в DeepSeek. Выполнять после 1.3.1 (и до/после 1.4).

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **1.4.1**: создание issuer'ов через UI/API и выбор issuer'а
в форме выпуска вместо текстового ввода.

## Контекст (прочитай до кода)

- `AGENTS.md`, `docs/domain.md`, `docs/architecture.md`.
- `../TZ-cert-service.md` — F1.4, F1.9, F7.2 (страница issuer'ов добавлена).
- `migrations/` (таблица `issuers` уже есть), `schema/schema.sql`.
- `internal/certificates/issuer.go` — `InitIssuer`.
- `internal/certificates/catalog.go` — `ListIssuers`.
- `internal/httpapi/`, `internal/web/`, `internal/web/templates/certificate_new.html`.

## Что уже есть

- CLI `cms issuer init -org ... [-staging] [-name] [-email]` идемпотентно
  создаёт issuer + ACME-аккаунт.
- `InitIssuer` поддерживает только LE prod/staging; custom ACME не типизирован.
- `ListIssuers(orgID)` есть в сервисе, но API/UI его не используют.
- В форме выпуска issuer вводится текстом (`<input name="issuer">`).

## Цель

1. API `/api/v1/issuers`: список и создание (LE prod/staging, custom ACME).
2. UI `/issuers`: список + форма создания; аудит.
3. В форме выпуска — `<select name="issuer">` из issuer'ов организации.
4. Секреты ACME-аккаунта наружу не отдаются.

## 1. Расширить `InitIssuer`

```go
type InitIssuerRequest struct {
    OrgID        uuid.UUID
    Name         string
    Type         string // letsencrypt | letsencrypt_staging | custom_acme | stepca
    Email        string
    Staging      bool   // legacy: если Type пуст
    DirectoryURL string
}
```

- `Type` по умолчанию: `letsencrypt`, если `Staging` → `letsencrypt_staging`;
- `custom_acme`/`stepca` требуют `DirectoryURL`;
- для `custom_acme` сохранять `type=custom_acme` и `config.directory_url`;
- для LE игнорировать пользовательский URL, если он не staging/prod;
- валидация:
  - name: `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$` (или короче, но без пробелов);
  - email — как сейчас;
  - directory URL — только `https://`, без userinfo, без localhost/private IP;
  - опционально `CMS_ACME_ALLOWED_DIRECTORY_HOSTS` (csv) — allowlist для custom;
- идемпотентность: существующий issuer с тем же именем возвращается;
  если тип/URL отличаются — 409 `issuer_conflict` (не перезаписывать);
- ACME-аккаунт регистрируется и шифруется, как сейчас;
- аудит `issuer.created` (actor, org, name, type; без ключей).

## 2. API

| Метод | Путь | Права | Ответ |
|---|---|---|---|
| GET | `/api/v1/issuers` | `admin` | `{items:[{id,name,type,directory_url,created_at}]}` |
| POST | `/api/v1/issuers` | `admin` | 201 `{id,name,type,directory_url}` |
| GET | `/api/v1/issuers/{id}` | `admin` | карточка |

- `org_id` из principal; platform_admin может передать `org_id` в теле;
- `directory_url` берётся из `issuers.config` (jsonb), не из секретов;
- ошибки: `validation_failed`, `issuer_conflict`, `issuer_not_found`;
- OpenAPI обновить.

## 3. UI

### `/issuers`

- список: name, type, directory URL, created; для platform_admin — группировка
  по организациям;
- форма создания:
  - организация (select, platform_admin),
  - name,
  - type: `Let's Encrypt`, `Let's Encrypt staging`, `Custom ACME`, `step-ca`;
  - email,
  - directory URL (показывать для custom/stepca, required),
  - submit;
- `POST /issuers` → создание, PRG на `/issuers`;
- ошибки рендерятся, ключи/секреты не показываются;
- навигация: «Issuer'ы» / «CA».

### Форма выпуска

- заменить `<input name="issuer">` на:
  ```html
  <select name="issuer">
    {{range .Data.Issuers}}
      <option value="{{.Name}}" {{if eq .Name $.Data.Issuer}}selected{{end}}>
        {{.Name}} ({{.Type}})
      </option>
    {{end}}
  </select>
  ```
- данные `Issuers` загружать через `ListIssuers(orgID)`; если список пуст —
  показать ссылку «Создать issuer» и заблокировать submit;
- при выборе custom/stepca ничего дополнительно вводить не нужно — конфиг уже
  сохранён в issuer.

## 4. Сервис/репозиторий

- `ListIssuers` уже есть; добавить `GetIssuer(ctx, orgID, id)` при необходимости;
- API DTO: `directory_url` парсить из `config` (`issuerDirectoryURL` уже есть,
  сделать экспортируемым или локальный парсер в httpapi);
- `InitIssuer` не должен создавать дубликат ACME-аккаунта при существующем
  issuer;
- CLI `cms issuer init` расширить `-type` (опционально), чтобы использовать
  тот же код; поведение по умолчанию не менять.

## 5. Тесты

- `internal/certificates/issuer_test.go`:
  - LE prod/staging типы;
  - custom_acme с https URL;
  - custom с http/localhost/private IP → 400;
  - повторный init идемпотентен; другой тип с тем же именем → 409;
  - аккаунт зашифрован (`KekID` заполнен), ключ не в ответе.
- `internal/httpapi/issuers_test.go`: list/create, 403 без scope, 404 чужой org,
  секретов в JSON нет.
- `internal/web/issuers_test.go`: страница, форма, создание; в
  `certificate_new` есть `<select name="issuer">`, text input отсутствует.
- Интеграционные — `CMS_TEST_DB_DSN`.

## 6. Документация

- `docs/tasks/stage-1.md`: 1.4.1.
- `README.md`: `cms issuer init`, UI `/issuers`.
- `docs/dev-setup.md`: создание issuer через UI и CLI; custom ACME.
- TZ F7.2 уже обновлён.

## Ограничения

- Новых зависимостей нет.
- Миграции не нужны (`issuers`/`acme_accounts` уже есть).
- Не отдавать `account_key_enc`, `kek_id`, `registration_url` в списке.
- Создание issuer регистрирует ACME-аккаунт (сеть) — таймаут и понятная ошибка.
- Один PR ≤ 400 строк; разбей:
  - 1.4.1a: InitIssuer type/validation + API;
  - 1.4.1b: UI `/issuers` + select в форме выпуска + тесты.
- Если не влезает — остановись после 1.4.1a.

## Проверка

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

Ручной сценарий: `/issuers` → создать LE staging и custom ACME; в форме
выпуска выбрать issuer из списка; проверить, что в ответах нет ключей.

## Формат ответа

1. План (6–8 пунктов).
2. Файлы.
3. Код/дифф, OpenAPI.
4. Вывод проверок.
5. Риски: SSRF для custom ACME, идемпотентность, права org_admin.
