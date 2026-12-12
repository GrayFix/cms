# Промпт: задача 0.4 (модель ошибок RFC 9457)

Скопировать целиком в DeepSeek. Задача выполняется после 0.2–0.3.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **0.4** из `docs/tasks/stage-0.md` — единая модель ошибок.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила проекта, стек, запреты.
- `docs/tasks/stage-0.md` — задача 0.4.
- `api/openapi.yaml` — в ответах уже используется `application/problem+json`
  (схема `Problem`); файл не переписывай.
- `internal/httpapi/` — результат 0.2–0.3: router, requestid, logging, health.
- `cmd/cms/main.go` — сборка приложения.

## Что уже есть (после 0.2–0.3)

- `internal/httpapi/router.go`: chi + huma, `/healthz`, `/readyz`, `/api/v1/openapi.json`.
- `internal/httpapi/requestid.go`: `RequestIDFromContext(ctx) string`.
- `internal/httpapi/logging.go`: access-лог.
- Временные 404/405 отдают JSON `{"title":"...","status":...}` — их нужно заменить.

## Цель

Единая модель ошибок в формате RFC 9457 (`application/problem+json`) с
машиночитаемым `code`, маппингом доменных ошибок и тестами.

## Требуемый дизайн

### 1. Доменные ошибки — `internal/domain/errors.go`

```go
package domain

type Kind int

const (
    KindUnknown Kind = iota
    KindValidation
    KindUnauthorized
    KindForbidden
    KindNotFound
    KindConflict
)

type FieldError struct {
    Field   string
    Message string
}

type Error struct {
    Kind    Kind
    Code    string       // machine-readable, например "domain_not_assigned"
    Message string       // человекочитаемое описание
    Fields  []FieldError // для validation
}

func (e *Error) Error() string
func (e *Error) Is(target error) bool // сравнение по Kind
```

Требования:

- `errors.Is(err, domain.ErrNotFound)` должен работать для любой ошибки того же
  `Kind`, в том числе обёрнутой через `fmt.Errorf("...: %w", err)`.
- `errors.As(err, &domainErr)` должен извлекать `*domain.Error`.
- Сентинелы: `ErrValidation`, `ErrUnauthorized`, `ErrForbidden`, `ErrNotFound`,
  `ErrConflict` (у сентинелов `Code` пустой — код по умолчанию подставит HTTP-слой).
- Конструкторы:
  ```go
  func New(kind Kind, code, message string) *Error
  func Validation(fields ...FieldError) *Error
  func NotFound(code, message string) *Error
  func Conflict(code, message string) *Error
  func Forbidden(code, message string) *Error
  func Unauthorized(code, message string) *Error
  ```
- `Error()` возвращает `Message`, если он задан, иначе разумный текст по `Kind`.
- Не добавляй глобальное изменяемое состояние; сентинелы не должны мутироваться.

### 2. HTTP-слой — `internal/httpapi/problem.go`

```go
type ProblemField struct {
    Field   string `json:"field"`
    Message string `json:"message"`
}

type Problem struct {
    Type      string         `json:"type"`             // "about:blank"
    Title     string         `json:"title"`
    Status    int            `json:"status"`
    Detail    string         `json:"detail,omitempty"`
    Code      string         `json:"code"`
    RequestID string         `json:"request_id,omitempty"`
    Errors    []ProblemField `json:"errors,omitempty"` // field/message
}

func ProblemFor(r *http.Request, err error) Problem
func WriteProblem(w http.ResponseWriter, p Problem)
func WriteError(w http.ResponseWriter, r *http.Request, err error)
```

`ProblemField` — отдельный тип HTTP-слоя; `domain.FieldError` не должен знать про JSON.
При маппинге сконвертируй `Fields` в `[]ProblemField`.

Маппинг:

| Kind | HTTP | code по умолчанию | title |
|---|---|---|---|
| Validation | 400 | `validation_failed` | Bad Request |
| Unauthorized | 401 | `unauthorized` | Unauthorized |
| Forbidden | 403 | `forbidden` | Forbidden |
| NotFound | 404 | `not_found` | Not Found |
| Conflict | 409 | `conflict` | Conflict |
| Unknown/прочее | 500 | `internal_error` | Internal Server Error |

Правила:

- Если у `*domain.Error` задан `Code` — он имеет приоритет над дефолтным.
- `Detail` для 500 — всегда обобщённый текст (`"internal error"`), без `err.Error()`,
  чтобы не утекали внутренние детали.
- `RequestID` берётся из `RequestIDFromContext(r.Context())`, если есть.
- `Type` — `"about:blank"`.
- `Content-Type: application/problem+json; charset=utf-8`.
- `WriteProblem` пишет статус и JSON; ошибка кодирования не должна паниковать
  (залогируй через `slog` и заверши ответ).
- `WriteError` = `WriteProblem(w, ProblemFor(r, err))`.
- В `router.go` заменить временные 404/405 на `WriteProblem` с
  `Problem{Status: 404, Title: "Not Found", Code: "not_found"}` и аналогично 405.

### 3. Тесты

`internal/domain/errors_test.go`:

- `errors.Is` для каждого сентинела;
- обёрнутая ошибка (`fmt.Errorf("%w")`) сохраняет `Is`;
- `errors.As` извлекает `*domain.Error`, `Code` и `Fields` сохраняются;
- специфичный `NotFound("certificate_not_found", ...)` не равен `ErrConflict`.

`internal/httpapi/problem_test.go` (табличный, `httptest`):

- validation → 400, `validation_failed`, `errors` содержит field/message;
- unauthorized → 401; forbidden → 403; not found → 404; conflict → 409;
- специфичный код (`domain_not_assigned`) сохраняется;
- неизвестная ошибка → 500, `internal_error`, `detail` не содержит исходный текст;
- `Content-Type` — `application/problem+json; charset=utf-8`;
- `request_id` попадает в тело, если есть в контексте (использовать middleware 0.2);
- 404 и 405 роутера отдают `application/problem+json`.

## Не входит

- аутентификация и PAT (0.8);
- CRUD-хэндлеры (0.11);
- логирование ошибок в БД/аудит (0.9);
- изменения `api/openapi.yaml`, миграций, схемы БД.

## Ограничения

- Без новых зависимостей.
- Не менять поведение `/healthz`, `/readyz`, `/api/v1/openapi.json`.
- Не логировать секреты и тексты внутренних ошибок в ответе.
- Один PR ≤ 400 строк.

## Проверка (выполнить и показать вывод)

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

Ожидается: всё зелёное, `gofmt -l` пуст. `go test -race` на Windows без gcc не запускай.

## Формат ответа

1. Краткий план (5–7 пунктов).
2. Список файлов.
3. Код/дифф.
4. Вывод проверок.
5. Что осталось (например, подключение `WriteError` в будущих хэндлерах 0.11).
