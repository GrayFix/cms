# Промпт: задача 0.12 (проверка поставки)

Скопировать целиком в DeepSeek. Выполнять после 0.10–0.11.

---

Ты — senior Go-разработчик в проекте CMS (Certificate Management Service).
Выполни задачу **0.12** из `docs/tasks/stage-0.md` — воспроизводимая поставка.

## Контекст (прочитай до кода)

- `AGENTS.md` — правила, стек, запреты.
- `docs/tasks/stage-0.md` — задача 0.12.
- `Dockerfile`, `docker-compose.yml`, `Makefile`, `.github/workflows/ci.yml`.
- `docs/dev-setup.md`, `README.md`.
- `cmd/cms/main.go` — команды `serve`, `migrate`, `version`.

## Что уже есть

- Приложение собирается, тесты зелёные, миграции встроены в бинарник.
- `Dockerfile` — multi-stage, distroless, но без аргументов версии и без `.dockerignore`.
- `docker-compose.yml` — только `postgres`, `pebble`, `mailpit`; приложения и миграций нет.
- CI: lint, test, build, vuln; сборки образа и smoke-теста нет.
- `CMS_KEK_FILE` обязателен в конфиге, но файла для dev нет.

## Цель

`docker compose up` поднимает Postgres, применяет миграции и запускает CMS;
smoke-тест проверяет health/openapi/metrics/401; CI собирает образ.

## 1. `.dockerignore`

Создать в корне:

```
.git
.github
bin
dist
coverage.out
coverage.html
*.log
.gocache
.gomodcache
.gotmp
.gobin
.tools
.secrets
cms-test.exe
```

Без него `COPY . .` затянет гигабайты кэшей.

## 2. Dockerfile

- Multi-stage: `golang:1.25-alpine` (или актуальный тег под `go.mod`) → distroless static nonroot.
- Аргументы сборки:
  ```dockerfile
  ARG VERSION=dev
  ARG COMMIT=none
  ARG DATE=unknown
  ```
- Линковка:
  ```
  -X cms/internal/version.Version=$VERSION
  -X cms/internal/version.Commit=$COMMIT
  -X cms/internal/version.Date=$DATE
  ```
- `CGO_ENABLED=0`, `-trimpath`.
- `COPY go.mod go.sum ./`, `go mod download`, затем исходники.
- Non-root пользователь (distroless `nonroot`), `EXPOSE 8080`.
- `ENTRYPOINT ["/cms"]`, без `CMD` (команда задаётся в compose).

## 3. `cms gen-kek`

Небольшая команда для dev-ключа (stdlib):

- `cms gen-kek -out .secrets/kek.key`;
- 32 случайных байта (`crypto/rand`), файл с правами `0600`;
- если файл уже есть — сообщить и выйти с кодом 0 (идемпотентно),
  `-force` перезаписывает;
- директорию создавать.
- Добавить в `cmd/cms` (отдельный файл), подключить в диспетчер команд.

Это нужно, чтобы `CMS_KEK_FILE` указывал на реальный файл, а не на заглушку.

## 4. `docker-compose.yml`

Добавить сервисы, не удаляя существующие:

```yaml
  migrate:
    build: .
    command: ["/cms", "migrate", "up"]
    environment:
      CMS_DB_DSN: postgres://cms:cms@postgres:5432/cms?sslmode=disable
    depends_on:
      postgres:
        condition: service_healthy

  app:
    build: .
    command: ["/cms", "serve"]
    environment:
      CMS_HTTP_ADDR: ":8080"
      CMS_DB_DSN: postgres://cms:cms@postgres:5432/cms?sslmode=disable
      CMS_KEK_FILE: /secrets/kek.key
    ports:
      - "8080:8080"
    volumes:
      - ./.secrets:/secrets:ro
    depends_on:
      migrate:
        condition: service_completed_successfully
```

- `migrate` не требует `CMS_KEK_FILE` (команда миграций не грузит серверный конфиг).
- `app` ждёт успешного завершения миграций.
- `.secrets/kek.key` создаётся `make dev-kek` до `docker compose up`.

## 5. `scripts/smoke.sh` и `scripts/smoke.ps1`

Проверки (с ретраями на старт, до 60 секунд):

- `GET /healthz` → 200, тело `ok`;
- `GET /readyz` → 200;
- `GET /api/v1/openapi.json` → 200, JSON содержит `"openapi"`;
- `GET /metrics` → 200, содержит `cms_http_requests_total`;
- `GET /api/v1/organizations` без токена → 401;
- при ошибке — печать кода/тела и exit 1.

`BASE_URL` — переменная, по умолчанию `http://127.0.0.1:8080`.

## 6. Makefile

- `dev-kek`: `go run ./cmd/cms gen-kek -out .secrets/kek.key`;
- `docker-up`: `dev-kek`, затем `docker compose up -d --build`;
- `docker-down`: `docker compose down -v`;
- `smoke`: `./scripts/smoke.sh` (на Windows — `pwsh ./scripts/smoke.ps1`);
- `docker-build`: с `--build-arg VERSION=$(VERSION)`.

## 7. CI

Добавить job `docker` (ubuntu):

- checkout, setup-go;
- `docker build -t cms:ci .`;
- `mkdir -p .secrets && head -c 32 /dev/urandom > .secrets/kek.key`;
- `docker compose up -d --build`;
- `./scripts/smoke.sh`;
- при падении — `docker compose logs`;
- всегда — `docker compose down -v`.

Не дублировать lint/test: они уже есть отдельными job.

## 8. Документация

- `README.md`: быстрый старт через compose (`make dev-kek`, `make docker-up`, `make smoke`), таблица переменных, миграции.
- `docs/dev-setup.md`: раздел Docker, отличия от локального запуска.
- `docs/tasks/stage-0.md`: отметить 0.12 выполненной.
- `.gitignore`: добавить `.secrets/`.

## 9. Проверка

```bash
make dev-kek
docker build -t cms:dev .
docker compose up -d --build
./scripts/smoke.sh
docker compose down -v
```

Плюс:

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

Ожидается: образ собирается, compose поднимается, smoke зелёный, контейнер
работает non-root.

## Ограничения

- Новых runtime-зависимостей нет; `gen-kek` — stdlib.
- Секреты не коммитить: `.secrets/` в `.gitignore`, ключ только локально/в CI.
- Не менять миграции и API.
- Не удалять `pebble`/`mailpit` из compose (пригодятся на этапе 1).
- Один PR ≤ 400 строк.

## Формат ответа

1. План (5–7 пунктов).
2. Файлы.
3. Код/дифф (Dockerfile, compose, скрипты, CI, gen-kek).
4. Вывод проверок (включая smoke).
5. Риски: что осталось (например, HA, TLS для самого CMS).
