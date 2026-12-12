APP := cms
GO ?= go

# Все кэши и временные файлы — внутри проекта (см. AGENTS.md §3.1).
export GOCACHE ?= $(CURDIR)/.cache/go-build
export GOMODCACHE ?= $(CURDIR)/.cache/go-mod
export GOTMPDIR ?= $(CURDIR)/.tmp
export GOBIN ?= $(CURDIR)/.tools/bin

# Load local .env if present (gitignored) and export to recipes.
ifneq (,$(wildcard .env))
include .env
export
endif

DB_DSN ?= $(or $(CMS_DB_DSN),postgres://cms:cms@localhost:5432/cms?sslmode=disable)
BASE_URL ?= http://127.0.0.1:8080
GOLANGCI ?= golangci-lint
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
  -X cms/internal/version.Version=$(VERSION) \
  -X cms/internal/version.Commit=$(COMMIT) \
  -X cms/internal/version.Date=$(DATE)

ifeq ($(OS),Windows_NT)
SMOKE ?= pwsh -NoProfile -File ./scripts/smoke.ps1
else
SMOKE ?= bash ./scripts/smoke.sh
endif

.PHONY: help build run test test-race cover lint vet fmt tidy migrate-up migrate-down migrate-status metrics sqlc dev-kek smoke check-regru docker-build docker-up docker-down ci clean

help: ## Показать цели
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-20s %s\n", $$1, $$2}'

build: ## Собрать бинарник в bin/cms
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP) ./cmd/cms

run: ## Запустить локально
	$(GO) run ./cmd/cms

test: ## Тесты
	$(GO) test ./...

test-race: ## Тесты с -race (нужен gcc/cgo)
	$(GO) test -race ./...

cover: ## Покрытие
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

lint: ## golangci-lint
	$(GOLANGCI) run

vet: ## go vet
	$(GO) vet ./...

fmt: ## Форматирование
	gofmt -w .
	@command -v goimports >/dev/null 2>&1 && goimports -w . || true

tidy: ## go mod tidy
	$(GO) mod tidy

migrate-up: ## Применить миграции (goose встроен в cms)
	$(GO) run ./cmd/cms migrate up -dsn "$(DB_DSN)"

migrate-down: ## Откатить последнюю миграцию
	$(GO) run ./cmd/cms migrate down -dsn "$(DB_DSN)"

migrate-status: ## Показать применённые миграции
	$(GO) run ./cmd/cms migrate status -dsn "$(DB_DSN)"

metrics: ## Метрики Prometheus локального сервиса
	curl -s $(BASE_URL)/metrics

sqlc: ## Генерация кода sqlc
	sqlc generate

docker-build: ## Собрать Docker-образ
	docker build -t $(APP):$(VERSION) \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg DATE=$(DATE) .

dev-kek: ## Создать dev-KEK в .secrets/kek.key (идемпотентно)
	$(GO) run ./cmd/cms gen-kek -out .secrets/kek.key

smoke: ## Smoke-тест запущенного сервиса (BASE_URL)
	$(SMOKE)

check-regru: ## Проверить доступ к API reg.ru по .env (PowerShell)
	pwsh -NoProfile -File ./scripts/check-regru.ps1

docker-up: dev-kek ## Postgres, миграции и CMS в compose
	docker compose up -d --build

docker-down: ## Остановить dev-окружение и удалить volumes
	docker compose down -v

ci: tidy vet lint test-race build ## Полный прогон перед PR

clean: ## Очистка артефактов
	rm -rf bin coverage.out coverage.html
