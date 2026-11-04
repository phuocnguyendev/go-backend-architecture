SHELL := /bin/bash
.DEFAULT_GOAL := help

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

MIGRATIONS_DIR := migrations

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

## ---------------------------------------------------------------- build ---

.PHONY: build
build: ## Build all four binaries
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/api ./cmd/api
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/worker ./cmd/worker
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/migrate ./cmd/migrate
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/seed ./cmd/seed

.PHONY: run
run: ## Run the api locally
	go run ./cmd/api

.PHONY: run-worker
run-worker: ## Run the outbox relay locally
	HTTP_ADMIN_PORT=9091 go run ./cmd/worker

.PHONY: seed
seed: ## Create the first administrator (email=... required)
	@test -n "$(email)" || (echo "usage: make seed email=admin@example.com" && exit 1)
	go run ./cmd/seed -email "$(email)"

.PHONY: tidy
tidy: ## Sync go.mod/go.sum
	go mod tidy

## ----------------------------------------------------------------- test ---

.PHONY: test
test: ## Run unit tests only (fast; no containers)
	go test -race -short -count=1 ./...

.PHONY: test-integration
test-integration: ## Run every test including Testcontainers suites
	go test -race -count=1 -timeout=10m ./...

.PHONY: cover
cover: ## Produce a coverage report
	go test -race -short -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -func=coverage.out | tail -1
	go tool cover -html=coverage.out -o coverage.html

## ---------------------------------------------------------------- checks ---

.PHONY: lint
lint: ## Run golangci-lint
	golangci-lint run ./...

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: vuln
vuln: ## Scan dependencies for known vulnerabilities
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

.PHONY: check
check: vet lint test ## Everything CI runs on a pull request

## ------------------------------------------------------------ migrations ---

# Example: make migration name=add_user_phone
.PHONY: migration
migration: ## Create a new migration pair (name=...)
	@test -n "$(name)" || (echo "usage: make migration name=add_something" && exit 1)
	go run -mod=mod github.com/golang-migrate/migrate/v4/cmd/migrate@latest \
		create -ext sql -dir $(MIGRATIONS_DIR) -seq $(name)

.PHONY: migrate-up
migrate-up: ## Apply all pending migrations
	go run ./cmd/migrate up

.PHONY: migrate-down
migrate-down: ## Roll back one migration (local only)
	go run ./cmd/migrate down 1

.PHONY: migrate-version
migrate-version: ## Print the current schema version
	go run ./cmd/migrate version

## ----------------------------------------------------------------- infra ---

.PHONY: up
up: ## Start postgres and redis
	docker compose up -d postgres redis

.PHONY: up-all
up-all: ## Start every service including tracing and messaging
	docker compose --profile observability --profile messaging up -d

.PHONY: down
down: ## Stop all services
	docker compose down

.PHONY: reset-db
reset-db: ## Drop and recreate the local database
	docker compose down -v postgres
	docker compose up -d postgres
	@until docker compose exec -T postgres pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done
	$(MAKE) migrate-up

.PHONY: logs
logs: ## Tail the api logs
	docker compose logs -f api

## ------------------------------------------------------------------ docs ---

.PHONY: swagger
swagger: ## Regenerate the OpenAPI document from annotations
	go run github.com/swaggo/swag/cmd/swag@latest init \
		-g cmd/api/main.go -o api/openapi --parseDependency --parseInternal
