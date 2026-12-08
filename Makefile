# CipherSight — developer entry points. Everything runs offline once Go modules and npm packages are cached.
SHELL        := /bin/bash
VERSION      ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS      := -s -w -X github.com/kaanbozbek/ciphersight/internal/app.Version=$(VERSION)
GO           ?= go
NPM          ?= npm
BIN          := bin/ciphersight
DATA_DIR     ?= .ciphersight-data
DEMO_ADDR    ?= 127.0.0.1:8080

.PHONY: help dev dev-api dev-web web build test test-go test-web lint lint-go lint-web e2e demo bench rules-test docker clean

help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-12s %s\n", $$1, $$2}'

web/node_modules: web/package.json web/package-lock.json
	cd web && $(NPM) ci --no-audit --no-fund
	@touch web/node_modules

web: web/node_modules ## Build the web UI into web/dist (embedded into the binary)
	cd web && $(NPM) run build

build: web ## Build the single binary (UI embedded) into bin/
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/ciphersight

dev: ## Run API (demo data) and Vite dev server with /api proxy
	@echo "API on http://$(DEMO_ADDR) · UI on http://127.0.0.1:5173"
	@trap 'kill 0' EXIT; \
	  $(GO) run ./cmd/ciphersight serve --demo --data-dir $(DATA_DIR) --addr 127.0.0.1:8080 & \
	  (cd web && $(NPM) run dev -- --host 127.0.0.1) & \
	  wait

test: test-go test-web ## Run all unit/integration tests

test-go: ## Go tests (includes rule-pack self-tests, schema validation, security negatives)
	$(GO) test ./...

test-web: web/node_modules ## Type-check the web UI
	cd web && $(NPM) run typecheck

rules-test: ## Run every rule's inline positive/negative tests
	$(GO) run ./cmd/ciphersight rules test

lint: lint-go lint-web ## Lint Go and web code

lint-go:
	@test -z "$$(gofmt -l cmd internal rules policies web/embed.go)" || (gofmt -l cmd internal rules policies web/embed.go; echo 'gofmt needed'; exit 1)
	$(GO) vet ./...

lint-web: web/node_modules
	cd web && $(NPM) run lint

e2e: build ## Playwright end-to-end test against a fresh demo server
	cd web && $(NPM) run e2e

demo: build ## Build, generate the synthetic demo repo, scan it and serve the UI on $(DEMO_ADDR)
	@echo "Open http://$(DEMO_ADDR) (synthetic demo data only)"
	./$(BIN) serve --demo --data-dir $(DATA_DIR) --addr $(DEMO_ADDR)

bench: build ## Measure scan time/memory on the demo repo and on this repository
	./scripts/bench.sh

docker: ## Build the container image (requires a Docker daemon)
	docker build -t ciphersight:$(VERSION) .

clean: ## Remove build output and local data
	rm -rf bin $(DATA_DIR) web/test-results web/playwright-report
	find web/dist -mindepth 1 ! -name .gitkeep -delete 2>/dev/null || true
