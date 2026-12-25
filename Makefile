# Everything runs in containers. The host needs Docker with the Compose plugin, make and bash.
SHELL := /bin/bash
GO    := scripts/go.sh
TOOLS := GO_IMAGE=gatehouse-tools:local scripts/go.sh
LINT_IMAGE := golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93
PKG   ?= ./...

.PHONY: help tools generate check-generate fmt lint vet vuln neutral test test-short fuzz env env-down

help: ## Show this list
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | sort | awk -F ':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

tools: ## Build the image with the code generators
	docker compose -f tools/compose.yaml build tools

generate: ## Run every code generator
	scripts/sqlc.sh
	$(TOOLS) sh -ec '[ ! -d proto ] || buf generate; templ generate -path internal'

check-generate: generate ## Fail when generated code is not up to date
	git diff --exit-code -- '*.pb.go' '*_templ.go' '*/db/*.go'

fmt: ## Format Go code
	GO_IMAGE=$(LINT_IMAGE) $(GO) golangci-lint fmt

lint: ## Run the linters
	GO_IMAGE=$(LINT_IMAGE) $(GO) golangci-lint run $(PKG)

vet: ## Run go vet
	$(GO) go vet ./...

vuln: ## Look for known vulnerabilities
	$(TOOLS) govulncheck ./...

neutral: ## Fail when a file refers to somebody's machine
	scripts/check-neutral.sh

env: ## Start the services for integration tests
	scripts/test-env.sh up full

env-down: ## Stop them
	scripts/test-env.sh down

test: env ## Run all tests with the race detector
	$(GO) go test -race $(PKG)

test-short: ## Run the tests that need no service
	$(GO) go test -short $(PKG)
