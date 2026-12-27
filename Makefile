# Everything runs in containers. The host needs Docker with the Compose plugin, make and bash.
SHELL := /bin/bash
# Through bash, because a file system or an archive can lose the mark that makes a script executable.
GO    := bash scripts/go.sh
TOOLS := GO_IMAGE=gatehouse-tools:local $(GO)
LINT  := GO_IMAGE=golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93 $(GO) golangci-lint
CHECK := docker compose --progress quiet -f scripts/compose.yaml run --rm -T --interactive=false
STACK := docker compose -f deploy/compose/compose.yaml

PKG      ?= ./...
PART     ?= 1/1
FUZZTIME ?= 10s
LOAD     ?= capacity
JOBS     ?= 4
VERSION  ?= dev
export GATEHOUSE_VERSION ?= $(VERSION)
export GATEHOUSE_COMMIT  ?= $(shell git describe --always --dirty --exclude '*' 2>/dev/null || echo unknown)

.PHONY: help up down tools generate check-generate fmt fmt-check vet lint lint-files neutral vuln env env-down test test-short screens \
	fuzz conformance load image scan stack-check clients-check restore-check chart cluster-check cluster-failures ci

help: ## Show this list
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | sort | awk -F ':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

up: ## Start the local stack; PROFILES="tools ha telemetry" adds parts of it
	$(STACK) $(addprefix --profile ,$(PROFILES)) up -d --build --wait

down: ## Remove the containers of the local stack and keep its data
	$(STACK) --profile '*' down

tools: ## Build the image with the code generators
	docker compose --progress quiet -f tools/compose.yaml build tools

generate: tools ## Run every code generator
	bash scripts/sqlc.sh
	$(TOOLS) sh -ec 'buf generate; templ generate -path internal'
	cp deploy/monitoring/rules.yaml deploy/monitoring/dashboards/*.json deploy/helm/gatehouse/files/monitoring/

check-generate: tools ## Fail when generated code is not up to date
	GO_DOCKER_ARGS="--tmpfs /work:exec,mode=1777" $(TOOLS) bash scripts/check-generate.sh /work

fmt: ## Format Go code
	$(LINT) fmt

fmt-check: ## Fail when Go code is not formatted
	$(LINT) fmt --diff

vet: ## Run go vet
	$(GO) go vet ./...

lint: ## Run the linters for Go
	$(LINT) run $(PKG)

lint-files: ## Check scripts, Dockerfiles, workflows and Compose files
	$(CHECK) shellcheck $$(git ls-files -co --exclude-standard '*.sh')
	$(CHECK) hadolint $$(git ls-files -co --exclude-standard '*Dockerfile')
	$(CHECK) actionlint -color
	$(CHECK) promtool check rules --lint=all deploy/monitoring/rules.yaml
	$(CHECK) promtool test rules deploy/monitoring/rules_test.yaml
	$(STACK) --profile '*' config --quiet
	CLIENTS_CHECK=/tmp docker compose -f deploy/compose/compose.yaml -f deploy/compose/check.yaml -f test/clients/compose.yaml \
	  --profile '*' config --quiet
	LOAD_DIR=/tmp docker compose -f deploy/compose/compose.yaml -f test/load/compose.yaml --profile '*' config --quiet
	docker compose -f test/services/compose.yaml --profile '*' config --quiet
	docker compose -f tools/compose.yaml --profile '*' config --quiet

neutral: ## Fail when a file refers to somebody's machine
	bash scripts/check-neutral.sh

vuln: tools ## Look for known vulnerabilities in the code that is really called
	$(TOOLS) govulncheck ./...

env: ## Start the services for integration tests
	bash scripts/test-env.sh up full

env-down: ## Stop them
	bash scripts/test-env.sh down

# With CI set, a test that needs a service fails when the service is missing instead of skipping itself.
test: env ## Run all tests with the race detector; PART=2/4 runs the second quarter of the packages
	GO_DOCKER_ARGS="-e CI=1" $(GO) bash scripts/test.sh $(PART) $(PKG)

test-short: ## Run the tests that need no service
	$(GO) go test -short $(PKG)

screens: env ## Open every page in a browser and check it; the pictures go to dist/screens
	GO_DOCKER_ARGS="-e CI=1" $(GO) go test -count=1 ./internal/ui/... ./test/browser/... ./test/oauth-browser/...

fuzz: env ## Run every fuzz test for FUZZTIME
	$(GO) bash scripts/fuzz.sh $(FUZZTIME) $(PART)

conformance: ## Run the official MCP conformance suite
	bash scripts/conformance.sh

# Its numbers say something only on a computer that does nothing else, so it is no part of CI.
load: ## Play a thousand apps against a stack of its own; LOAD="gateway -stage 500:60s" chooses the plan and the options
	bash test/load/run.sh start
	status=0; bash test/load/run.sh play $(LOAD) || status=$$?; bash test/load/run.sh stop; exit $$status

image: ## Build the images
	$(STACK) build certs datanode bridge

scan: image ## Write the bill of materials to dist/ and look for known vulnerabilities in the images
	bash scripts/scan.sh $(GATEHOUSE_VERSION)

stack-check: ## Start the whole stack under a name of its own and check it
	bash scripts/stack-check.sh $(GATEHOUSE_VERSION)

clients-check: ## Let the official MCP clients sign in to a stack of their own through OAuth
	bash scripts/clients-check.sh

restore-check: ## Lose an installation twice and bring it back from its backup, as docs/runbooks.md says
	bash scripts/restore-check.sh $(GATEHOUSE_VERSION)

chart: ## Check the Helm chart with every combination of values that matters
	bash scripts/cluster.sh tools
	VERSION=check docker compose -f test/cluster/compose.yaml config --quiet
	GO_DOCKER_ARGS="-e HELM=/src/dist/cluster/bin/helm" $(GO) go test -count=1 -run '^TestChart' ./deploy

cluster-check: ## Install the chart into a small cluster in containers and try it; PARTS="policies drain" runs only these after the first two
	bash scripts/cluster.sh test $(PARTS)

cluster-failures: ## Kill and cut off parts of an installation in such a cluster while many apps work, and attack it from inside. Takes more than an hour
	bash scripts/cluster.sh test-failures

# The parts that can run side by side do. Fuzzing and the stacks come later, because each of them uses the whole machine.
ci: ## Run everything that CI runs
	$(MAKE) tools env
	$(MAKE) -j$(JOBS) --keep-going --output-sync=target fmt-check vet lint lint-files neutral check-generate vuln conformance chart scan ci-test-1 ci-test-2
	$(MAKE) fuzz
	$(MAKE) stack-check
	$(MAKE) clients-check
	$(MAKE) restore-check
	$(MAKE) cluster-check PARTS="policies hardened upgrade rollback"

ci-test-%:
	$(MAKE) test PART=$*/2
