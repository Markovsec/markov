IMAGE        ?= markovsec/markov:local
CONTAINER    ?= markov-sidecar
OPENAPI_SPEC ?= internal/api/openapi.yaml
REPORT_DIR   ?= tmp

.PHONY: help fmt vet test test-race lint build docker-build docker-up docker-down docker-user readyz sighup report release-check clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

fmt: ## Format Go code and verify no unformatted files remain
	gofmt -w .
	@test -z "$$(gofmt -l .)" || (echo "Unformatted files remain" && exit 1)

vet: ## Verify modules and run go vet
	go mod verify
	go vet ./...

test: ## Run Go unit tests (no CGO required)
	go test -count=1 ./...

test-race: ## Run Go unit tests with race detector (requires gcc/CGO)
	CGO_ENABLED=1 go test -race -count=1 ./...

lint: ## Lint OpenAPI specification with Redocly
	npx --yes @redocly/cli@latest lint $(OPENAPI_SPEC) 

build: ## Build local markov binary
	CGO_ENABLED=0 go build -trimpath -tags "netgo,osusergo" -ldflags="-s -w -buildid=" -o bin/markov ./cmd/markov

docker-build: ## Build local distroless Docker image
	docker compose config --quiet
	docker compose build markov

docker-user: ## Verify distroless image runs as non-root (65532:65532)
	docker inspect --format='User={{.Config.User}}' $(IMAGE) | grep -q "User=65532:65532"

docker-up: ## Start stateful stack (markov + postgres + redis)
	docker compose --profile stateful up -d
	docker compose --profile stateful ps

docker-down: ## Stop stateful stack
	docker compose --profile stateful down

readyz: ## Check /readyz endpoint on running sidecar
	curl -fsS http://127.0.0.1:8080/readyz && echo ""

sighup: ## Hot-reload markov.yaml via SIGHUP and verify zero restarts
	docker kill -s HUP $(CONTAINER)
	sleep 2
	docker logs --tail 10 $(CONTAINER)
	docker inspect --format='Restarts={{.RestartCount}} Status={{.State.Health.Status}}' $(CONTAINER)

report: ## Generate HTML audit report from container volume (Git Bash safe)
	mkdir -p $(REPORT_DIR)
	MSYS_NO_PATHCONV=1 docker run --rm --volumes-from $(CONTAINER) \
		-v "$$(pwd -W 2>/dev/null || pwd)/$(REPORT_DIR):/out" \
		$(IMAGE) report -file /var/log/markov/audit.jsonl -out /out/audit-report.html

release-check: fmt vet test lint docker-build docker-user ## Run all pre-release checks
	@echo "All pre-release checks passed."

clean: ## Remove temporary build and report artifacts
	rm -rf bin $(REPORT_DIR)