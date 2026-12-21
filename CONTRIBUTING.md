```markdown
# Contributing to Markov

Thank you for your interest in contributing to **Markov**. This guide covers local setup, coding standards, and the security invariants every pull request must preserve.

## Prerequisites

* **Go** (version specified in `go.mod`)
* **Docker** (optional, for testing the distroless container and `docker-compose.yml`)
* **govulncheck** (optional locally; enforced in CI):
  ```bash
  go install golang.org/x/vuln/cmd/govulncheck@latest
```

## Local Setup

1. Fork the repository and clone your fork:

```bash
git clone [https://github.com/](https://github.com/)<your-username>/markov.git
cd markov
```

2. Copy the environment template for local testing (never commit `.env`):

```bash
cp .env.example .env
```

3. Run the test suite to verify your environment:

```bash
go test -race -count=1 ./...
```

## Development Workflow

1. Create a feature or fix branch from `main`:

```bash
git checkout -b feat/short-description
```

2. Keep changes focused and atomic. One PR should address one feature, rule pack update, or bug fix.
3. Add or update unit tests for any behavior you introduce or modify.
4. Run the full pre-PR checklist before pushing.

## Pre-PR Checklist

Every pull request must pass the same checks enforced by `.github/workflows/ci.yml`:

```bash
# 1. Format all Go files
gofmt -w .

# 2. Static analysis
go vet ./...

# 3. Unit tests with race detector enabled
go test -race -count=1 ./...

# 4. Vulnerability scan
govulncheck ./...
```

If you modify `Dockerfile`, `docker-compose.yml`, or `cmd/markov`, also verify the distroless build and healthcheck locally:

```bash
docker compose up -d --build
docker compose exec markov /app/markov healthcheck -url [http://127.0.0.1:8080/healthz](http://127.0.0.1:8080/healthz)
```

## Security & Privacy Invariants

Markov sits on live payment paths. Pull requests that violate any of the following will not be merged:

* **Zero Raw PII on Disk:** Any new field added to `markov.Decision` or `AuditEnvelope` must be scrubbed or tokenized via `internal/privacy` before reaching `JSONLSink`.
* **Audit Chain Integrity:** Changes to `internal/audit` must preserve SHA-256 hash chaining, constant-time verification (`VerifyEntry`), and restart-safe `seq`/`lastHash` resumption.
* **Safe Defaults:** `enforce` mode must always fail closed if `MARKOV_SALT` is missing or shorter than 32 bytes.
* **Minimal Dependencies:** Prefer the Go standard library. Justify any new third-party dependency in your PR description.

## Contributing Fraud Rules

When adding or tuning rules in the Nigeria Pack or custom YAML rulesets:

* Include a clear rule ID (e.g., `NG_MULE_FAN_IN`), rationale, and score weight.
* Add table-driven unit tests covering both true-positive triggers and clean-transaction false-positive bounds.
* Verify evaluation latency remains sub-millisecond under `go test -bench`.

## Commit Messages

Use clear, conventional prefixes:

* `feat:` — New features, endpoints, or fraud rules
* `fix:` — Bug fixes
* `perf:` — Latency or memory improvements
* `test:` — Test additions or refactors
* `docs:` — Documentation updates
* `chore:` — CI, Docker, or dependency maintenance

## Reporting Security Vulnerabilities

Do **not** open a public GitHub issue for security vulnerabilities. Report them privately via GitHub Security Advisories on the repository so they can be patched before disclosure.
