
Markdown

## Markov v0.2.0 — Stateful Backends, SDK Conformance & Multi-Arch Releases

**Markov v0.2.0** adds production stateful backends (Redis + PostgreSQL), shared middleware SDK route conformance, standalone HTML audit reporting, and automated multi-arch distroless releases.

### Highlights

- **Stateful Docker Compose Profile (`--profile stateful`):** Run the full sidecar + Redis (state store) + PostgreSQL (audit sink) stack out of the box, with `/readyz` dependency checks and configurable host port overrides (`POSTGRES_PORT`, `REDIS_PORT`).
- **Route Conformance & `idempotency_key` Support:** Added `idempotency_key` as a first-class `TargetField` (`EvaluateRequest.IdempotencyKey`) in `pkg/routes`, verified against the shared v0.2 middleware SDK conformance suite (`testdata/conformance.json`) with zero-downtime `SIGHUP` hot-reload of `/etc/markov/markov.yaml`.
- **Audit Reporting CLI (`markov report`):** Verifies JSONL hash chains and generates standalone HTML audit reports with `-since` lookback window filtering.
- **Multi-Arch Distroless & Binary Releases:** Automated GitHub Actions releases publishing `linux/amd64` and `linux/arm64` distroless images (`65532:65532`) with OCI metadata to GHCR, plus SHA-256 checksummed static binaries for Linux, macOS, and Windows.
- **CI & OpenAPI Validation:** Added Redocly OpenAPI linting (`internal/api/openapi.yaml`) and automated container smoke tests (non-root user, `healthcheck`, and `version`) to CI.

### Quickstart (Stateful Docker Compose)

```bash
docker pull ghcr.io/markovsec/markov:0.2.0
docker compose --profile stateful up -d
curl -i [http://127.0.0.1:8080/readyz](http://127.0.0.1:8080/readyz)
docker kill -s HUP markov-sidecar
Markov v0.1.0 — Initial Release
Markov is a lightweight, instant Go fraud and risk evaluation sidecar built for Nigerian fintechs, payment providers, ecoms and payment rails. It evaluates transactions in real time, tokenizes PII before persistence, and writes cryptographically verifiable, tamper-evident audit logs.

Highlights
Real-Time Risk Engine (/v1/evaluate): Instant evaluation (< 1 ms typical) supporting shadow (log-only) and enforce (ALLOW, STEP_UP, BLOCK) modes, with optional Bearer token authentication (MARKOV_API_KEY).

Embedded Nigeria Pack (2026.12-ng-v1): Ships with default Nigerian fraud and AML heuristics (KYC name mismatch, bot email patterns, mule fan-in, rapid hop) and supports custom YAML rulesets with zero-downtime SIGHUP hot-reload.

Privacy-First Tokenization: Deterministic HMAC-SHA256 PII tokenization (MARKOV_SALT, enforced ≥32 bytes in enforce mode) with defense-in-depth scrubbing so raw PII never reaches disk.

Tamper-Evident CBN Audit Trail: Buffered, rotating SHA-256 hash-chained JSONL audit sink (JSONLSink) with restart-safe sequence and hash resumption across container restarts.

Built-In CLI Utilities:

markov verify — Constant-time cryptographic verification of audit logs (supports -file and stdin, detects payload tampering and sequence gaps).

markov healthcheck — Zero-dependency /healthz probe for distroless container healthchecks.

markov demo — Local interactive evaluation runner.

Hardened Container Deployment: Multi-stage gcr.io/distroless/static-debian12:nonroot image and production docker-compose.yml (loopback-only binding, read-only root filesystem, cap_drop: ALL, persistent audit volume).

Quickstart (Docker Compose)
Bash
cp .env.example .env
# Set MARKOV_SALT (>=32 bytes) and MARKOV_API_KEY in .env
docker compose up -d --build
docker compose exec markov /app/markov verify -file /var/log/markov/audit.jsonl
```
