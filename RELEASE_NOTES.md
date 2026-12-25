Markdown

## Markov v0.2.0

Production-hardened release introducing a multi-arch distroless container image, shared SDK route conformance, a built-in healthcheck CLI, and a stateful Docker Compose profile for Redis + Postgres deployments.

### Highlights

* **Multi-Arch Distroless Image (`linux/amd64`, `linux/arm64`):** Static Go binary running as non-root (`65532:65532`) with OCI build metadata (`VERSION`, `COMMIT`, `BUILD_DATE`) published to GHCR.
* **Route Conformance & `idempotency_key` Support:** Added `idempotency_key` as a first-class `TargetField` in `pkg/routes` (`EvaluateRequest.IdempotencyKey`) and verified against the shared v0.2 middleware SDK conformance suite (`testdata/conformance.json`). Supports zero-downtime `SIGHUP` hot-reloading of `/etc/markov/markov.yaml`.
* **Built-In `healthcheck` CLI:** Added `markov healthcheck` to probe `/healthz` and `/readyz` directly inside distroless containers without requiring `curl` or `wget`.
* **Stateful Docker Compose Profile:** Run the full sidecar + Redis (state store) + PostgreSQL (audit sink) stack with `docker compose --profile stateful up -d`, with configurable host port overrides (`POSTGRES_PORT`, `REDIS_PORT`).
* **Audit Chain Verification & Reporting:** `markov report` verifies JSONL hash chains and generates standalone HTML audit reports.

### Quick Start

**Pull the multi-arch image:**

```bash
docker pull ghcr.io/markovsec/markov:0.2.0
Run with stateful backends (Redis + Postgres):

Bash
docker compose --profile stateful up -d
curl -i [http://127.0.0.1:8080/readyz](http://127.0.0.1:8080/readyz)
Reload markov.yaml with zero restarts:

Bash
docker kill -s HUP markov-sidecar
Verification & Checksums
Pre-compiled static binaries for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, and windows/amd64 are attached below alongside checksums.txt:

Bash
sha256sum -c checksums.txt
```
