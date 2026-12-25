
# Markov

**Instant, language-agnostic fraud and abuse prevention sidecar for digital-native apps.**

Markov runs as a lightweight, non-root `distroless` container (`127.0.0.1:8080`, UID `65532:65532`) right beside your existing Node.js, Python, PHP, Java, C#, Ruby, Rust, or Go backend. Customer data never leaves your VPC, raw PII is tokenized in memory before persistence, and every decision is recorded in a tamper-evident SHA-256 hash-chained audit log.

---

## Core Capabilities

- **Full-Lifecycle Protection:** Watch Auth (`auth.signup`, `auth.login`), KYC (`kyc.submitted`), E-commerce (`checkout.attempt`, `promo.redeemed`), SaaS (`trial.started`, `api.usage_spike`), and Payments (`payment.payout`) from one engine.
- **Modular Rule Packs:** Start with universal Auth/ATO rules and layer on vertical packs (`core-base`, `ecommerce`, `saas`, `fintech-ng`). See [`configs/packs/README.md`](configs/packs/README.md).
- **Zero-Risk Rollout (`shadow` mode):** Score live production traffic and generate audit reports while `effective_action` stays `ALLOW`, then flip to `enforce` when tuned.
- **Zero Raw PII on Disk:** Sensitive fields (`email`, `phone`, `bvn`, `nin`, `declared_name`, `account_name`, `destination_account`) are tokenized via HMAC-SHA256 in memory before logging.
- **Stateful or Stateless Deployment:** Run standalone with rotating JSONL audit logs, or enable the `--profile stateful` Docker Compose stack for **Redis** velocity state and **PostgreSQL** audit persistence.
- **Tamper-Evident Audit Trail:** Rotating JSONL logs chained by SHA-256 hashes, with offline chain verification and HTML/PDF report generation (`markov report`).
- **Zero-Downtime Hot Reload:** Update `markov.yaml` routes or rules and send `SIGHUP` to reload with zero container restarts.

---

## 3-Step Integration

### 1. Drop Markov into `docker-compose.yml`

**Standalone (stateless + JSONL audit log):**

```yaml
services:
  app:
    image: your-backend:latest
    environment:
      - MARKOV_URL=http://markov:8080/v1/evaluate
      - MARKOV_API_KEY=${MARKOV_API_KEY}
    depends_on:
      markov:
        condition: service_healthy

  markov:
    image: ghcr.io/markovsec/markov:0.2.0
    environment:
      - MARKOV_MODE=shadow # Flip to 'enforce' after 1-2 weeks
      - MARKOV_SALT=${MARKOV_SALT} # >=32-byte random secret for HMAC tokenization
      - MARKOV_API_KEY=${MARKOV_API_KEY}
      - MARKOV_RULES_PATH=/etc/markov/rules.yaml
    volumes:
      - ./configs/packs/core-base.yaml:/etc/markov/rules.yaml:ro
      - ./audit_logs:/var/log/markov
    healthcheck:
      test: ["/app/markov", "healthcheck"]
      interval: 10s
      timeout: 2s
      retries: 3
```

**Stateful stack (Redis state store + PostgreSQL audit sink):**

```bash
cp .env.example .env
# Set MARKOV_SALT (>=32 bytes) and MARKOV_API_KEY in .env
docker compose --profile stateful up -d
curl -i [http://127.0.0.1:8080/readyz](http://127.0.0.1:8080/readyz)
```

### 2. Generate a Typed Client (Any Language)

Markov ships a strict OpenAPI 3.1 contract at `internal/api/openapi.yaml` so you can generate a strongly typed client for 50+ languages in one command:

```bash
# TypeScript
npx @openapitools/openapi-generator-cli generate -i internal/api/openapi.yaml -g typescript-fetch -o ./sdk/ts

# Python
npx @openapitools/openapi-generator-cli generate -i internal/api/openapi.yaml -g python -o ./sdk/python

# PHP / Java / C# (swap -g to php, java, csharp, etc.)
npx @openapitools/openapi-generator-cli generate -i internal/api/openapi.yaml -g php -o ./sdk/php
```

### 3. Call `/v1/evaluate` at High-Risk Checkpoints

Send a `POST` request with a tight timeout (100–200 ms) and always branch on `effective_action` (`ALLOW`, `STEP_UP`, or `BLOCK`)—not `action`—so shadow mode works safely in production.

```powershell
Invoke-RestMethod -Uri [http://127.0.0.1:8080/v1/evaluate](http://127.0.0.1:8080/v1/evaluate) -Method Post `
  -Headers @{ Authorization = "Bearer $env:MARKOV_API_KEY" } `
  -ContentType "application/json" `
  -Body '{
    "request_id": "req_01JFX9K2M8P4Q7R1",
    "route": "/v1/payouts",
    "method": "POST",
    "account_id": "acct_0123456789",
    "event_state": "payment.payout",
    "amount_minor": 25000000,
    "currency": "NGN",
    "device_hash": "dev_9a8b7c6d",
    "ip_subnet": "102.89.32.0/24"
  }'
```

**Response (`200 OK`):**

```json
{
  "request_id": "req_01JFX9K2M8P4Q7R1",
  "rule_version": "2026.12-core-base-v1",
  "action": "ALLOW",
  "effective_action": "ALLOW",
  "score": 8,
  "fraud_probability": 0.08,
  "mode": "shadow",
  "shadowed": true,
  "reasons": [],
  "latency_ms": 0.42,
  "timestamp": "2026-12-21T10:30:00.00042Z"
}
```

---

## API Endpoints

| Method & Path         | Auth                        | Purpose                                                                                                             |
| --------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `POST /v1/evaluate` | Bearer (`MARKOV_API_KEY`) | Real-time risk scoring (strict JSON decoding; unknown fields return `400`, validation errors return `422`).     |
| `GET /healthz`      | None                        | Liveness probe returning `status`, `mode`, `rule_version`, and 12-char `rule_checksum`.                     |
| `GET /readyz`       | None                        | Readiness probe verifying backing dependencies (`state` / `audit`) and `dropped_total` (`503` if degraded). |

---

## Modular Rule Packs

| Pack                | Target Vertical           | Key Protections                                                              |
| ------------------- | ------------------------- | ---------------------------------------------------------------------------- |
| `core-base.yaml`  | Any digital-native app    | Bot signups, disposable emails, credential stuffing, ATO profile changes     |
| `ecommerce.yaml`  | E-commerce & marketplaces | Card testing, promo-code farming, serial refund loops, basket spikes         |
| `saas.yaml`       | SaaS & AI platforms       | Free-trial farming, disposable trial emails, API credit bursts, seat sharing |
| `fintech-ng.yaml` | Nigerian fintechs & ramps | Duplicate BVN/NIN, recycled selfies, KYC name mismatch, mule fan-in          |

Full schema and hot-reload instructions are in [`configs/packs/README.md`](configs/packs/README.md).

---

## Build, Test & Operations

Use the included `Makefile` for local development and pre-release checks:

```bash
make release-check   # Format, vet, test, OpenAPI lint, Docker build, non-root check
make docker-up       # Start stateful stack (markov + postgres + redis)
make readyz          # Probe /readyz on the running sidecar
make sighup          # Hot-reload markov.yaml with zero restarts
make report          # Verify JSONL hash chain and generate HTML audit report
```

### Offline HTML / PDF Compliance Report (CLI)

Validates the SHA-256 hash chain and produces a self-contained, zero-PII HTML report ready to print or save as PDF:

```powershell
go build -o markov.exe ./cmd/markov
.\markov.exe report -file .\local_audit.jsonl -out .\markov_report.html
Start-Process .\markov_report.html
```

---

## Roadmap

**Shipped in v0.2.0:**

- Multi-arch (`linux/amd64`, `linux/arm64`) distroless container images & checksummed release binaries
- Stateful Docker Compose profile (Redis velocity state + PostgreSQL audit sink)
- Shared middleware SDK route conformance (`testdata/conformance.json`) with `idempotency_key` support
- Built-in `healthcheck` and `report` CLI commands

**Planned for v0.3.0:**

- Signed webhook / Telegram alert dispatch
- `/v1/authz` HTTP status endpoint (`200` / `403` / `428`) for zero-code NGINX and Envoy proxy integration
- Official thin middleware SDKs (Express, FastAPI, Django, Laravel)
