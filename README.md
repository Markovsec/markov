# Markov

**Instant, language-agnostic fraud and abuse prevention sidecar for digital-native apps.**

Markov runs as a lightweight `distroless` container (`127.0.0.1:8080`) right beside your existing Node.js, Python, PHP, Java, C#, Ruby, Rust, or Go backend. Customer data never leaves your VPC, raw PII is tokenized in memory before persistence, and every decision is recorded in a tamper-evident SHA-256 hash-chained audit log.

---

## Core Capabilities

- **Full-Lifecycle Protection:** Watch Auth (`auth.signup`, `auth.login`), KYC (`kyc.submitted`), E-commerce (`checkout.attempt`, `promo.redeemed`), SaaS (`trial.started`, `api.usage_spike`), and Payments (`payment.payout`) from one engine.
- **Modular Rule Packs:** Start with universal Auth/ATO rules and layer on vertical packs (`core-base`, `ecommerce`, `saas`, `fintech-ng`). See [`configs/packs/README.md`](configs/packs/README.md).
- **Zero-Risk Rollout (`shadow` mode):** Score live production traffic and generate audit reports while `effective_action` stays `ALLOW`, then flip to `enforce` when tuned.
- **Zero Raw PII on Disk:** Sensitive fields (`email`, `phone`, `bvn`, `nin`, `declared_name`, `account_name`, `destination_account`) are tokenized via HMAC-SHA256 in memory before logging.
- **Tamper-Evident Audit Trail:** Rotating JSONL logs chained by SHA-256 hashes, with built-in CLI verification (`markov verify`) and offline HTML/PDF report generation (`markov report`).
- **Hot-Reloadable Rules:** Update thresholds or weights and send `SIGHUP` to reload with zero downtime.

---

## 3-Step Integration

### 1. Drop Markov into `docker-compose.yml`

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
    image: ghcr.io/markovsec/markov:v0.1.0
    environment:
      - MARKOV_MODE=shadow # Flip to 'enforce' after 1-2 weeks
      - MARKOV_SALT=${MARKOV_SALT} # 32-byte random secret for HMAC tokenization
      - MARKOV_API_KEY=${MARKOV_API_KEY}
      - MARKOV_RULES_PATH=/etc/markov/rules.yaml
    volumes:
      - ./configs/packs/core-base.yaml:/etc/markov/rules.yaml:ro
      - ./audit_logs:/var/log/markov
    healthcheck:
      test: ["/markov", "healthcheck"]
      interval: 10s
      timeout: 2s
      retries: 3
2. Generate a Typed Client (Any Language)
Markov ships a strict OpenAPI 3.1 contract at api/openapi.yaml so you can generate a strongly typed client for 50+ languages in one command:

# TypeScript
npx @openapitools/openapi-generator-cli generate -i api/openapi.yaml -g typescript-fetch -o ./sdk/ts

# Python
npx @openapitools/openapi-generator-cli generate -i api/openapi.yaml -g python -o ./sdk/python

# PHP / Java / C# (swap -g to php, java, csharp, etc.)
npx @openapitools/openapi-generator-cli generate -i api/openapi.yaml -g php -o ./sdk/php
3. Call /v1/evaluate at High-Risk Checkpoints
Send a POST request with a tight timeout (100–200 ms) and always branch on effective_action (ALLOW, STEP_UP, or BLOCK)—not action—so shadow mode works safely in production.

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

Response (200 OK):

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
API Endpoints
Method & Path
Auth
Purpose
POST /v1/evaluate
Bearer (MARKOV_API_KEY)
Real-time risk scoring (strict JSON decoding; unknown fields return 400, validation errors return 422).
GET /healthz
None
Liveness probe returning status, mode, rule_version, and 12-char rule_checksum.
GET /readyz
None
Readiness probe checking backing dependencies and dropped_audits count (503 if degraded).

Modular Rule Packs
Pack
Target Vertical
Key Protections
core-base.yaml
Any digital-native app
Bot signups, disposable emails, credential stuffing, ATO profile changes
ecommerce.yaml
E-commerce & marketplaces
Card testing, promo-code farming, serial refund loops, basket spikes
saas.yaml
SaaS & AI platforms
Free-trial farming, disposable trial emails, API credit bursts, seat sharing
fintech-ng.yaml
Nigerian fintechs & ramps
Duplicate BVN/NIN, recycled selfies, KYC name mismatch, mule fan-in


Full schema and hot-reload instructions are in configs/packs/README.md.
Build, Test & Audit CLI
Build & Test (Windows PowerShell)
go build -o markov.exe ./cmd/markov
go test ./...
Verify Audit Log Integrity
Validates the SHA-256 hash chain and sequence numbers in constant time:

.\markov.exe verify -file .\local_audit.jsonl
Generate Offline HTML / PDF Compliance Report
Produces a self-contained, zero-PII HTML report ready to print or save as PDF:

.\markov.exe report -file .\local_audit.jsonl -out .\markov_report.html
Start-Process .\markov_report.html
Scope & Roadmap
v0.1.0 is a single-node, zero-dependency sidecar designed for fast adoption and local auditability. Planned for v0.2.0:
Multi-node Redis Lua sliding-window velocity state
PostgreSQL CopyFrom audit sink
Signed webhook / Telegram alert dispatch
/v1/authz HTTP status endpoint (200 / 403 / 428) for zero-code NGINX and Envoy proxy integration
```
