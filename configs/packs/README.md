Save this as configs/packs/README.md. GitHub will render it automatically whenever someone opens the configs/packs/ directory.

# Markov Modular Rule Packs

Markov separates its core evaluation engine from domain-specific heuristics. Start with `core-base.yaml` for universal Auth and Account Takeover (ATO) protection, then layer on the vertical pack that matches your business model.

---

## 1. Pack Catalog

| Pack File                     | Target Vertical           | Primary Abuse Stopped                                                                       | Scoped `event_states`                                                 |
| :---------------------------- | :------------------------ | :------------------------------------------------------------------------------------------ | :---------------------------------------------------------------------- |
| **`core-base.yaml`**  | Any digital-native app    | Bot signups, disposable emails, credential stuffing, ATO profile changes                    | `auth.signup`, `auth.login`, `account.security_changed`           |
| **`ecommerce.yaml`**  | E-commerce & marketplaces | Card testing, promo-code farming, serial refund/return loops, first-order spikes            | `checkout.attempt`, `promo.redeemed`, `order.refund_requested`    |
| **`saas.yaml`**       | SaaS, AI & dev platforms  | Free-trial farming, disposable trial emails, API credit exhaustion, seat sharing            | `auth.signup`, `auth.login`, `trial.started`, `api.usage_spike` |
| **`fintech-ng.yaml`** | Nigerian fintechs & ramps | Duplicate BVN/NIN, recycled KYC selfies, KYC name mismatches, mule fan-in, rapid-hop drains | `kyc.submitted`, `account.bank_linked`, `payment.payout`          |

---

## 2. Required Payload Fields by Pack

Rules only fire when the corresponding fields are present in your `POST /v1/evaluate` payload. Every request requires `route` and `account_id`; add the fields below for the packs you enable:

| Pack                          | Required / Recommended `EvaluateRequest` Fields                                                                                                                                     |
| :---------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **`core-base.yaml`**  | `event_state`, `email`, `device_hash`, `ip_subnet`                                                                                                                            |
| **`ecommerce.yaml`**  | `event_state`, `device_hash`, `amount_minor`, `currency`                                                                                                                      |
| **`saas.yaml`**       | `event_state`, `email`, `device_hash`, `ip_subnet`, `amount_minor` *(credit/usage units)*                                                                                 |
| **`fintech-ng.yaml`** | `event_state`, `bvn`, `nin`, `phone`, `media_hash`, `declared_name`, `account_name`, `destination_account`, `destination_bank_code`, `amount_minor`, `currency` |

*All raw PII fields (`email`, `phone`, `bvn`, `nin`, `declared_name`, `account_name`, `destination_account`) are tokenized in-memory via HMAC-SHA256 before touching disk.*

---

## 3. Mounting, Merging & Hot-Reloading

### Mount a Single Pack (`docker-compose.yml`)

Point `MARKOV_RULES_PATH` to any mounted pack file:

```yaml
services:
  markov:
    image: ghcr.io/markovsec/markov:v0.1.0
    environment:
      - MARKOV_MODE=shadow
      - MARKOV_RULES_PATH=/etc/markov/rules.yaml
    volumes:
      - ./configs/packs/saas.yaml:/etc/markov/rules.yaml:ro
Combine core-base.yaml + a Vertical Pack (v0.1.0)
In v0.1.0, Markov loads a single YAML file. To run core-base.yaml alongside a vertical pack, copy the rules: list from both files into one configs/rules.yaml file and mount it as shown above.
Zero-Downtime Hot-Reload
After tuning thresholds or weights in your mounted rules.yaml, send SIGHUP to reload rules without dropping in-flight requests:

docker kill -s HUP markov

Verify the active rule_version and rule_checksum on GET /healthz.
4. Authoring Custom Rules
Add custom heuristics to any pack using the standard rule schema:

  - id: CUSTOM_REFERRAL_BURST
    event_states: ["referral.claimed"]
    description: "Flags a single device claiming referral bonuses across 3+ accounts"
    signal: device_account_velocity
    params:
      window: "24h"
      max_accounts: 2
    weight: 50
    action: STEP_UP # ALLOW | STEP_UP | BLOCK

Tuning tip: Always roll out new or modified rules in MARKOV_MODE=shadow for 7–14 days, then run markov report to inspect false-positive rates before switching to enforce.



```
