param(
    [string]$BaseUrl = "http://127.0.0.1:8080",
    [string]$ApiKey  = $env:MARKOV_API_KEY
)

$ErrorActionPreference = "Stop"

# Auto-load MARKOV_API_KEY from .env if not already in the session
if (-not $ApiKey -and (Test-Path ".\.env")) {
    Get-Content ".\.env" | ForEach-Object {
        if ($_ -match "^\s*MARKOV_API_KEY\s*=\s*(.+)\s*$") {
            $ApiKey = $Matches[1].Trim().Trim('"')
        }
    }
}

$headers = @{ "Content-Type" = "application/json" }
if ($ApiKey) {
    $headers["Authorization"] = "Bearer $ApiKey"
}

function Invoke-MarkovEval {
    param(
        [string]$Label,
        [hashtable]$Payload,
        [switch]$Silent
    )

    $json = $Payload | ConvertTo-Json -Depth 5
    $res  = Invoke-RestMethod -Method Post -Uri "$BaseUrl/v1/evaluate" -Headers $headers -Body $json

    if (-not $Silent) {
        $reasons = if ($res.reasons -and $res.reasons.Count -gt 0) { $res.reasons -join ", " } else { "-" }
        [PSCustomObject]@{
            Scenario        = $Label
            Score           = $res.score
            Action          = $res.action
            EffectiveAction = $res.effective_action
            LatencyMs       = [math]::Round($res.latency_ms, 3)
            Reasons         = $reasons
        }
    }
}

# 1. Health & Readiness Probes
Write-Host "`n=== 1. Health & Readiness Probes ===" -ForegroundColor Cyan
$health = Invoke-RestMethod -Method Get -Uri "$BaseUrl/healthz"
$ready  = Invoke-RestMethod -Method Get -Uri "$BaseUrl/readyz"
Write-Host "GET /healthz -> status=$($health.status) mode=$($health.mode) rules=$($health.rule_version)"
Write-Host "GET /readyz  -> status=$($ready.status) dropped_audits=$($ready.dropped_audits)"

# 2. Evaluation Scenarios
Write-Host "`n=== 2. /v1/evaluate Scenarios ===" -ForegroundColor Cyan
$tenant  = "ng-live-test"
$now     = (Get-Date).ToUniversalTime()
$results = @()

# Scenario A: Clean Retail Transfer (NGN 15,000) -> Expected: ALLOW
$results += Invoke-MarkovEval -Label "1. Clean Transfer (N15k)" -Payload @{
    request_id            = "ps-clean-01"
    tenant_id             = $tenant
    timestamp             = $now.ToString("o")
    route                 = "/v1/transfers"
    account_id            = "acct-clean-001"
    event_state           = "CASHOUT"
    amount_minor          = 1500000
    currency              = "NGN"
    phone                 = "08031234567"
    email                 = "Abdul.Daniel@gmail.com"
    declared_name         = "Daniel Abdul"
    account_name          = "Abdul Daniel"
    destination_account   = "0123456789"
    destination_bank_code = "058"
    device_hash           = "dev-clean-iphone-01"
    ip_subnet             = "102.89.23.0/24"
}

# Scenario B: KYC Name Mismatch + High-Entropy Bot Email -> Expected: STEP_UP
$results += Invoke-MarkovEval -Label "2. KYC Mismatch + Bot Email" -Payload @{
    request_id    = "ps-kyc-02"
    tenant_id     = $tenant
    timestamp     = $now.AddSeconds(5).ToString("o")
    route         = "/v1/kyc/verify"
    account_id    = "acct-synth-002"
    event_state   = "KYC_STEP"
    phone         = "08120001122"
    email         = "x9k2m7q4p8z1v3@tempmail.ng"
    declared_name = "Chukwuemeka Okafor"
    account_name  = "Tunde Balogun"
    device_hash   = "dev-emulator-01"
    ip_subnet     = "105.112.44.0/24"
}

# Scenario C (Seed): 5 distinct senders fanning into the same mule sink NUBAN
1..5 | ForEach-Object {
    Invoke-MarkovEval -Silent -Label "seed-$_" -Payload @{
        request_id            = "ps-seed-fan-$_"
        tenant_id             = $tenant
        timestamp             = $now.AddSeconds(10 + $_).ToString("o")
        route                 = "/v1/transfers"
        account_id            = "acct-victim-00$_"
        event_state           = "CASHOUT"
        amount_minor          = 2500000
        currency              = "NGN"
        destination_account   = "9988776655"
        destination_bank_code = "058"
    }
}

# Scenario C (Seed): Mule account receives deposit
Invoke-MarkovEval -Silent -Label "seed-deposit" -Payload @{
    request_id   = "ps-mule-dep-01"
    tenant_id    = $tenant
    timestamp    = $now.AddSeconds(20).ToString("o")
    route        = "/v1/deposits"
    account_id   = "acct-mule-003"
    event_state  = "DEPOSIT"
    amount_minor = 5000000
    currency     = "NGN"
}

# Scenario C (Attack): Rapid Deposit -> Cashout (25s) to mule sink + KYC mismatch -> Expected: BLOCK
$results += Invoke-MarkovEval -Label "3. Mule Fan-In + Rapid Hop" -Payload @{
    request_id            = "ps-mule-cashout-03"
    tenant_id             = $tenant
    timestamp             = $now.AddSeconds(45).ToString("o")
    route                 = "/v1/cashout"
    account_id            = "acct-mule-003"
    event_state           = "CASHOUT"
    amount_minor          = 5000000
    currency              = "NGN"
    declared_name         = "Ibrahim Musa"
    account_name          = "Blessing Adeyemi"
    destination_account   = "9988776655"
    destination_bank_code = "058"
    device_hash           = "dev-mule-01"
    ip_subnet             = "197.210.55.0/24"
}

$results | Format-Table -AutoSize