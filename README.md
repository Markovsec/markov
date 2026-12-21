# Markov Fraud Anomaly Detector

A dependency-free Go tool for detecting suspicious behavior from JSON events.
It maintains an in-memory behavioral baseline per user and returns explainable
risk signals. It is intended for a first fraud-detection layer, not as a
replacement for a full security investigation or fraud-management platform.

## Build

```powershell
go build -o markov.exe ./cmd/markov
```

## Analyze JSONL

Each input line is one event. Events for the same `user_id` are analyzed in
order, so the first events establish a baseline.

```powershell
@'
{"id":"e1","timestamp":"2026-01-01T10:00:00Z","user_id":"u1","action":"payment","amount":10,"country":"US","device":"phone"}
{"id":"e2","timestamp":"2026-01-01T10:01:00Z","user_id":"u1","action":"payment","amount":100,"country":"GB","device":"new-phone"}
'@ | .\markov.exe analyze
```

The output includes a `risk` score from 0-100, a `decision` (`allow`,
`challenge`, or `block`), and the triggered signals.

## REST API

```powershell
.\markov.exe serve --addr :8080
```

```powershell
Invoke-RestMethod -Uri http://localhost:8080/analyze -Method Post `
  -ContentType application/json `
  -Body '{"id":"e1","user_id":"u1","action":"login_failed"}'
```

`GET /health` reports service health. The API state is in memory and resets
when the process restarts.

## Detection signals

- Amount outlier relative to a user's baseline
- New country or device
- Country change within one hour
- Six or more events within one minute
- Failed login and repeated failed-login burst

## Test

```powershell
go test ./...
```

**To Build PDF**
go build -o markov.exe ./cmd/markov
.\markov.exe report -file .\local_audit.jsonl -out .\markov_report.html
Start-Process .\markov_report.html
