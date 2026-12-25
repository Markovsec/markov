package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Markovsec/markov/pkg/audit"
)

type ruleStat struct {
	Code  string
	Count int
	Pct   float64
}

type routeStat struct {
	RouteID      string
	Total        int
	Flagged      int
	EstCostLabel string
}

type currencyTotal struct {
	Currency  string
	Minor     int64
	Formatted string
}

type scoreBucket struct {
	Label string
	Range string
	Count int
	Pct   float64
	Class string
}

type flaggedEvent struct {
	Seq             uint64
	Timestamp       string
	RouteID         string
	RequestID       string
	Score           int
	Action          string
	EffectiveAction string
	EstCost         string
	Reasons         string
	EntryHashShort  string
}

type reportData struct {
	Title            string
	GeneratedAt      string
	SourceFile       string
	RuleVersion      string
	ModeSummary      string
	PeriodStart      string
	PeriodEnd        string
	ChainVerified    bool
	ChainError       string
	TotalEntries     int
	FirstSeq         uint64
	LastSeq          uint64
	HeadHash         string
	AllowCount       int
	StepUpCount      int
	BlockCount       int
	AllowPct         float64
	StepUpPct        float64
	BlockPct         float64
	AvgLatencyMs     float64
	P50LatencyMs     float64
	P95LatencyMs     float64
	P99LatencyMs     float64
	SpendSummary     string
	SpendByCurrency  []currencyTotal
	RouteStats       []routeStat
	ScoreBuckets     []scoreBucket
	TopRules         []ruleStat
	TotalFlagged     int
	MaxFlagged       int
	FlaggedTruncated bool
	FlaggedEvents    []flaggedEvent
}

// runReport verifies a Markov JSONL audit log and writes a self-contained HTML compliance report.
// Invoke via: markov report -file ./var/audit/markov.jsonl -out ./markov_report.html [-since 168h] [-max-flagged 500]
func runReport(_ context.Context, args []string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}

	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(out)

	inPath := fs.String("file", "", "Path to Markov JSONL audit log (required)")
	outPath := fs.String("out", "markov_report.html", "Output HTML report path")
	title := fs.String("title", "Markov Compliance & Risk Audit Report", "Report title")
	since := fs.Duration("since", 0, "Optional lookback window for metrics (e.g. 168h for 7 days); full chain is always verified")
	maxFlagged := fs.Int("max-flagged", 500, "Maximum flagged rows rendered in the HTML table")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*inPath) == "" {
		return fmt.Errorf("report: -file is required")
	}
	if *maxFlagged < 1 {
		return fmt.Errorf("report: -max-flagged must be at least 1")
	}
	if *since < 0 {
		return fmt.Errorf("report: -since must be non-negative")
	}

	f, err := os.Open(*inPath)
	if err != nil {
		return fmt.Errorf("report: open %s: %w", *inPath, err)
	}
	defer f.Close()

	var cutoff time.Time
	if *since > 0 {
		cutoff = time.Now().UTC().Add(-*since)
	}

	data := reportData{
		Title:         *title,
		GeneratedAt:   time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		SourceFile:    *inPath,
		ChainVerified: true,
		MaxFlagged:    *maxFlagged,
	}

	type routeAcc struct {
		total    int
		flagged  int
		cost     int64
		currency string
	}

	var (
		latencies       []float64
		ruleCounts      = make(map[string]int)
		routeMap        = make(map[string]*routeAcc)
		spendByCurrency = make(map[string]int64)
		modesSeen       = make(map[string]bool)
		lowRisk         int
		medRisk         int
		highRisk        int
		firstTime       time.Time
		lastTime        time.Time
		expectedSeq     uint64
		expectedPrev    string
		lineNum         int
	)

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		lineNum++

		var env audit.Envelope
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			data.ChainVerified = false
			if data.ChainError == "" {
				data.ChainError = fmt.Sprintf("line %d: malformed JSON: %v", lineNum, err)
			}
			break
		}

		// Verify the full hash chain from line 1 regardless of -since filter.
		if data.ChainVerified {
			if lineNum == 1 {
				data.FirstSeq = env.Seq
				expectedSeq = env.Seq
				if env.Seq == 1 {
					expectedPrev = audit.GenesisHash
				} else {
					expectedPrev = env.PrevHash
				}
			}
			if err := audit.VerifyEnvelope(env, expectedSeq, expectedPrev); err != nil {
				data.ChainVerified = false
				data.ChainError = fmt.Sprintf("line %d: %v", lineNum, err)
			}
			expectedSeq++
			expectedPrev = env.EntryHash
		}

		data.LastSeq = env.Seq
		data.HeadHash = env.EntryHash

		// Apply optional lookback window to metrics after chain verification.
		if !cutoff.IsZero() && !env.WrittenAt.IsZero() && env.WrittenAt.Before(cutoff) {
			continue
		}

		data.TotalEntries++
		if !env.WrittenAt.IsZero() {
			if firstTime.IsZero() || env.WrittenAt.Before(firstTime) {
				firstTime = env.WrittenAt
			}
			if lastTime.IsZero() || env.WrittenAt.After(lastTime) {
				lastTime = env.WrittenAt
			}
		}

		dec := env.Decision
		if data.RuleVersion == "" && dec.RuleVersion != "" {
			data.RuleVersion = dec.RuleVersion
		}
		if m := strings.ToLower(strings.TrimSpace(dec.Mode)); m != "" {
			modesSeen[m] = true
		}

		latencies = append(latencies, dec.LatencyMs)

		switch {
		case dec.Score >= 70:
			highRisk++
		case dec.Score >= 30:
			medRisk++
		default:
			lowRisk++
		}

		routeID := fallbackDash(dec.RouteID)
		ra := routeMap[routeID]
		if ra == nil {
			ra = &routeAcc{}
			routeMap[routeID] = ra
		}
		ra.total++

		action := strings.ToUpper(strings.TrimSpace(dec.Action))
		switch action {
		case "BLOCK":
			data.BlockCount++
		case "STEP_UP":
			data.StepUpCount++
		default:
			data.AllowCount++
		}

		for _, r := range dec.Reasons {
			if r != "" {
				ruleCounts[r]++
			}
		}

		if action == "BLOCK" || action == "STEP_UP" {
			data.TotalFlagged++
			ra.flagged++
			if dec.EstCostMinor > 0 && dec.Currency != "" {
				spendByCurrency[dec.Currency] += dec.EstCostMinor
				ra.cost += dec.EstCostMinor
				if ra.currency == "" {
					ra.currency = dec.Currency
				}
			}

			if len(data.FlaggedEvents) < *maxFlagged {
				shortHash := env.EntryHash
				if len(shortHash) > 16 {
					shortHash = shortHash[:16]
				}
				ts := "-"
				if !env.WrittenAt.IsZero() {
					ts = env.WrittenAt.UTC().Format("2006-01-02 15:04:05Z")
				}
				data.FlaggedEvents = append(data.FlaggedEvents, flaggedEvent{
					Seq:             env.Seq,
					Timestamp:       ts,
					RouteID:         routeID,
					RequestID:       fallbackDash(dec.RequestID),
					Score:           dec.Score,
					Action:          action,
					EffectiveAction: fallbackDash(dec.EffectiveAction),
					EstCost:         formatMinor(dec.EstCostMinor, dec.Currency),
					Reasons:         fallbackDash(strings.Join(dec.Reasons, ", ")),
					EntryHashShort:  shortHash,
				})
			} else {
				data.FlaggedTruncated = true
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("report: scan %s: %w", *inPath, err)
	}
	if lineNum == 0 {
		return fmt.Errorf("report: audit log %s is empty", *inPath)
	}
	if data.TotalEntries == 0 {
		return fmt.Errorf("report: no entries found within -since=%s window", *since)
	}

	total := float64(data.TotalEntries)
	data.AllowPct = float64(data.AllowCount) / total * 100
	data.StepUpPct = float64(data.StepUpCount) / total * 100
	data.BlockPct = float64(data.BlockCount) / total * 100
	data.AvgLatencyMs, data.P50LatencyMs, data.P95LatencyMs, data.P99LatencyMs = calcLatencyStats(latencies)

	if data.RuleVersion == "" {
		data.RuleVersion = "unknown"
	}
	data.ModeSummary = summarizeModes(modesSeen)
	if !firstTime.IsZero() {
		data.PeriodStart = firstTime.UTC().Format("2006-01-02 15:04:05Z")
		data.PeriodEnd = lastTime.UTC().Format("2006-01-02 15:04:05Z")
	} else {
		data.PeriodStart, data.PeriodEnd = "-", "-"
	}

	// Build currency spend totals.
	for cur, minor := range spendByCurrency {
		data.SpendByCurrency = append(data.SpendByCurrency, currencyTotal{
			Currency:  cur,
			Minor:     minor,
			Formatted: formatMinor(minor, cur),
		})
	}
	sort.Slice(data.SpendByCurrency, func(i, j int) bool {
		if data.SpendByCurrency[i].Minor == data.SpendByCurrency[j].Minor {
			return data.SpendByCurrency[i].Currency < data.SpendByCurrency[j].Currency
		}
		return data.SpendByCurrency[i].Minor > data.SpendByCurrency[j].Minor
	})
	if len(data.SpendByCurrency) > 0 {
		parts := make([]string, len(data.SpendByCurrency))
		for i, c := range data.SpendByCurrency {
			parts[i] = c.Formatted
		}
		data.SpendSummary = strings.Join(parts, " · ")
	} else {
		data.SpendSummary = "-"
	}

	// Build per-route breakdown.
	for id, acc := range routeMap {
		data.RouteStats = append(data.RouteStats, routeStat{
			RouteID:      id,
			Total:        acc.total,
			Flagged:      acc.flagged,
			EstCostLabel: formatMinor(acc.cost, acc.currency),
		})
	}
	sort.Slice(data.RouteStats, func(i, j int) bool {
		if data.RouteStats[i].Flagged == data.RouteStats[j].Flagged {
			return data.RouteStats[i].RouteID < data.RouteStats[j].RouteID
		}
		return data.RouteStats[i].Flagged > data.RouteStats[j].Flagged
	})

	data.ScoreBuckets = []scoreBucket{
		{Label: "Low Risk", Range: "0 – 29", Count: lowRisk, Pct: float64(lowRisk) / total * 100, Class: "bar-ok"},
		{Label: "Medium Risk", Range: "30 – 69", Count: medRisk, Pct: float64(medRisk) / total * 100, Class: "bar-warn"},
		{Label: "High Risk", Range: "70 – 100", Count: highRisk, Pct: float64(highRisk) / total * 100, Class: "bar-err"},
	}

	for code, count := range ruleCounts {
		data.TopRules = append(data.TopRules, ruleStat{
			Code:  code,
			Count: count,
			Pct:   float64(count) / total * 100,
		})
	}
	sort.Slice(data.TopRules, func(i, j int) bool {
		if data.TopRules[i].Count == data.TopRules[j].Count {
			return data.TopRules[i].Code < data.TopRules[j].Code
		}
		return data.TopRules[i].Count > data.TopRules[j].Count
	})

	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"pct":  func(v float64) string { return fmt.Sprintf("%.1f%%", v) },
		"pctW": func(v float64) string { return fmt.Sprintf("%.2f%%", math.Min(math.Max(v, 0), 100)) },
		"ms":   func(v float64) string { return fmt.Sprintf("%.3f ms", v) },
	}).Parse(reportHTMLTemplate)
	if err != nil {
		return fmt.Errorf("report: parse template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return fmt.Errorf("report: render html: %w", err)
	}
	if err := os.WriteFile(*outPath, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("report: write %s: %w", *outPath, err)
	}

	fmt.Fprintf(out, "Report generated: %s (%d entries, flagged=%d, spend=%s, chain_verified=%v)\n",
		*outPath, data.TotalEntries, data.TotalFlagged, data.SpendSummary, data.ChainVerified)

	if !data.ChainVerified {
		return fmt.Errorf("report: audit chain verification failed: %s", data.ChainError)
	}
	return nil
}

func formatMinor(minor int64, currency string) string {
	if minor <= 0 || currency == "" {
		return "-"
	}
	whole := minor / 100
	frac := minor % 100
	return fmt.Sprintf("%s %s.%02d", currency, formatWithCommas(whole), frac)
}

func formatWithCommas(n int64) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		b.WriteString(s[i : i+3])
		if i+3 < len(s) {
			b.WriteByte(',')
		}
	}
	return b.String()
}

func summarizeModes(m map[string]bool) string {
	if len(m) == 0 {
		return "unknown"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}

func calcLatencyStats(vals []float64) (avg, p50, p95, p99 float64) {
	if len(vals) == 0 {
		return 0, 0, 0, 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)

	var sum float64
	for _, v := range sorted {
		sum += v
	}
	avg = sum / float64(len(sorted))

	percentile := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return sorted[idx]
	}
	return avg, percentile(0.50), percentile(0.95), percentile(0.99)
}

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

const reportHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
  :root {
    --bg: #f1f5f9; --card: #ffffff; --text: #0f172a; --muted: #475569;
    --border: #e2e8f0; --header: #0f172a; --accent: #2563eb;
    --ok: #16a34a; --ok-bg: #dcfce7; --ok-fg: #166534;
    --warn: #d97706; --warn-bg: #fef3c7; --warn-fg: #92400e;
    --err: #dc2626; --err-bg: #fee2e2; --err-fg: #991b1b;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .topbar { background: var(--header); color: #f8fafc; padding: 24px 20px; }
  .topbar-inner { max-width: 1120px; margin: 0 auto; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; }
  .brand { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.12em; color: #94a3b8; font-weight: 700; margin-bottom: 4px; }
  h1 { margin: 0; font-size: 1.45rem; font-weight: 700; }
  .top-meta { color: #cbd5e1; font-size: 0.82rem; margin-top: 6px; }
  .top-meta code { color: #e2e8f0; background: rgba(255,255,255,0.1); padding: 2px 6px; border-radius: 4px; }
  .top-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .btn-print { background: rgba(255,255,255,0.12); color: #fff; border: 1px solid rgba(255,255,255,0.22); padding: 7px 14px; border-radius: 6px; font-size: 0.82rem; font-weight: 600; cursor: pointer; }
  .btn-print:hover { background: rgba(255,255,255,0.2); }
  .wrap { max-width: 1120px; margin: 24px auto 48px; padding: 0 20px; }
  .badge { display: inline-flex; align-items: center; padding: 5px 11px; border-radius: 999px; font-weight: 700; font-size: 0.75rem; letter-spacing: 0.04em; }
  .badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
  .badge-err { background: var(--err-bg); color: var(--err-fg); }
  .badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
  .proof { padding: 14px 18px; border-radius: 10px; margin-bottom: 20px; background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--ok); font-size: 0.88rem; }
  .proof.fail { border-left-color: var(--err); background: #fff5f5; }
  .proof code { word-break: break-all; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; }
  .card-label { font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 600; }
  .card-val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
  .card-sub { font-size: 0.8rem; color: var(--muted); margin-top: 2px; }
  .split-bar { display: flex; height: 10px; border-radius: 999px; overflow: hidden; background: var(--border); margin: 12px 0 6px; }
  .bar-ok { background: var(--ok); }
  .bar-warn { background: var(--warn); }
  .bar-err { background: var(--err); }
  .bar-accent { background: var(--accent); }
  .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 20px; margin-bottom: 20px; }
  section { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }
  .two-col section { margin-bottom: 0; }
  h2 { margin: 0 0 14px; font-size: 1.02rem; display: flex; justify-content: space-between; align-items: center; }
  .meter-row { margin-bottom: 12px; }
  .meter-row:last-child { margin-bottom: 0; }
  .meter-head { display: flex; justify-content: space-between; font-size: 0.84rem; margin-bottom: 4px; }
  .meter-track { height: 8px; background: var(--bg); border-radius: 999px; overflow: hidden; }
  .meter-fill { height: 100%; border-radius: 999px; }
  .controls { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
  .controls input { flex: 1; min-width: 200px; padding: 8px 12px; border: 1px solid var(--border); border-radius: 6px; font-size: 0.85rem; }
  .pill-btn { padding: 6px 12px; border-radius: 6px; border: 1px solid var(--border); background: var(--card); font-size: 0.8rem; font-weight: 600; cursor: pointer; color: var(--muted); }
  .pill-btn.active { background: var(--header); color: #fff; border-color: var(--header); }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; background: #f8fafc; }
  tbody tr:hover { background: #f8fafc; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; }
  .meta { color: var(--muted); font-size: 0.85rem; margin: 0; }
  footer { text-align: center; color: var(--muted); font-size: 0.78rem; margin-top: 24px; }
  @media print {
    body { background: #fff; }
    .topbar { background: #fff; color: #000; border-bottom: 2px solid #000; padding: 12px 0; }
    .top-meta, .brand { color: #333; }
    .top-meta code { color: #000; background: #eee; }
    .btn-print, .controls { display: none !important; }
    .card, section, .proof { break-inside: avoid; box-shadow: none; }
  }
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div>
      <div class="brand">Markov Risk Sidecar &middot; Compliance Audit Artifact</div>
      <h1>{{.Title}}</h1>
      <div class="top-meta">
        Ruleset <code>{{.RuleVersion}}</code> &middot; Mode <code>{{.ModeSummary}}</code> &middot;
        Window <code>{{.PeriodStart}}</code> to <code>{{.PeriodEnd}}</code> &middot;
        Generated {{.GeneratedAt}}
      </div>
    </div>
    <div class="top-actions">
      {{if .ChainVerified}}
        <span class="badge badge-ok">SHA-256 CHAIN VERIFIED</span>
      {{else}}
        <span class="badge badge-err">CHAIN INTEGRITY FAILED</span>
      {{end}}
      <button class="btn-print" onclick="window.print()">Print / Save PDF</button>
    </div>
  </div>
</header>

<main class="wrap">
  <div class="proof {{if not .ChainVerified}}fail{{end}}">
    {{if .ChainVerified}}
      <strong>Cryptographic Proof:</strong> Verified <strong>{{.TotalEntries}}</strong> tamper-evident entries
      (<code>seq {{.FirstSeq}}..{{.LastSeq}}</code>) from <code>{{.SourceFile}}</code>.<br>
      Head SHA-256: <code>{{.HeadHash}}</code>
    {{else}}
      <strong>Tamper Alert:</strong> {{.ChainError}}
    {{end}}
  </div>

  <div class="grid">
    <div class="card">
      <div class="card-label">Total Evaluated</div>
      <div class="card-val">{{.TotalEntries}}</div>
      <div class="card-sub">Zero raw PII persisted</div>
    </div>
    <div class="card">
      <div class="card-label">Allowed</div>
      <div class="card-val" style="color:var(--ok)">{{.AllowCount}}</div>
      <div class="card-sub">{{pct .AllowPct}} of volume</div>
    </div>
    <div class="card">
      <div class="card-label">Step-Up</div>
      <div class="card-val" style="color:var(--warn)">{{.StepUpCount}}</div>
      <div class="card-sub">{{pct .StepUpPct}} of volume</div>
    </div>
    <div class="card">
      <div class="card-label">Blocked</div>
      <div class="card-val" style="color:var(--err)">{{.BlockCount}}</div>
      <div class="card-sub">{{pct .BlockPct}} of volume</div>
    </div>
    <div class="card">
      <div class="card-label">Est. Spend Flagged</div>
      <div class="card-val">{{.SpendSummary}}</div>
      <div class="card-sub">Across {{.TotalFlagged}} flagged events</div>
    </div>
    <div class="card">
      <div class="card-label">Latency (p95 / p99)</div>
      <div class="card-val">{{ms .P95LatencyMs}}</div>
      <div class="card-sub">p50 {{ms .P50LatencyMs}} &middot; p99 {{ms .P99LatencyMs}}</div>
    </div>
  </div>

  <section>
    <h2>Decision Mix</h2>
    <div class="split-bar" aria-label="Decision distribution">
      <div class="bar-ok" style="width:{{pctW .AllowPct}}" title="ALLOW {{pct .AllowPct}}"></div>
      <div class="bar-warn" style="width:{{pctW .StepUpPct}}" title="STEP_UP {{pct .StepUpPct}}"></div>
      <div class="bar-err" style="width:{{pctW .BlockPct}}" title="BLOCK {{pct .BlockPct}}"></div>
    </div>
    <div class="meta">
      ALLOW {{pct .AllowPct}} &middot; STEP_UP {{pct .StepUpPct}} &middot; BLOCK {{pct .BlockPct}}
    </div>
  </section>

  <div class="two-col">
    <section>
      <h2>Risk Score Distribution</h2>
      {{range .ScoreBuckets}}
      <div class="meter-row">
        <div class="meter-head">
          <span><strong>{{.Label}}</strong> <span class="meta">({{.Range}})</span></span>
          <span>{{.Count}} ({{pct .Pct}})</span>
        </div>
        <div class="meter-track"><div class="meter-fill {{.Class}}" style="width:{{pctW .Pct}}"></div></div>
      </div>
      {{end}}
    </section>

    <section>
      <h2>Top Triggered Rules</h2>
      {{if .TopRules}}
        {{range .TopRules}}
        <div class="meter-row">
          <div class="meter-head">
            <code>{{.Code}}</code>
            <span>{{.Count}} ({{pct .Pct}})</span>
          </div>
          <div class="meter-track"><div class="meter-fill bar-accent" style="width:{{pctW .Pct}}"></div></div>
        </div>
        {{end}}
      {{else}}
        <p class="meta">No risk rules triggered in this audit log.</p>
      {{end}}
    </section>
  </div>

  {{if .RouteStats}}
  <section>
    <h2>Per-Route Breakdown</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Route ID</th><th>Evaluated</th><th>Flagged</th><th>Est. Spend Flagged</th></tr>
        </thead>
        <tbody>
          {{range .RouteStats}}
          <tr>
            <td><code>{{.RouteID}}</code></td>
            <td>{{.Total}}</td>
            <td>{{.Flagged}}</td>
            <td><code>{{.EstCostLabel}}</code></td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </section>
  {{end}}

  <section>
    <h2>
      <span>Flagged Events (STEP_UP &amp; BLOCK)</span>
      <span class="meta" id="rowCount">{{len .FlaggedEvents}} shown</span>
    </h2>
    {{if .FlaggedTruncated}}
    <p class="meta" style="margin-bottom:12px;">Showing first {{.MaxFlagged}} of {{.TotalFlagged}} flagged events. Summary metrics above reflect all {{.TotalEntries}} entries.</p>
    {{end}}

    {{if .FlaggedEvents}}
    <div class="controls">
      <input type="search" id="filterInput" placeholder="Filter by route, rule code, request ID, or hash..." aria-label="Filter flagged events">
      <button class="pill-btn active" data-action="ALL">All</button>
      <button class="pill-btn" data-action="BLOCK">BLOCK</button>
      <button class="pill-btn" data-action="STEP_UP">STEP_UP</button>
    </div>
    <div class="table-wrap">
      <table id="flaggedTable">
        <thead>
          <tr><th>Seq</th><th>Timestamp</th><th>Route</th><th>Score</th><th>Action</th><th>Effective</th><th>Est. Cost</th><th>Reasons</th><th>Hash</th></tr>
        </thead>
        <tbody>
          {{range .FlaggedEvents}}
          <tr data-action="{{.Action}}">
            <td>{{.Seq}}</td>
            <td><code>{{.Timestamp}}</code></td>
            <td><code>{{.RouteID}}</code></td>
            <td><strong>{{.Score}}</strong></td>
            <td>
              {{if eq .Action "BLOCK"}}<span class="badge badge-err">BLOCK</span>
              {{else}}<span class="badge badge-warn">STEP_UP</span>{{end}}
            </td>
            <td><code>{{.EffectiveAction}}</code></td>
            <td><code>{{.EstCost}}</code></td>
            <td><code>{{.Reasons}}</code></td>
            <td><code>{{.EntryHashShort}}</code></td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <p class="meta">No STEP_UP or BLOCK events recorded.</p>
    {{end}}
  </section>

  <footer>Generated by Markov Audit CLI &middot; Self-contained offline compliance artifact &middot; Zero raw PII</footer>
</main>

<script>
(function() {
  var input = document.getElementById('filterInput');
  var table = document.getElementById('flaggedTable');
  var countEl = document.getElementById('rowCount');
  if (!input || !table) return;
  var buttons = document.querySelectorAll('.pill-btn');
  var activeAction = 'ALL';

  function applyFilter() {
    var q = input.value.toLowerCase().trim();
    var rows = table.querySelectorAll('tbody tr');
    var visible = 0;
    rows.forEach(function(tr) {
      var act = tr.getAttribute('data-action');
      var text = tr.textContent.toLowerCase();
      var show = (activeAction === 'ALL' || act === activeAction) && (!q || text.indexOf(q) !== -1);
      tr.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    if (countEl) countEl.textContent = visible + ' shown';
  }

  input.addEventListener('input', applyFilter);
  buttons.forEach(function(btn) {
    btn.addEventListener('click', function() {
      buttons.forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      activeAction = btn.getAttribute('data-action');
      applyFilter();
    });
  });
})();
</script>
</body>
</html>
`
