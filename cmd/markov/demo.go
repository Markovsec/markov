package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Markovsec/markov/internal/audit"
	"github.com/Markovsec/markov/internal/engine"
	"github.com/Markovsec/markov/internal/privacy"
	"github.com/Markovsec/markov/internal/rules"
	"github.com/Markovsec/markov/internal/store"
	"github.com/Markovsec/markov/pkg/markov"
)

type demoStep struct {
	Label   string
	Request *markov.Request
	Silent  bool // Seed traffic (e.g., fan-in setup) without cluttering the summary table
}

type demoRow struct {
	Scenario        string   `json:"scenario"`
	Event           string   `json:"event"`
	Score           int      `json:"score"`
	Action          string   `json:"action"`
	EffectiveAction string   `json:"effective_action"`
	LatencyMs       float64  `json:"latency_ms"`
	Reasons         []string `json:"reasons"`
}

// demoReport summarizes the results of the Nigerian fintech attack simulator.
// It is emitted as JSON when -json is passed to markov demo.
// It is also used internally to render a human-readable summary table.
// The report includes the product mode, rule version and checksum, max evaluation latency, dropped audits, and a list of demoRow results.

type demoReport struct {
	Mode          string    `json:"mode"`
	RuleVersion   string    `json:"rule_version"`
	RuleChecksum  string    `json:"rule_checksum"`
	MaxLatencyMs  float64   `json:"max_latency_ms"`
	DroppedAudits uint64    `json:"dropped_audits"`
	Results       []demoRow `json:"results"`
}

// runDemo executes the built-in Nigerian fintech attack simulator against the live Markov engine.
// Invoke via: markov demo [-mode enforce|shadow] [-rules path/to/rules.yaml] [-audit path/to/audit.jsonl] [-json]
func runDemo(ctx context.Context, args []string, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if out == nil {
		out = io.Discard
	}

	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(out)

	modeFlag := fs.String("mode", "enforce", "Engine mode: enforce or shadow")
	rulesPath := fs.String("rules", "", "Optional path to a custom YAML ruleset (defaults to embedded Nigeria Pack)")
	auditPath := fs.String("audit", "", "Optional path to write tamper-evident JSONL audit log")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output instead of a table")

	if err := fs.Parse(args); err != nil {
		return err
	}

	mode, err := parseDemoMode(*modeFlag)
	if err != nil {
		return err
	}

	// 1. Generate a fresh 32-byte ephemeral salt (zero hardcoded secrets).
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("demo: generate ephemeral salt: %w", err)
	}

	hasher, err := privacy.NewHasher(salt)
	if err != nil {
		return fmt.Errorf("demo: init hasher: %w", err)
	}

	var ruleSet *rules.CompiledRuleSet
	if strings.TrimSpace(*rulesPath) != "" {
		ruleSet, err = rules.LoadFromFile(*rulesPath)
		if err != nil {
			return fmt.Errorf("demo: load custom rules: %w", err)
		}
	}

	memStore := store.NewMemoryStore(store.DefaultMemoryConfig())

	pipe, err := engine.NewPipeline(engine.Config{
		Hasher:  hasher,
		Store:   memStore,
		RuleSet: ruleSet,
	})
	if err != nil {
		_ = memStore.Close()
		return fmt.Errorf("demo: init pipeline: %w", err)
	}

	opts := []markov.Option{
		markov.WithMode(mode),
		markov.WithStore(memStore),
		markov.WithEvaluator(pipe),
	}

	var sink *audit.JSONLSink
	if strings.TrimSpace(*auditPath) != "" {
		sink, err = audit.NewJSONLSink(audit.DefaultJSONLConfig(*auditPath))
		if err != nil {
			_ = memStore.Close()
			return fmt.Errorf("demo: init audit sink: %w", err)
		}
		opts = append(opts, markov.WithAuditSink(sink))
	}

	eng, err := markov.NewEngine(opts...)
	if err != nil {
		if sink != nil {
			_ = sink.Close()
		}
		_ = memStore.Close()
		return fmt.Errorf("demo: init engine: %w", err)
	}

	// 2. Execute Nigerian fintech scenarios (legitimate + adversarial).
	base := time.Now().UTC().Truncate(time.Second)
	steps := buildDemoScenarios(base)

	rows := make([]demoRow, 0, len(steps))
	var maxLatency float64

	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			_ = eng.Close()
			return err
		}
		dec := eng.Evaluate(ctx, step.Request)
		if step.Silent {
			continue
		}
		if dec.LatencyMs > maxLatency {
			maxLatency = dec.LatencyMs
		}
		rows = append(rows, demoRow{
			Scenario:        step.Label,
			Event:           string(step.Request.EventState),
			Score:           dec.Score,
			Action:          string(dec.Action),
			EffectiveAction: string(dec.EffectiveAction),
			LatencyMs:       dec.LatencyMs,
			Reasons:         dec.Reasons,
		})
	}

	// Explicitly drain and fsync audit logs before reporting results.
	dropped := eng.DroppedAudits()
	if err := eng.Close(); err != nil {
		return fmt.Errorf("demo: close engine: %w", err)
	}

	ver, checksum := pipe.RuleSetMeta()
	report := demoReport{
		Mode:          string(mode),
		RuleVersion:   ver,
		RuleChecksum:  shortHash(checksum, 12),
		MaxLatencyMs:  maxLatency,
		DroppedAudits: dropped,
		Results:       rows,
	}

	if *jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	// 3. Render crisp summary table.
	fmt.Fprintf(out, "\nMarkov v0.1 Demo Simulator | Mode: %s | Rules: %s (%s)\n",
		report.Mode, report.RuleVersion, report.RuleChecksum)
	fmt.Fprintln(out, strings.Repeat("-", 96))

	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SCENARIO\tEVENT\tSCORE\tACTION\tEFFECTIVE\tLATENCY\tREASONS")
	for _, r := range rows {
		reasons := "-"
		if len(r.Reasons) > 0 {
			reasons = strings.Join(r.Reasons, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%.3fms\t%s\n",
			r.Scenario, r.Event, r.Score, r.Action, r.EffectiveAction, r.LatencyMs, reasons)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("demo: flush output: %w", err)
	}

	fmt.Fprintln(out, strings.Repeat("-", 96))
	fmt.Fprintf(out, "Max evaluation latency: %.3fms (budget: 15.000ms) | Dropped audits: %d\n",
		report.MaxLatencyMs, report.DroppedAudits)
	if strings.TrimSpace(*auditPath) != "" {
		fmt.Fprintf(out, "Tamper-evident CBN audit log written to: %s\n", *auditPath)
	}
	fmt.Fprintln(out)
	return nil
}

// parseDemoMode parses the -mode flag for the demo command, returning the corresponding markov.Mode.
// It returns an error if the input is invalid.
// Valid inputs are "enforce" and "shadow" (case-insensitive).
// This function is used to configure the Markov engine mode for the demo simulator.
// It ensures that the demo scenarios are evaluated in the correct mode, affecting how decisions are enforced or logged.

func parseDemoMode(raw string) (markov.Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "enforce":
		return markov.ModeEnforce, nil
	case "shadow":
		return markov.ModeShadow, nil
	default:
		return "", fmt.Errorf("demo: invalid -mode %q (must be 'enforce' or 'shadow')", raw)
	}
}

func shortHash(h string, n int) string {
	if len(h) <= n {
		return h
	}
	return h[:n]
}

func buildDemoScenarios(base time.Time) []demoStep {
	const tenant = "ng-demo-fintech"

	steps := []demoStep{
		// Scenario 1: Legitimate retail transfer (phonetic/transposed Nigerian name match)
		{
			Label: "1. Legit Retail Transfer (N15k)",
			Request: &markov.Request{
				RequestID:           "demo-legit-01",
				TenantID:            tenant,
				Timestamp:           base,
				Route:               "/v1/transfers",
				Method:              "POST",
				AccountID:           "acct-retail-001",
				EventState:          markov.StateCashout,
				AmountMinor:         1500000, // NGN 15,000
				Currency:            "NGN",
				Phone:               "08031234567",
				Email:               "Abdul.daniel@gmail.com",
				DeclaredName:        "Abdul Daniel",
				AccountName:         "Abdul Daniel",
				DestinationAccount:  "0123456789",
				DestinationBankCode: "058",
				DeviceHash:          "dev-iphone-clean-01",
				IPSubnet:            "102.89.23.0/24",
			},
		},

		// Scenario 2: KYC / BVN Name Mismatch + High-Entropy Synthetic Bot Email
		{
			Label: "2. KYC Mismatch + Bot Email",
			Request: &markov.Request{
				RequestID:    "demo-kyc-02",
				TenantID:     tenant,
				Timestamp:    base.Add(5 * time.Second),
				Route:        "/v1/kyc/verify",
				Method:       "POST",
				AccountID:    "acct-synth-002",
				EventState:   markov.StateKYCStep,
				Phone:        "08120001122",
				Email:        "x9k2m7q4p8z1v3@tempmail.ng",
				DeclaredName: "Chukwuemeka Okafor",
				AccountName:  "Tunde Balogun",
				DeviceHash:   "dev-emulator-01",
				IPSubnet:     "105.112.44.0/24",
			},
		},
	}

	// Scenario 3 Setup (Silent): 5 distinct senders fanning into mule sink NUBAN 9988776655
	for i := 1; i <= 5; i++ {
		steps = append(steps, demoStep{
			Label:  fmt.Sprintf("seed-mule-fanin-%d", i),
			Silent: true,
			Request: &markov.Request{
				RequestID:           fmt.Sprintf("demo-seed-fan-%d", i),
				TenantID:            tenant,
				Timestamp:           base.Add(time.Duration(i) * time.Second),
				Route:               "/v1/transfers",
				Method:              "POST",
				AccountID:           fmt.Sprintf("acct-victim-%03d", i),
				EventState:          markov.StateCashout,
				AmountMinor:         2500000,
				Currency:            "NGN",
				DestinationAccount:  "9988776655",
				DestinationBankCode: "058",
			},
		})
	}

	// Scenario 3 Setup (Silent): Mule account receives rapid deposit
	steps = append(steps, demoStep{
		Label:  "seed-mule-deposit",
		Silent: true,
		Request: &markov.Request{
			RequestID:   "demo-mule-dep-01",
			TenantID:    tenant,
			Timestamp:   base.Add(10 * time.Second),
			Route:       "/v1/deposits",
			Method:      "POST",
			AccountID:   "acct-mule-003",
			EventState:  markov.StateDeposit,
			AmountMinor: 5000000,
			Currency:    "NGN",
		},
	})

	// Scenario 3 Attack: Rapid Deposit->Cashout (25s) + Mule Sink Fan-In + KYC Mismatch
	steps = append(steps, demoStep{
		Label: "3. Mule Fan-In + Rapid Cashout",
		Request: &markov.Request{
			RequestID:           "demo-mule-cashout-03",
			TenantID:            tenant,
			Timestamp:           base.Add(35 * time.Second),
			Route:               "/v1/cashout",
			Method:              "POST",
			AccountID:           "acct-mule-003",
			EventState:          markov.StateCashout,
			AmountMinor:         5000000, // NGN 50,000
			Currency:            "NGN",
			DeclaredName:        "Ibrahim Musa",
			AccountName:         "Blessing Adeyemi",
			DestinationAccount:  "9988776655",
			DestinationBankCode: "058",
			DeviceHash:          "dev-mule-01",
			IPSubnet:            "197.210.55.0/24",
		},
	})

	// Scenario 4 Setup (Silent): Device farm reusing 1 device across 4 accounts + phone burst
	for i := 1; i <= 5; i++ {
		steps = append(steps, demoStep{
			Label:  fmt.Sprintf("seed-device-farm-%d", i),
			Silent: true,
			Request: &markov.Request{
				RequestID:  fmt.Sprintf("demo-farm-seed-%d", i),
				TenantID:   tenant,
				Timestamp:  base.Add(40*time.Second + time.Duration(i)*time.Second),
				Route:      "/v1/login",
				Method:     "POST",
				AccountID:  fmt.Sprintf("acct-farm-%03d", i),
				EventState: markov.StateLogin,
				Phone:      "09098887766",
				DeviceHash: "dev-farm-shared-99",
				IPSubnet:   "41.190.12.0/24",
			},
		})
	}

	// Scenario 4 Attack: 6th burst request from the same device farm & phone within 1 minute
	steps = append(steps, demoStep{
		Label: "4. Device Farm + Phone Burst",
		Request: &markov.Request{
			RequestID:  "demo-farm-burst-04",
			TenantID:   tenant,
			Timestamp:  base.Add(48 * time.Second),
			Route:      "/v1/login",
			Method:     "POST",
			AccountID:  "acct-farm-006",
			EventState: markov.StateLogin,
			Phone:      "09098887766",
			DeviceHash: "dev-farm-shared-99",
			IPSubnet:   "41.190.12.0/24",
		},
	})

	return steps
}
