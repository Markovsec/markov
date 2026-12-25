package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Markovsec/markov/pkg/audit"
)

func writeTestAuditLog(t *testing.T, records []audit.DecisionRecord, delayBetween time.Duration) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")

	sink, err := audit.NewJSONLSinkWithConfig(audit.JSONLConfig{
		Path:        logPath,
		SyncOnWrite: true,
	})
	if err != nil {
		t.Fatalf("init jsonl sink: %v", err)
	}

	ctx := context.Background()
	for i, rec := range records {
		if i > 0 && delayBetween > 0 {
			time.Sleep(delayBetween)
		}
		if err := sink.Write(ctx, rec); err != nil {
			_ = sink.Close()
			t.Fatalf("write audit record %d: %v", i, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("close jsonl sink: %v", err)
	}
	return logPath
}

func TestRunReport_ValidAndSpendAggregation(t *testing.T) {
	logPath := writeTestAuditLog(t, []audit.DecisionRecord{
		{
			RuleVersion:     "v0.2.0",
			Mode:            "enforce",
			RequestID:       "req_allow_1",
			RouteID:         "auth.otp_send",
			Score:           10,
			Action:          "ALLOW",
			EffectiveAction: "ALLOW",
			EstCostMinor:    400, // Should NOT be counted in flagged spend
			Currency:        "NGN",
			LatencyMs:       0.45,
		},
		{
			RuleVersion:     "v0.2.0",
			Mode:            "enforce",
			RequestID:       "req_stepup_1",
			RouteID:         "payment.payout",
			Score:           55,
			Action:          "STEP_UP",
			EffectiveAction: "STEP_UP",
			EstCostMinor:    5000, // NGN 50.00
			Currency:        "NGN",
			LatencyMs:       1.10,
			Reasons:         []string{"new_device"},
		},
		{
			RuleVersion:     "v0.2.0",
			Mode:            "enforce",
			RequestID:       "req_block_1",
			RouteID:         "auth.otp_send",
			Score:           85,
			Action:          "BLOCK",
			EffectiveAction: "BLOCK",
			EstCostMinor:    400, // NGN 4.00
			Currency:        "NGN",
			LatencyMs:       0.80,
			Reasons:         []string{"velocity_exceeded"},
		},
	}, 0)

	outPath := filepath.Join(t.TempDir(), "report.html")
	var stdout bytes.Buffer

	err := runReport(context.Background(), []string{
		"-file", logPath,
		"-out", outPath,
		"-title", "Markov NGN Test Receipt",
	}, &stdout)
	if err != nil {
		t.Fatalf("runReport returned unexpected error: %v", err)
	}

	outStr := stdout.String()
	for _, want := range []string{"3 entries", "flagged=2", "spend=NGN 54.00", "chain_verified=true"} {
		if !strings.Contains(outStr, want) {
			t.Errorf("stdout %q missing %q", outStr, want)
		}
	}

	htmlBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read generated html: %v", err)
	}
	html := string(htmlBytes)

	for _, want := range []string{
		"Markov NGN Test Receipt",
		"SHA-256 CHAIN VERIFIED",
		"NGN 54.00",
		"NGN 50.00",
		"NGN 4.00",
		"payment.payout",
		"auth.otp_send",
		"velocity_exceeded",
		"new_device",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("generated HTML missing %q", want)
		}
	}
}

func TestRunReport_SinceLookback(t *testing.T) {
	// Sleep between writes so entry 1 falls outside -since while keeping a valid SHA-256 chain.
	logPath := writeTestAuditLog(t, []audit.DecisionRecord{
		{
			RuleVersion:     "v0.2.0",
			Mode:            "shadow",
			RequestID:       "req_old",
			RouteID:         "auth.otp_send",
			Score:           90,
			Action:          "BLOCK",
			EffectiveAction: "ALLOW",
			EstCostMinor:    10000, // NGN 100.00 (outside window)
			Currency:        "NGN",
			LatencyMs:       0.50,
			Reasons:         []string{"old_rule"},
		},
		{
			RuleVersion:     "v0.2.0",
			Mode:            "shadow",
			RequestID:       "req_recent",
			RouteID:         "payment.payout",
			Score:           82,
			Action:          "BLOCK",
			EffectiveAction: "ALLOW",
			EstCostMinor:    2500, // NGN 25.00 (inside window)
			Currency:        "NGN",
			LatencyMs:       0.60,
			Reasons:         []string{"recent_rule"},
		},
	}, 400*time.Millisecond)

	outPath := filepath.Join(t.TempDir(), "recent.html")
	var stdout bytes.Buffer

	err := runReport(context.Background(), []string{
		"-file", logPath,
		"-out", outPath,
		"-since", "200ms",
	}, &stdout)
	if err != nil {
		t.Fatalf("runReport with -since failed: %v", err)
	}

	outStr := stdout.String()
	for _, want := range []string{"1 entries", "flagged=1", "spend=NGN 25.00", "chain_verified=true"} {
		if !strings.Contains(outStr, want) {
			t.Errorf("stdout %q missing %q", outStr, want)
		}
	}

	htmlBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read generated html: %v", err)
	}
	html := string(htmlBytes)

	if !strings.Contains(html, "recent_rule") {
		t.Errorf("expected recent_rule in filtered HTML")
	}
	if strings.Contains(html, "old_rule") {
		t.Errorf("did not expect old_rule in -since filtered HTML")
	}
}

func TestRunReport_TamperDetection(t *testing.T) {
	logPath := writeTestAuditLog(t, []audit.DecisionRecord{
		{
			RuleVersion:     "v0.2.0",
			Mode:            "enforce",
			RequestID:       "req_1",
			RouteID:         "payment.payout",
			Score:           15,
			Action:          "ALLOW",
			EffectiveAction: "ALLOW",
			LatencyMs:       0.30,
		},
		{
			RuleVersion:     "v0.2.0",
			Mode:            "enforce",
			RequestID:       "req_2",
			RouteID:         "payment.payout",
			Score:           85,
			Action:          "BLOCK",
			EffectiveAction: "BLOCK",
			EstCostMinor:    5000,
			Currency:        "NGN",
			LatencyMs:       0.70,
			Reasons:         []string{"velocity_exceeded"},
		},
	}, 0)

	// Tamper with the second entry's score without updating its SHA-256 entry_hash.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	tampered := strings.Replace(string(raw), `"score":85`, `"score":10`, 1)
	if tampered == string(raw) {
		t.Fatal("failed to mutate score in audit log fixture")
	}
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered log: %v", err)
	}

	outPath := filepath.Join(t.TempDir(), "tampered.html")
	var stdout bytes.Buffer

	err = runReport(context.Background(), []string{
		"-file", logPath,
		"-out", outPath,
	}, &stdout)
	if err == nil {
		t.Fatal("expected tamper verification error, got nil")
	}
	if !strings.Contains(err.Error(), "audit chain verification failed") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Report should still be written with the tamper alert banner for forensic review.
	htmlBytes, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("expected forensic html report to be written: %v", readErr)
	}
	html := string(htmlBytes)
	for _, want := range []string{"CHAIN INTEGRITY FAILED", "Tamper Alert"} {
		if !strings.Contains(html, want) {
			t.Errorf("tampered HTML missing %q", want)
		}
	}
}

func TestRunReport_ValidationErrors(t *testing.T) {
	emptyLog := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(emptyLog, nil, 0o600); err != nil {
		t.Fatalf("create empty log: %v", err)
	}

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "missing file flag",
			args:    []string{"-out", filepath.Join(t.TempDir(), "out.html")},
			wantErr: "-file is required",
		},
		{
			name:    "invalid max-flagged",
			args:    []string{"-file", emptyLog, "-max-flagged", "0"},
			wantErr: "-max-flagged must be at least 1",
		},
		{
			name:    "empty audit log",
			args:    []string{"-file", emptyLog, "-out", filepath.Join(t.TempDir(), "out.html")},
			wantErr: "is empty",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runReport(context.Background(), tc.args, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("runReport(%v) err = %v, want substring %q", tc.args, err, tc.wantErr)
			}
		})
	}
}
