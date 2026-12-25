package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Markovsec/markov/internal/audit"
	"github.com/Markovsec/markov/pkg/markov"
)

func writeSampleAuditLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	sink, err := audit.NewJSONLSink(audit.DefaultJSONLConfig(path))
	if err != nil {
		t.Fatalf("NewJSONLSink: %v", err)
	}

	decisions := []*markov.Decision{
		{RequestID: "req-1", Score: 2, Action: markov.ActionAllow, EffectiveAction: markov.ActionAllow},
		{RequestID: "req-2", Score: 58, Action: markov.ActionStepUp, EffectiveAction: markov.ActionStepUp},
		{RequestID: "req-3", Score: 98, Action: markov.ActionBlock, EffectiveAction: markov.ActionBlock},
	}
	for _, d := range decisions {
		if err := sink.Write(context.Background(), *d); err != nil {
			t.Fatalf("sink.Write(%s): %v", d.RequestID, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("sink.Close: %v", err)
	}
	return path
}

func TestVerify_ValidFileAndStdin(t *testing.T) {
	path := writeSampleAuditLog(t)

	// 1. Verify from file
	var out bytes.Buffer
	if err := runVerifyIO(context.Background(), []string{"-file", path, "-json"}, nil, &out); err != nil {
		t.Fatalf("expected valid log to pass, got error: %v\noutput: %s", err, out.String())
	}
	var rep verifyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if !rep.Valid || rep.TotalLines != 3 || rep.FirstSeq != 1 || rep.LastSeq != 3 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// 2. Verify from stdin (-file -)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	out.Reset()
	if err := runVerifyIO(context.Background(), []string{"-file", "-"}, bytes.NewReader(raw), &out); err != nil {
		t.Fatalf("expected stdin verification to pass, got: %v", err)
	}
	if !strings.Contains(out.String(), "PASS: stdin verified") {
		t.Fatalf("unexpected stdin output: %s", out.String())
	}
}

func TestVerify_CatchesPayloadTampering(t *testing.T) {
	path := writeSampleAuditLog(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}

	// Tamper with line 3: silently change BLOCK -> ALLOW without touching hashes
	tampered := strings.Replace(string(raw), `"BLOCK"`, `"ALLOW"`, 1)
	tamperedPath := filepath.Join(t.TempDir(), "tampered.jsonl")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0600); err != nil {
		t.Fatalf("write tampered file: %v", err)
	}

	var out bytes.Buffer
	err = runVerifyIO(context.Background(), []string{"-file", tamperedPath, "-json"}, nil, &out)
	if err == nil {
		t.Fatalf("expected tampered payload to fail verification, but it passed")
	}

	var rep verifyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.Valid || rep.FailedLine != 3 || rep.FailureCode != "payload_tampered" {
		t.Fatalf("expected payload_tampered at line 3, got: %+v", rep)
	}
}

func TestVerify_CatchesDeletedLineAndPositionalArgs(t *testing.T) {
	path := writeSampleAuditLog(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}

	// Delete line 2 (seq 2) -> line 2 now has seq 3
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	deleted := strings.Join([]string{lines[0], lines[2]}, "\n") + "\n"

	var out bytes.Buffer
	err = runVerifyIO(context.Background(), []string{"-file", "-", "-json"}, strings.NewReader(deleted), &out)
	if err == nil {
		t.Fatalf("expected deleted line to fail verification")
	}
	var rep verifyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.FailedLine != 2 || rep.FailureCode != "sequence_gap" {
		t.Fatalf("expected sequence_gap at line 2, got: %+v", rep)
	}

	// Reject stray positional args
	if err := runVerifyIO(context.Background(), []string{path}, nil, &out); err == nil {
		t.Fatalf("expected error for positional argument without -file")
	}
}
