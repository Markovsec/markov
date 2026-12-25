package audit

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleDecision(reqID string) DecisionRecord {
	return DecisionRecord{
		RuleVersion:     "v2.0.0",
		Mode:            "enforce",
		RequestID:       reqID,
		RouteID:         "payout_withdraw",
		AccountToken:    "tok_acct_9f82a1",
		Score:           85,
		Action:          "BLOCK",
		EffectiveAction: "BLOCK",
		EstCostMinor:    17500,
		Currency:        "ngn", // Normalized to "NGN" by ValidateDecision
		LatencyMs:       2.45,
		Reasons:         []string{"velocity_exceeded", "new_beneficiary"},
	}
}

func TestValidateDecision(t *testing.T) {
	t.Run("validates and normalizes currency", func(t *testing.T) {
		dec := sampleDecision("req_valid_1")
		if err := ValidateDecision(&dec); err != nil {
			t.Fatalf("expected valid decision, got %v", err)
		}
		if dec.Currency != "NGN" {
			t.Fatalf("expected normalized currency NGN, got %q", dec.Currency)
		}
	})

	cases := []struct {
		name   string
		mutate func(*DecisionRecord)
	}{
		{name: "missing request_id", mutate: func(d *DecisionRecord) { d.RequestID = "" }},
		{name: "control char in request_id", mutate: func(d *DecisionRecord) { d.RequestID = "req_1\nbad" }},
		{name: "negative est_cost_minor", mutate: func(d *DecisionRecord) { d.EstCostMinor = -1 }},
		{name: "invalid currency length", mutate: func(d *DecisionRecord) { d.Currency = "NAIRA" }},
		{name: "non-alpha currency", mutate: func(d *DecisionRecord) { d.Currency = "123" }},
		{name: "NaN latency_ms", mutate: func(d *DecisionRecord) { d.LatencyMs = math.NaN() }},
		{name: "Inf latency_ms", mutate: func(d *DecisionRecord) { d.LatencyMs = math.Inf(1) }},
		{name: "negative latency_ms", mutate: func(d *DecisionRecord) { d.LatencyMs = -0.1 }},
		{name: "control char in reason", mutate: func(d *DecisionRecord) { d.Reasons = []string{"ok", "bad\r\n"} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := sampleDecision("req_invalid")
			tc.mutate(&dec)
			err := ValidateDecision(&dec)
			if !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("expected ErrInvalidRecord for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestSealEnvelopeAtAndMicrosecondParity(t *testing.T) {
	dec := sampleDecision("req_micro_1")

	// Timestamp with sub-microsecond nanoseconds (789ns) vs Postgres TIMESTAMPTZ microsecond precision.
	tsWithNanos := time.Date(2026, 12, 23, 10, 15, 30, 123456789, time.FixedZone("WAT", 3600))
	tsTruncatedUTC := time.Date(2026, 12, 23, 9, 15, 30, 123456000, time.UTC)

	env1, _, err := SealEnvelopeAt(1, GenesisHash, dec, tsWithNanos)
	if err != nil {
		t.Fatalf("SealEnvelopeAt(tsWithNanos) failed: %v", err)
	}
	env2, _, err := SealEnvelopeAt(1, GenesisHash, dec, tsTruncatedUTC)
	if err != nil {
		t.Fatalf("SealEnvelopeAt(tsTruncatedUTC) failed: %v", err)
	}

	if env1.EntryHash != env2.EntryHash {
		t.Fatalf("microsecond truncation parity broken: %s != %s", env1.EntryHash, env2.EntryHash)
	}
	if !env1.WrittenAt.Equal(tsTruncatedUTC) {
		t.Fatalf("expected WrittenAt truncated to %v, got %v", tsTruncatedUTC, env1.WrittenAt)
	}

	// Verify both pass VerifyEnvelope identically.
	if err := VerifyEnvelope(env1, 1, GenesisHash); err != nil {
		t.Fatalf("VerifyEnvelope(env1) failed: %v", err)
	}
	if err := VerifyEnvelope(env2, 1, GenesisHash); err != nil {
		t.Fatalf("VerifyEnvelope(env2) failed: %v", err)
	}
}

func TestVerifyEnvelopeTamperDetection(t *testing.T) {
	ts := time.Date(2026, 12, 23, 11, 0, 0, 500000, time.UTC)
	env1, _, err := SealEnvelopeAt(1, GenesisHash, sampleDecision("req_1"), ts)
	if err != nil {
		t.Fatalf("seal env1: %v", err)
	}
	env2, _, err := SealEnvelopeAt(2, env1.EntryHash, sampleDecision("req_2"), ts.Add(time.Second))
	if err != nil {
		t.Fatalf("seal env2: %v", err)
	}

	t.Run("modified score triggers ErrHashMismatch", func(t *testing.T) {
		tampered := env2
		tampered.Decision.Score = 0
		if err := VerifyEnvelope(tampered, 2, env1.EntryHash); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch, got %v", err)
		}
	})

	t.Run("modified est_cost_minor triggers ErrHashMismatch", func(t *testing.T) {
		tampered := env2
		tampered.Decision.EstCostMinor = 0
		if err := VerifyEnvelope(tampered, 2, env1.EntryHash); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch, got %v", err)
		}
	})

	t.Run("sequence gap triggers ErrSequenceGap", func(t *testing.T) {
		if err := VerifyEnvelope(env2, 3, env1.EntryHash); !errors.Is(err, ErrSequenceGap) {
			t.Fatalf("expected ErrSequenceGap, got %v", err)
		}
	})

	t.Run("broken prev_hash triggers ErrPrevHashMismatch", func(t *testing.T) {
		if err := VerifyEnvelope(env2, 2, GenesisHash); !errors.Is(err, ErrPrevHashMismatch) {
			t.Fatalf("expected ErrPrevHashMismatch, got %v", err)
		}
	})

	t.Run("malformed hex digest triggers ErrInvalidHash", func(t *testing.T) {
		tampered := env1
		tampered.EntryHash = "not-a-valid-sha256"
		if err := VerifyEnvelope(tampered, 1, GenesisHash); !errors.Is(err, ErrInvalidHash) {
			t.Fatalf("expected ErrInvalidHash, got %v", err)
		}
	})
}

func TestJSONLSinkWriteVerifyResumeAndClose(t *testing.T) {
	ctx := context.Background()
	logPath := filepath.Join(t.TempDir(), "nested", "audit", "markov.jsonl")

	sink, err := NewJSONLSinkWithConfig(JSONLConfig{
		Path:        logPath,
		SyncOnWrite: true,
	})
	if err != nil {
		t.Fatalf("NewJSONLSinkWithConfig failed: %v", err)
	}

	if err := sink.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	for i := 0; i < 3; i++ {
		if err := sink.Write(ctx, sampleDecision("req_batch1")); err != nil {
			t.Fatalf("Write #%d failed: %v", i+1, err)
		}
	}

	stats := sink.Stats()
	if stats.Backend != "jsonl" || stats.WrittenTotal != 3 || stats.LastSeq != 3 || stats.ErrorsTotal != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Close must be idempotent, and subsequent Write/Ping must return ErrSinkClosed.
	if err := sink.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close should be no-op, got: %v", err)
	}
	if err := sink.Write(ctx, sampleDecision("req_after_close")); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("expected ErrSinkClosed on Write after Close, got %v", err)
	}
	if err := sink.Ping(ctx); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("expected ErrSinkClosed on Ping after Close, got %v", err)
	}

	// Re-open the same file and append 2 more records; chain must resume seamlessly at seq=4..5.
	resumed, err := NewJSONLSink(logPath)
	if err != nil {
		t.Fatalf("resume NewJSONLSink failed: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := resumed.Write(ctx, sampleDecision("req_batch2")); err != nil {
			t.Fatalf("resumed Write #%d failed: %v", i+1, err)
		}
	}
	if err := resumed.Close(); err != nil {
		t.Fatalf("resumed Close failed: %v", err)
	}

	count, err := VerifyJSONLFile(logPath)
	if err != nil {
		t.Fatalf("VerifyJSONLFile failed: %v", err)
	}
	if count != 5 {
		t.Fatalf("expected 5 verified records, got %d", count)
	}
}

func TestJSONLTamperDetectionAndCorruptTailResume(t *testing.T) {
	ctx := context.Background()
	logPath := filepath.Join(t.TempDir(), "tamper.jsonl")

	sink, err := NewJSONLSink(logPath)
	if err != nil {
		t.Fatalf("NewJSONLSink failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := sink.Write(ctx, sampleDecision("req_ok")); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Tamper with line 2's score on disk.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}

	var env Envelope
	if err := json.Unmarshal([]byte(lines[1]), &env); err != nil {
		t.Fatalf("unmarshal line 2: %v", err)
	}
	env.Decision.Score = 1 // Mutate without re-hashing
	tamperedLine, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal tampered line: %v", err)
	}
	lines[1] = string(tamperedLine)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	if _, err := VerifyJSONLFile(logPath); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch on tampered JSONL, got %v", err)
	}

	// Corrupt the tail line (simulating a partial crash write) and confirm resume rejects it.
	tailCorruptPath := filepath.Join(t.TempDir(), "corrupt_tail.jsonl")
	if err := os.WriteFile(tailCorruptPath, []byte(lines[0]+"\n"+lines[1]+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile corrupt tail: %v", err)
	}
	if _, err := NewJSONLSink(tailCorruptPath); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected NewJSONLSink to reject corrupted tail with ErrHashMismatch, got %v", err)
	}
}

func TestJSONLSinkConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	logPath := filepath.Join(t.TempDir(), "concurrent.jsonl")

	sink, err := NewJSONLSink(logPath)
	if err != nil {
		t.Fatalf("NewJSONLSink failed: %v", err)
	}

	const workers = 8
	const perWorker = 25
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if err := sink.Write(ctx, sampleDecision("req_concurrent")); err != nil {
					t.Errorf("concurrent Write failed: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	if err := sink.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	count, err := VerifyJSONLFile(logPath)
	if err != nil {
		t.Fatalf("VerifyJSONLFile failed after concurrent writes: %v", err)
	}
	if count != workers*perWorker {
		t.Fatalf("expected %d verified records, got %d", workers*perWorker, count)
	}
}
