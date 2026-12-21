package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Markovsec/markov/pkg/markov"
)

func TestJSONLSink_WriteChainAndPIIScrubbing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "audit.jsonl")

	sink, err := NewJSONLSink(DefaultJSONLConfig(path))
	if err != nil {
		t.Fatalf("NewJSONLSink: %v", err)
	}

	ctx := context.Background()
	if err := sink.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Write 3 decisions, including one with accidental raw PII in a signal description
	for i := 1; i <= 3; i++ {
		err := sink.Write(ctx, markov.Decision{
			RequestID:       fmt.Sprintf("req-%d", i),
			TenantID:        "ng-fintech-1",
			RuleVersion:     "2026.12-ng-v1",
			Action:          markov.ActionBlock,
			EffectiveAction: markov.ActionBlock,
			Score:           88,
			Reasons:         []string{"NG_MULE_SINK_FANIN"},
			Signals: []markov.Signal{{
				Code:        "TEST_SIG",
				Description: "Matched phone 08031234567 and email leak@example.com",
			}},
			Timestamp: time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second close
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Read back and verify JSONL structure, hash chain continuity, and PII scrubbing
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if strings.Contains(string(raw), "08031234567") || strings.Contains(string(raw), "leak@example.com") {
		t.Fatalf("raw PII leaked into audit log: %s", string(raw))
	}

	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	prevHash := genesisHash
	count := 0
	for scanner.Scan() {
		count++
		var env AuditEnvelope
		if err := json.Unmarshal(scanner.Bytes(), &env); err != nil {
			t.Fatalf("line %d unmarshal: %v", count, err)
		}
		if env.Seq != uint64(count) {
			t.Fatalf("line %d: got seq=%d, want %d", count, env.Seq, count)
		}
		if env.PrevHash != prevHash {
			t.Fatalf("line %d: broken hash chain: got prev=%q want %q", count, env.PrevHash, prevHash)
		}
		if len(env.EntryHash) != 64 {
			t.Fatalf("line %d: invalid entry_hash %q", count, env.EntryHash)
		}
		prevHash = env.EntryHash
	}
	if count != 3 {
		t.Fatalf("expected 3 audit lines, got %d", count)
	}
}

func TestJSONLSink_SizeBasedRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	cfg := DefaultJSONLConfig(path)
	cfg.MaxFileSize = 400 // Tiny threshold to force multiple rotations
	sink, err := NewJSONLSink(cfg)
	if err != nil {
		t.Fatalf("NewJSONLSink: %v", err)
	}

	for i := 0; i < 10; i++ {
		if err := sink.Write(context.Background(), markov.Decision{
			RequestID: fmt.Sprintf("rot-%d", i),
			Action:    markov.ActionAllow,
			Timestamp: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) < 2 {
		t.Fatalf("expected rotated audit files, found only %d file(s)", len(entries))
	}
}

func TestJSONLSink_ConcurrentWritesAndGuards(t *testing.T) {
	if _, err := NewJSONLSink(JSONLConfig{}); !errors.Is(err, ErrEmptyPath) {
		t.Fatalf("expected ErrEmptyPath, got %v", err)
	}

	var nilSink *JSONLSink
	if err := nilSink.Ping(context.Background()); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("expected ErrSinkClosed on nil Ping, got %v", err)
	}
	if err := nilSink.Close(); err != nil {
		t.Fatalf("expected nil on nil Close, got %v", err)
	}

	path := filepath.Join(t.TempDir(), "concurrent.jsonl")
	sink, err := NewJSONLSink(DefaultJSONLConfig(path))
	if err != nil {
		t.Fatalf("NewJSONLSink: %v", err)
	}

	const workers = 10
	const perWorker = 25
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if err := sink.Write(context.Background(), markov.Decision{
					RequestID: fmt.Sprintf("w%d-%d", id, i),
					Action:    markov.ActionAllow,
				}); err != nil {
					t.Errorf("Write error: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()
	_ = sink.Close()

	if err := sink.Write(context.Background(), markov.Decision{}); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("expected ErrSinkClosed after Close, got %v", err)
	}
}

func BenchmarkJSONLSink_Write_Parallel(b *testing.B) {
	path := filepath.Join(b.TempDir(), "bench.jsonl")
	cfg := DefaultJSONLConfig(path)
	cfg.MaxFileSize = 0 // Disable rotation during micro-benchmark
	sink, err := NewJSONLSink(cfg)
	if err != nil {
		b.Fatalf("NewJSONLSink: %v", err)
	}
	defer sink.Close()

	ctx := context.Background()
	dec := markov.Decision{
		RequestID:       "bench-1",
		TenantID:        "ng-fintech-1",
		RuleVersion:     "2026.12-ng-v1",
		Action:          markov.ActionAllow,
		EffectiveAction: markov.ActionAllow,
		Score:           12,
		Timestamp:       time.Now().UTC(),
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = sink.Write(ctx, dec)
		}
	})
}




func TestJSONLSink_RestartContinuity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart_audit.jsonl")

	// Run 1: write 2 entries and close
	sink1, err := NewJSONLSink(DefaultJSONLConfig(path))
	if err != nil {
		t.Fatalf("sink1 init: %v", err)
	}
	for i := 1; i <= 2; i++ {
		if err := sink1.Write(context.Background(), markov.Decision{
			RequestID:       fmt.Sprintf("run1-%d", i),
			Score:           10,
			Action:          markov.ActionAllow,
			EffectiveAction: markov.ActionAllow,
		}); err != nil {
			t.Fatalf("sink1 write %d: %v", i, err)
		}
	}
	if err := sink1.Close(); err != nil {
		t.Fatalf("sink1 close: %v", err)
	}

	// Run 2 (simulated container restart): reopen same file and write 2 more entries
	sink2, err := NewJSONLSink(DefaultJSONLConfig(path))
	if err != nil {
		t.Fatalf("sink2 init: %v", err)
	}
	for i := 3; i <= 4; i++ {
		if err := sink2.Write(context.Background(), markov.Decision{
			RequestID:       fmt.Sprintf("run2-%d", i),
			Score:           95,
			Action:          markov.ActionBlock,
			EffectiveAction: markov.ActionBlock,
		}); err != nil {
			t.Fatalf("sink2 write %d: %v", i, err)
		}
	}
	if err := sink2.Close(); err != nil {
		t.Fatalf("sink2 close: %v", err)
	}

	// Verify all 4 lines form one unbroken SHA-256 chain (seq 1..4)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines across restart, got %d", len(lines))
	}

	expectedPrev := "0000000000000000000000000000000000000000000000000000000000000000"
	for i, line := range lines {
		entry, err := VerifyEntry([]byte(line))
		if err != nil {
			t.Fatalf("line %d VerifyEntry failed: %v", i+1, err)
		}
		if entry.Seq != uint64(i+1) {
			t.Fatalf("line %d: expected seq %d, got %d", i+1, i+1, entry.Seq)
		}
		if entry.PrevHash != expectedPrev {
			t.Fatalf("line %d: chain broken across restart (got %s, want %s)", i+1, entry.PrevHash, expectedPrev)
		}
		expectedPrev = entry.EntryHash
	}
}