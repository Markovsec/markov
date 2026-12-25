package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Markovsec/markov/internal/privacy"
	"github.com/Markovsec/markov/internal/rules"
	"github.com/Markovsec/markov/internal/store"
	"github.com/Markovsec/markov/pkg/markov"
)

type stubThreatFeed struct {
	hits  map[string]markov.ThreatSignal
	err   error
	delay time.Duration
}

func (s *stubThreatFeed) Ping(context.Context) error { return nil }
func (s *stubThreatFeed) Close() error               { return nil }
func (s *stubThreatFeed) ReportAsync(string, string) {}

func (s *stubThreatFeed) LookupBatch(ctx context.Context, hashes []string) (map[string]markov.ThreatSignal, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.err != nil {
		return nil, s.err
	}
	out := make(map[string]markov.ThreatSignal)
	for _, h := range hashes {
		if hit, ok := s.hits[h]; ok {
			out[h] = hit
		}
	}
	return out, nil
}

func newTestPipeline(t *testing.T, tf markov.ThreatFeed) (*Pipeline, *privacy.Hasher, *store.MemoryStore) {
	t.Helper()
	hasher, err := privacy.NewHasher([]byte("markov-test-salt-32-bytes-minimum"))
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	st := store.NewMemoryStore(store.DefaultMemoryConfig())
	p, err := NewPipeline(Config{
		Hasher:            hasher,
		Store:             st,
		ThreatFeed:        tf,
		ThreatFeedTimeout: 5 * time.Millisecond,
	})
	if err != nil {
		st.Close()
		t.Fatalf("NewPipeline: %v", err)
	}
	return p, hasher, st
}

func TestNewPipeline_ValidationAndGuards(t *testing.T) {
	hasher, _ := privacy.NewHasher([]byte("markov-test-salt-32-bytes-minimum"))
	st := store.NewMemoryStore(store.DefaultMemoryConfig())
	defer st.Close()

	if _, err := NewPipeline(Config{Store: st}); !errors.Is(err, ErrNilHasher) {
		t.Fatalf("expected ErrNilHasher, got %v", err)
	}
	if _, err := NewPipeline(Config{Hasher: hasher}); !errors.Is(err, ErrNilStore) {
		t.Fatalf("expected ErrNilStore, got %v", err)
	}

	var nilPipe *Pipeline
	if _, err := nilPipe.Evaluate(context.Background(), &markov.Request{}); !errors.Is(err, ErrNilPipeline) {
		t.Fatalf("expected ErrNilPipeline, got %v", err)
	}
	if err := nilPipe.Ping(context.Background()); !errors.Is(err, ErrNilPipeline) {
		t.Fatalf("expected ErrNilPipeline on Ping, got %v", err)
	}

	p, _, st2 := newTestPipeline(t, nil)
	defer st2.Close()

	if _, err := p.Evaluate(context.Background(), nil); !errors.Is(err, ErrNilRequest) {
		t.Fatalf("expected ErrNilRequest, got %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Evaluate(canceledCtx, &markov.Request{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestPipeline_CleanLegitTransaction_Allows(t *testing.T) {
	p, _, st := newTestPipeline(t, nil)
	defer st.Close()

	dec, err := p.Evaluate(nil, &markov.Request{ // Verifies nil-ctx safety
		TenantID:            "ng-fintech-1",
		RequestID:           "req-001",
		AccountID:           "acct-clean-1",
		EventState:          markov.StateCashout,
		AmountMinor:         500000, // ₦5,000
		Phone:               "08031234567",
		Email:               "Abdul.Daniel@gmail.com",
		DeclaredName:        "Daniel Abdul",
		AccountName:         "Abdul Daniel",
		DestinationAccount:  "0123456789",
		DestinationBankCode: "058",
		DeviceHash:          "dev-clean-1",
		IPSubnet:            "102.89.23.14",
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if dec.Action != markov.ActionAllow || len(dec.Reasons) != 0 {
		t.Fatalf("expected clean ALLOW, got %s (score=%d reasons=%v)", dec.Action, dec.Score, dec.Reasons)
	}
	if dec.RuleVersion == "" {
		t.Fatal("expected RuleVersion to be populated")
	}
}

func TestPipeline_MuleSinkAndRapidHop_Blocks(t *testing.T) {
	p, _, st := newTestPipeline(t, nil)
	defer st.Close()
	ctx := context.Background()
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	// 1. Seed 5 distinct senders fanning into the same mule NUBAN within 1 hour
	for i := 0; i < 5; i++ {
		_, err := p.Evaluate(ctx, &markov.Request{
			TenantID:            "ng-fintech-1",
			RequestID:           fmt.Sprintf("fan-%d", i),
			AccountID:           fmt.Sprintf("sender-%d", i),
			EventState:          markov.StateCashout,
			AmountMinor:         1000000,
			DestinationAccount:  "9988776655",
			DestinationBankCode: "058",
			Timestamp:           base,
		})
		if err != nil {
			t.Fatalf("seed fan-in %d: %v", i, err)
		}
	}

	// 2. Mule account receives deposit, then attempts rapid cashout 30s later to the same sink
	_, _ = p.Evaluate(ctx, &markov.Request{
		TenantID:    "ng-fintech-1",
		RequestID:   "dep-1",
		AccountID:   "mule-acct-1",
		EventState:  markov.StateDeposit,
		AmountMinor: 5000000,
		Timestamp:   base,
	})

	dec, err := p.Evaluate(ctx, &markov.Request{
		TenantID:            "ng-fintech-1",
		RequestID:           "cashout-1",
		AccountID:           "mule-acct-1",
		EventState:          markov.StateCashout,
		AmountMinor:         5000000,
		DestinationAccount:  "9988776655",
		DestinationBankCode: "058",
		DeclaredName:        "Chukwuemeka Okafor",
		AccountName:         "Tunde Balogun", // KYC mismatch
		Timestamp:           base.Add(30 * time.Second),
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if dec.Action != markov.ActionBlock {
		t.Fatalf("expected BLOCK for mule fan-in + rapid hop + KYC mismatch, got %s (score=%d reasons=%v)",
			dec.Action, dec.Score, dec.Reasons)
	}
}

func TestPipeline_OutOfOrderWebhook_DoesNotCorruptMarkovState(t *testing.T) {
	p, _, st := newTestPipeline(t, nil)
	defer st.Close()
	ctx := context.Background()
	tNow := time.Date(2026, 12, 20, 12, 10, 0, 0, time.UTC)

	// Newer event arrives first (CASHOUT at 12:10)
	_, err := p.Evaluate(ctx, &markov.Request{
		TenantID:   "t1",
		AccountID:  "acct-ooo",
		EventState: markov.StateCashout,
		Timestamp:  tNow,
	})
	if err != nil {
		t.Fatalf("Evaluate newest: %v", err)
	}

	// Older delayed webhook arrives later (DEPOSIT at 12:05)
	_, err = p.Evaluate(ctx, &markov.Request{
		TenantID:   "t1",
		AccountID:  "acct-ooo",
		EventState: markov.StateDeposit,
		Timestamp:  tNow.Add(-5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Evaluate delayed: %v", err)
	}

	stats, ok, err := st.GetAccountStats(ctx, "t1", "acct-ooo")
	if err != nil || !ok {
		t.Fatalf("GetAccountStats: ok=%v err=%v", ok, err)
	}
	if stats.LastState != markov.StateCashout || !stats.LastSeen.Equal(tNow) {
		t.Fatalf("out-of-order webhook overwrote Markov state: got state=%v at=%v", stats.LastState, stats.LastSeen)
	}
}

func TestPipeline_ThreatFeedHardBlockAndBoundedTimeout(t *testing.T) {
	hasher, _ := privacy.NewHasher([]byte("markov-test-salt-32-bytes-minimum"))
	badPhoneHash := hasher.HashEntity("phone", "+2348099999999")

	// 1. Confirmed ThreatFeed match must hard-block
	st1 := store.NewMemoryStore(store.DefaultMemoryConfig())
	defer st1.Close()
	pHit, _ := NewPipeline(Config{
		Hasher: hasher,
		Store:  st1,
		ThreatFeed: &stubThreatFeed{
			hits: map[string]markov.ThreatSignal{
				badPhoneHash: {Hash: badPhoneHash, RiskLevel: markov.RiskCritical, Source: "ng-consortium"},
			},
		},
	})
	dec, err := pHit.Evaluate(context.Background(), &markov.Request{
		RequestID:  "tf-hit",
		EventState: markov.StateLogin,
		Phone:      "08099999999",
	})
	if err != nil || dec.Action != markov.ActionBlock || dec.Score < 95 {
		t.Fatalf("expected ThreatFeed hard-block (score>=95), got action=%s score=%d err=%v",
			dec.Action, dec.Score, err)
	}

	// 2. Slow ThreatFeed (50ms) must cut off cleanly at 5ms and degrade gracefully
	pSlow, _, st2 := newTestPipeline(t, &stubThreatFeed{delay: 50 * time.Millisecond})
	defer st2.Close()

	start := time.Now()
	decDeg, err := pSlow.Evaluate(context.Background(), &markov.Request{
		RequestID:  "tf-timeout",
		EventState: markov.StateLogin,
		Phone:      "08031234567",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected graceful degradation, got error: %v", err)
	}
	if decDeg.Action != markov.ActionAllow {
		t.Fatalf("expected ALLOW on ThreatFeed timeout, got %+v", decDeg)
	}
	if elapsed >= 40*time.Millisecond {
		t.Fatalf("ThreatFeed timeout did not fire: Evaluate took %v", elapsed)
	}
}

func TestPipeline_PingMetaAndConcurrentReload(t *testing.T) {
	p, _, st := newTestPipeline(t, nil)

	if err := p.Ping(context.Background()); err != nil {
		t.Fatalf("expected healthy pipeline, got %v", err)
	}
	ver, sum := p.RuleSetMeta()
	if ver == "" || len(sum) != 64 {
		t.Fatalf("unexpected RuleSetMeta: version=%q checksum=%q", ver, sum)
	}
	if err := p.ReloadRules(nil); !errors.Is(err, ErrNilRuleSet) {
		t.Fatalf("expected ErrNilRuleSet, got %v", err)
	}

	rs, err := rules.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _ = p.Evaluate(context.Background(), &markov.Request{
				RequestID:  "race-req",
				EventState: markov.StateLogin,
				Phone:      "08031234567",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = p.ReloadRules(rs)
		}
	}()
	wg.Wait()

	_ = st.Close()
	if err := p.Ping(context.Background()); err == nil {
		t.Fatal("expected Ping to fail after store Close")
	}
}

func BenchmarkPipeline_Evaluate_Parallel(b *testing.B) {
	hasher, _ := privacy.NewHasher([]byte("markov-bench-salt-32-bytes-minimum"))
	st := store.NewMemoryStore(store.DefaultMemoryConfig())
	defer st.Close()
	p, _ := NewPipeline(Config{Hasher: hasher, Store: st})
	ctx := context.Background()

	req := &markov.Request{
		TenantID:            "ng-fintech-1",
		RequestID:           "bench-req",
		AccountID:           "acct-bench-1",
		EventState:          markov.StateCashout,
		AmountMinor:         2500000,
		Phone:               "+234 0803 123 4567",
		Email:               "Abdul.Daniel@gmail.com",
		DeclaredName:        "Daniel Abdul",
		AccountName:         "Abdul Daniel",
		DestinationAccount:  "0123456789",
		DestinationBankCode: "058",
		DeviceHash:          "dev-1",
		IPSubnet:            "102.89.23.14",
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = p.Evaluate(ctx, req)
		}
	})
}
