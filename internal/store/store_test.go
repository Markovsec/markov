package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/Markovsec/markov/pkg/markov"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestHyperLogLog_AccuracyMergeAndNilSafety(t *testing.T) {
	// Nil-receiver safety
	var nilHLL *hllSketch
	nilHLL.Add("entity-1")
	nilHLL.Merge(&hllSketch{})
	nilHLL.Reset()
	if got := nilHLL.Count(); got != 0 {
		t.Fatalf("expected 0 from nil hllSketch, got %d", got)
	}

	// Accuracy across small and medium cardinalities
	for _, n := range []int{5, 25, 200, 1500} {
		var h hllSketch
		if h.Count() != 0 {
			t.Fatalf("expected 0 for empty sketch, got %d", h.Count())
		}
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("entity-hash-%d", i)
			h.Add(id)
			h.Add(id) // Idempotency check
		}
		got := h.Count()
		errRate := math.Abs(float64(got-int64(n))) / float64(n)
		if errRate > 0.10 {
			t.Errorf("HLL(n=%d) = %d (error %.2f%% > 10%%)", n, got, errRate*100)
		}
	}

	// Merge two partially overlapping sketches: [0..199] U [100..299] = 300 unique
	var a, b hllSketch
	for i := 0; i < 200; i++ {
		a.Add(fmt.Sprintf("user-%d", i))
	}
	for i := 100; i < 300; i++ {
		b.Add(fmt.Sprintf("user-%d", i))
	}
	a.Merge(&b)
	merged := a.Count()
	errRate := math.Abs(float64(merged-300)) / 300.0
	if errRate > 0.10 {
		t.Fatalf("HLL Merge(300) = %d (error %.2f%% > 10%%)", merged, errRate*100)
	}

	// Reset must clear count back to 0
	a.Reset()
	if got := a.Count(); got != 0 {
		t.Fatalf("expected 0 after Reset, got %d", got)
	}
}

func TestMemoryStore_SlidingWindowRolloverAndIsolation(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC))
	cfg := DefaultMemoryConfig()
	cfg.Clock = clk.Now
	st := NewMemoryStore(cfg)
	defer st.Close()
	ctx := context.Background()

	// 10 hits in window 1
	for i := 1; i <= 10; i++ {
		c, err := st.IncrementWindow(ctx, "tenant-a", "vel:phone:123", time.Minute)
		if err != nil || c != int64(i) {
			t.Fatalf("hit %d: got count=%d err=%v", i, c, err)
		}
	}

	// Tenant isolation check
	cB, err := st.IncrementWindow(ctx, "tenant-b", "vel:phone:123", time.Minute)
	if err != nil || cB != 1 {
		t.Fatalf("tenant isolation failed: got count=%d err=%v", cB, err)
	}

	// Advance 90s (halfway into next 1-minute window):
	// prevCount=10 with 50% weight (5) + currCount=1 => expected 6
	clk.Advance(90 * time.Second)
	cRoll, err := st.IncrementWindow(ctx, "tenant-a", "vel:phone:123", time.Minute)
	if err != nil || cRoll != 6 {
		t.Fatalf("sliding window rollover: got %d, want 6 (err=%v)", cRoll, err)
	}

	// Advance 3 minutes (past 2*window): must reset cleanly to 1
	clk.Advance(3 * time.Minute)
	cReset, err := st.IncrementWindow(ctx, "tenant-a", "vel:phone:123", time.Minute)
	if err != nil || cReset != 1 {
		t.Fatalf("sliding window full expiry: got %d, want 1 (err=%v)", cReset, err)
	}
}

func TestMemoryStore_AddUniqueEntityExpiry(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC))
	cfg := DefaultMemoryConfig()
	cfg.Clock = clk.Now
	st := NewMemoryStore(cfg)
	defer st.Close()
	ctx := context.Background()

	for i := 0; i < 10; i++ {
		_, err := st.AddUniqueEntity(ctx, "tenant-a", "subnet:102.89.23.0/24", fmt.Sprintf("dev-%d", i), 10*time.Minute)
		if err != nil {
			t.Fatalf("AddUniqueEntity error: %v", err)
		}
	}

	// Advance past window: sketch must reset and count only the new entity
	clk.Advance(11 * time.Minute)
	got, err := st.AddUniqueEntity(ctx, "tenant-a", "subnet:102.89.23.0/24", "dev-fresh", 10*time.Minute)
	if err != nil || got != 1 {
		t.Fatalf("expected sketch reset to 1 after TTL, got %d (err=%v)", got, err)
	}
}

func TestMemoryStore_HardMemoryCapEviction(t *testing.T) {
	cfg := DefaultMemoryConfig()
	cfg.MaxKeysPerShard = 8 // Tight ceiling to force sampled eviction
	st := NewMemoryStore(cfg)
	defer st.Close()
	ctx := context.Background()

	for i := 0; i < 2000; i++ {
		_, err := st.IncrementWindow(ctx, "tenant-a", fmt.Sprintf("flood-key-%d", i), time.Hour)
		if err != nil {
			t.Fatalf("IncrementWindow error: %v", err)
		}
	}

	for i := range st.shards {
		st.shards[i].mu.RLock()
		n := len(st.shards[i].windows)
		st.shards[i].mu.RUnlock()
		if n > cfg.MaxKeysPerShard {
			t.Fatalf("shard %d exceeded MaxKeysPerShard: got %d > %d", i, n, cfg.MaxKeysPerShard)
		}
	}
}

func TestMemoryStore_AtomicUpdateAccountStats_NoLostUpdates(t *testing.T) {
	st := NewMemoryStore(DefaultMemoryConfig())
	defer st.Close()
	ctx := context.Background()

	const workers = 50
	const iters = 20

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				_, err := st.UpdateAccountStats(ctx, "tenant-a", "acct-001", func(cur markov.AccountStats, _ bool) markov.AccountStats {
					cur.Count++
					cur.LastState = markov.StateCashout
					return cur
				})
				if err != nil {
					t.Errorf("UpdateAccountStats error: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	stats, ok, err := st.GetAccountStats(ctx, "tenant-a", "acct-001")
	if err != nil || !ok {
		t.Fatalf("expected stats to exist, ok=%v err=%v", ok, err)
	}
	if stats.Count != workers*iters {
		t.Fatalf("lost updates detected: got count=%d, want %d", stats.Count, workers*iters)
	}
}

func TestMemoryStore_LifecycleAndDefensiveGuards(t *testing.T) {
	// Nil receiver safety
	var nilStore *MemoryStore
	if err := nilStore.Ping(context.Background()); err != ErrStoreClosed {
		t.Fatalf("expected ErrStoreClosed on nil store, got %v", err)
	}
	if err := nilStore.Close(); err != nil {
		t.Fatalf("expected nil error closing nil store, got %v", err)
	}

	st := NewMemoryStore(DefaultMemoryConfig())

	// Nil context safety
	if err := st.Ping(nil); err != nil {
		t.Fatalf("expected Ping(nil) to succeed, got %v", err)
	}

	// Canceled context must fail fast
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := st.IncrementWindow(canceledCtx, "t1", "k1", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Idempotent Close
	if err := st.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("second Close error: %v", err)
	}
	if err := st.Ping(context.Background()); err != ErrStoreClosed {
		t.Fatalf("expected ErrStoreClosed after Close, got %v", err)
	}
}

func BenchmarkMemoryStore_ParallelHotPath(b *testing.B) {
	st := NewMemoryStore(DefaultMemoryConfig())
	defer st.Close()
	ctx := context.Background()

	// Pre-allocate keys so fmt.Sprintf doesn't skew store benchmark numbers
	keys := make([]string, 1000)
	for i := range keys {
		keys[i] = fmt.Sprintf("acct-%d", i)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			key := keys[i%len(keys)]
			i++
			_, _ = st.IncrementWindow(ctx, "tenant-1", key, time.Minute)
			_, _ = st.AddUniqueEntity(ctx, "tenant-1", "subnet:102.89.23.0/24", key, 10*time.Minute)
			_, _ = st.UpdateAccountStats(ctx, "tenant-1", key, func(cur markov.AccountStats, _ bool) markov.AccountStats {
				cur.Count++
				return cur
			})
		}
	})
}
