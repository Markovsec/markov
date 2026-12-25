package state

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(time.Minute)
	defer store.Close()

	t.Run("invalid keys return ErrInvalidKey", func(t *testing.T) {
		badKeys := []string{
			"",
			strings.Repeat("k", MaxKeyLength+1),
			"bad key",
			"bad\tkey",
			"bad\nkey",
			"bad\x00key",
		}
		for _, k := range badKeys {
			if _, err := store.IncrWindow(ctx, k, time.Second); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("IncrWindow(%q): expected ErrInvalidKey, got %v", k, err)
			}
			if _, err := store.CountWindow(ctx, k, time.Second); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("CountWindow(%q): expected ErrInvalidKey, got %v", k, err)
			}
			if _, _, err := store.AcquireLock(ctx, k, time.Second); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("AcquireLock(%q): expected ErrInvalidKey, got %v", k, err)
			}
		}
	})

	t.Run("invalid members return ErrInvalidMember", func(t *testing.T) {
		badMembers := []string{
			"",
			strings.Repeat("m", MaxMemberLength+1),
			"bad\nmember",
			"bad\rmember",
			"bad\x00member",
		}
		for _, m := range badMembers {
			if _, err := store.AddDistinct(ctx, "otp:subnet:197.210.55.0/24", m, time.Second); !errors.Is(err, ErrInvalidMember) {
				t.Fatalf("AddDistinct(%q): expected ErrInvalidMember, got %v", m, err)
			}
		}
	})

	t.Run("out-of-bounds windows return ErrInvalidWindow", func(t *testing.T) {
		for _, w := range []time.Duration{0, -time.Second, MinWindow - time.Millisecond, MaxWindow + time.Second} {
			if _, err := store.IncrWindow(ctx, "win:key", w); !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("IncrWindow(%v): expected ErrInvalidWindow, got %v", w, err)
			}
			if _, err := store.CountWindow(ctx, "win:key", w); !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("CountWindow(%v): expected ErrInvalidWindow, got %v", w, err)
			}
			if _, err := store.AddDistinct(ctx, "dst:key", "m1", w); !errors.Is(err, ErrInvalidWindow) {
				t.Fatalf("AddDistinct(%v): expected ErrInvalidWindow, got %v", w, err)
			}
		}
	})

	t.Run("out-of-bounds lock TTL returns ErrInvalidTTL", func(t *testing.T) {
		for _, ttl := range []time.Duration{0, -time.Second, MinLockTTL - time.Millisecond, MaxLockTTL + time.Second} {
			if _, _, err := store.AcquireLock(ctx, "lock:key", ttl); !errors.Is(err, ErrInvalidTTL) {
				t.Fatalf("AcquireLock(%v): expected ErrInvalidTTL, got %v", ttl, err)
			}
		}
	})

	if store.Stats().ErrorsTotal == 0 {
		t.Fatal("expected ErrorsTotal > 0 after validation failures")
	}
}

func TestMemoryStoreSlidingWindow(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(time.Minute)
	defer store.Close()

	key := "otp:phone:tok_123"
	window := 120 * time.Millisecond

	// Read-only count on empty key returns 0 without mutating state.
	c, err := store.CountWindow(ctx, key, window)
	if err != nil || c != 0 {
		t.Fatalf("expected initial count 0, got %d (err=%v)", c, err)
	}

	for want := int64(1); want <= 3; want++ {
		got, err := store.IncrWindow(ctx, key, window)
		if err != nil {
			t.Fatalf("IncrWindow #%d failed: %v", want, err)
		}
		if got != want {
			t.Fatalf("IncrWindow #%d: expected %d, got %d", want, want, got)
		}
	}

	// CountWindow must report 3 without incrementing to 4.
	c, err = store.CountWindow(ctx, key, window)
	if err != nil || c != 3 {
		t.Fatalf("expected CountWindow=3, got %d (err=%v)", c, err)
	}

	// Wait for the sliding window to expire; CountWindow should prune and return 0.
	time.Sleep(window + 30*time.Millisecond)
	c, err = store.CountWindow(ctx, key, window)
	if err != nil || c != 0 {
		t.Fatalf("expected expired CountWindow=0, got %d (err=%v)", c, err)
	}

	// Next increment starts fresh at 1.
	got, err := store.IncrWindow(ctx, key, window)
	if err != nil || got != 1 {
		t.Fatalf("expected fresh IncrWindow=1 after expiry, got %d (err=%v)", got, err)
	}
}

func TestMemoryStoreAddDistinct(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(time.Minute)
	defer store.Close()

	key := "kyc:device:dev_abc"
	window := 120 * time.Millisecond

	if n, err := store.AddDistinct(ctx, key, "acct_1", window); err != nil || n != 1 {
		t.Fatalf("expected 1 distinct member, got %d (err=%v)", n, err)
	}
	// Re-adding the same member must not increase cardinality.
	if n, err := store.AddDistinct(ctx, key, "acct_1", window); err != nil || n != 1 {
		t.Fatalf("duplicate member should keep cardinality at 1, got %d (err=%v)", n, err)
	}
	if n, err := store.AddDistinct(ctx, key, "acct_2", window); err != nil || n != 2 {
		t.Fatalf("expected 2 distinct members, got %d (err=%v)", n, err)
	}

	// After window expiry, old members are pruned.
	time.Sleep(window + 30*time.Millisecond)
	if n, err := store.AddDistinct(ctx, key, "acct_3", window); err != nil || n != 1 {
		t.Fatalf("expected cardinality 1 after expiry, got %d (err=%v)", n, err)
	}
}

func TestMemoryStoreOwnerTokenLocks(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(time.Minute)
	defer store.Close()

	key := "payout:idemp:req_99"
	ttl := 100 * time.Millisecond

	token1, acquired, err := store.AcquireLock(ctx, key, ttl)
	if err != nil || !acquired || token1 == "" {
		t.Fatalf("expected initial AcquireLock to succeed with non-empty token, got acquired=%v token=%q err=%v", acquired, token1, err)
	}

	// Second caller must be contended while lock is held.
	token2, acquired, err := store.AcquireLock(ctx, key, ttl)
	if err != nil || acquired || token2 != "" {
		t.Fatalf("expected contended AcquireLock to return false, got acquired=%v token=%q err=%v", acquired, token2, err)
	}
	if store.Stats().LockContendedTotal != 1 {
		t.Fatalf("expected LockContendedTotal=1, got %d", store.Stats().LockContendedTotal)
	}

	// Releasing with a wrong token must NOT delete the active lock.
	if err := store.ReleaseLock(ctx, key, "wrong_owner_token"); err != nil {
		t.Fatalf("ReleaseLock with wrong token should be a no-op, got %v", err)
	}
	if _, acquired, err := store.AcquireLock(ctx, key, ttl); err != nil || acquired {
		t.Fatalf("lock should still be held after wrong-token release")
	}

	// Releasing with the authentic owner token frees the lock immediately.
	if err := store.ReleaseLock(ctx, key, token1); err != nil {
		t.Fatalf("ReleaseLock with owner token failed: %v", err)
	}
	token3, acquired, err := store.AcquireLock(ctx, key, ttl)
	if err != nil || !acquired || token3 == "" || token3 == token1 {
		t.Fatalf("expected re-acquire after owner release with fresh token, got acquired=%v token=%q err=%v", acquired, token3, err)
	}

	// Waiting for TTL expiry allows a new caller to acquire even without ReleaseLock.
	time.Sleep(ttl + 30*time.Millisecond)
	if _, acquired, err := store.AcquireLock(ctx, key, ttl); err != nil || !acquired {
		t.Fatalf("expected lock to expire after TTL, got acquired=%v err=%v", acquired, err)
	}
}

func TestMemoryStoreCloseAndContextCancellation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(50 * time.Millisecond)

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping on open store failed: %v", err)
	}

	// Canceled context must short-circuit cleanly.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.IncrWindow(canceledCtx, "k1", time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Close must be idempotent.
	if err := store.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("second Close should be no-op, got %v", err)
	}

	// Every operation after Close() must return ErrStoreClosed.
	if err := store.Ping(ctx); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("Ping after Close: expected ErrStoreClosed, got %v", err)
	}
	if _, err := store.IncrWindow(ctx, "k1", time.Second); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("IncrWindow after Close: expected ErrStoreClosed, got %v", err)
	}
	if _, err := store.CountWindow(ctx, "k1", time.Second); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("CountWindow after Close: expected ErrStoreClosed, got %v", err)
	}
	if _, err := store.AddDistinct(ctx, "k1", "m1", time.Second); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("AddDistinct after Close: expected ErrStoreClosed, got %v", err)
	}
	if _, _, err := store.AcquireLock(ctx, "k1", time.Second); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("AcquireLock after Close: expected ErrStoreClosed, got %v", err)
	}
	if err := store.ReleaseLock(ctx, "k1", "tok"); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("ReleaseLock after Close: expected ErrStoreClosed, got %v", err)
	}
}

func TestMemoryStoreConcurrency(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(25 * time.Millisecond)
	defer store.Close()

	const workers = 12
	const iters = 50
	var (
		wg          sync.WaitGroup
		lockWinners atomic.Int64
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if _, err := store.IncrWindow(ctx, "hot:otp", 5*time.Second); err != nil {
					t.Errorf("IncrWindow failed: %v", err)
				}
				if _, err := store.AddDistinct(ctx, "hot:distinct", "shared_member", 5*time.Second); err != nil {
					t.Errorf("AddDistinct failed: %v", err)
				}
			}

			// Exactly one goroutine should win this lock under contention.
			if _, ok, err := store.AcquireLock(ctx, "hot:single_winner", 5*time.Second); err != nil {
				t.Errorf("AcquireLock failed: %v", err)
			} else if ok {
				lockWinners.Add(1)
			}
		}(w)
	}
	wg.Wait()

	if got, err := store.CountWindow(ctx, "hot:otp", 5*time.Second); err != nil || got != workers*iters {
		t.Fatalf("expected exact count %d, got %d (err=%v)", workers*iters, got, err)
	}
	if winners := lockWinners.Load(); winners != 1 {
		t.Fatalf("expected exactly 1 lock winner, got %d", winners)
	}
	stats := store.Stats()
	if stats.Backend != "memory" || stats.LockContendedTotal != workers-1 {
		t.Fatalf("unexpected concurrent stats: %+v", stats)
	}
}
