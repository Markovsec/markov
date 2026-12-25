package store

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Markovsec/markov/pkg/markov"
)

const (
	numShards            = 64 // Power of 2 for fast bitmask sharding
	defaultSweepInterval = 30 * time.Second
	defaultMaxKeysShard  = 16384 // ~1M total keys ceiling across 64 shards
	defaultAccountTTL    = 90 * 24 * time.Hour
	evictionSampleSize   = 16 // Redis-style sampled eviction to enforce hard cap in O(1)
)

// ErrStoreClosed is returned when an operation is attempted on a closed MemoryStore.
var ErrStoreClosed = errors.New("store: memory store is closed")

// MemoryConfig configures capacity, eviction guardrails, and clock behavior for MemoryStore.
type MemoryConfig struct {
	SweepInterval   time.Duration
	MaxKeysPerShard int
	AccountTTL      time.Duration
	Clock           func() time.Time // Optional; defaults to time.Now (monotonic-safe)
}

// DefaultMemoryConfig returns safe production defaults for an embedded or sidecar node.
func DefaultMemoryConfig() MemoryConfig {
	return MemoryConfig{
		SweepInterval:   defaultSweepInterval,
		MaxKeysPerShard: defaultMaxKeysShard,
		AccountTTL:      defaultAccountTTL,
		Clock:           time.Now,
	}
}

type windowBucket struct {
	windowStart time.Time
	windowSize  time.Duration
	prevCount   int64
	currCount   int64
	expiresAt   time.Time
}

type sketchBucket struct {
	sketch    hllSketch
	expiresAt time.Time
}

type accountEntry struct {
	stats     markov.AccountStats
	expiresAt time.Time
}

type shard struct {
	mu       sync.RWMutex
	windows  map[string]*windowBucket
	sketches map[string]*sketchBucket
	accounts map[string]*accountEntry
	_        [64]byte // Cache-line padding to prevent false sharing across adjacent shards
}

// MemoryStore is a sharded, thread-safe, zero-dependency implementation of pkg/markov.Store.
// Defaults to OSS embedded/sidecar usage; swappable for Redis Cluster in markov-cloud.
type MemoryStore struct {
	cfg       MemoryConfig
	nowFn     func() time.Time
	shards    [numShards]shard
	closed    atomic.Bool
	closeOnce sync.Once
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// Compile-time check that *MemoryStore implements markov.Store.
var _ markov.Store = (*MemoryStore)(nil)

// NewMemoryStore initializes a sharded MemoryStore and starts its background TTL sweeper.
func NewMemoryStore(cfg MemoryConfig) *MemoryStore {
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = defaultSweepInterval
	}
	if cfg.MaxKeysPerShard <= 0 {
		cfg.MaxKeysPerShard = defaultMaxKeysShard
	}
	if cfg.AccountTTL <= 0 {
		cfg.AccountTTL = defaultAccountTTL
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}

	m := &MemoryStore{
		cfg:    cfg,
		nowFn:  cfg.Clock,
		stopCh: make(chan struct{}),
	}
	for i := range m.shards {
		m.shards[i] = shard{
			windows:  make(map[string]*windowBucket, 64),
			sketches: make(map[string]*sketchBucket, 32),
			accounts: make(map[string]*accountEntry, 64),
		}
	}

	m.wg.Add(1)
	go m.sweepLoop()

	return m
}

func (m *MemoryStore) checkReady(ctx context.Context) error {
	if m == nil || m.closed.Load() {
		return ErrStoreClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

func (m *MemoryStore) shardFor(compositeKey string) *shard {
	return &m.shards[fnv1a64(compositeKey)&(numShards-1)]
}

func scopedKey(tenantID, key string) string {
	if tenantID == "" {
		tenantID = "default"
	}
	return tenantID + "\x00" + key
}

// Ping verifies the store is open and accepting operations.
func (m *MemoryStore) Ping(ctx context.Context) error {
	return m.checkReady(ctx)
}

// IncrementWindow atomically increments an O(1) approximate sliding-window counter
// (weighted current + previous bucket) and returns the estimated count within window.
func (m *MemoryStore) IncrementWindow(ctx context.Context, tenantID, key string, window time.Duration) (int64, error) {
	if err := m.checkReady(ctx); err != nil {
		return 0, err
	}
	if key == "" || window <= 0 {
		return 0, nil
	}

	ck := scopedKey(tenantID, key)
	s := m.shardFor(ck)
	now := m.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()

	b, ok := s.windows[ck]
	if !ok {
		if len(s.windows) >= m.cfg.MaxKeysPerShard {
			evictExpiredWindows(s.windows, now)
			if len(s.windows) >= m.cfg.MaxKeysPerShard {
				evictOneWindowSampled(s.windows)
			}
		}
		b = &windowBucket{
			windowStart: now,
			windowSize:  window,
			currCount:   1,
			expiresAt:   now.Add(2 * window),
		}
		s.windows[ck] = b
		return 1, nil
	}

	elapsed := now.Sub(b.windowStart)
	if elapsed < 0 {
		elapsed = 0
	}

	switch {
	case elapsed >= 2*window || b.windowSize != window:
		// Window fully expired or resized: reset cleanly.
		b.prevCount = 0
		b.currCount = 1
		b.windowStart = now
		b.windowSize = window
		elapsed = 0
	case elapsed >= window:
		// Roll current bucket into previous bucket.
		b.prevCount = b.currCount
		b.currCount = 1
		b.windowStart = b.windowStart.Add(window)
		elapsed = now.Sub(b.windowStart)
		if elapsed < 0 {
			elapsed = 0
		}
	default:
		b.currCount++
	}

	b.expiresAt = now.Add(2 * window)

	// Weighted sliding-window estimate: curr + prev * (1 - elapsed/window).
	weight := 1.0 - (float64(elapsed) / float64(window))
	if weight < 0 {
		weight = 0
	} else if weight > 1 {
		weight = 1
	}
	est := b.currCount + int64(math.Round(float64(b.prevCount)*weight))
	return est, nil
}

// AddUniqueEntity tracks distinct hashed entities per bucket in fixed ~1 KB memory (HyperLogLog).
func (m *MemoryStore) AddUniqueEntity(ctx context.Context, tenantID, bucketKey, entityHash string, window time.Duration) (int64, error) {
	if err := m.checkReady(ctx); err != nil {
		return 0, err
	}
	if bucketKey == "" || entityHash == "" || window <= 0 {
		return 0, nil
	}

	ck := scopedKey(tenantID, bucketKey)
	s := m.shardFor(ck)
	now := m.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()

	sb, ok := s.sketches[ck]
	if !ok {
		if len(s.sketches) >= m.cfg.MaxKeysPerShard {
			evictExpiredSketches(s.sketches, now)
			if len(s.sketches) >= m.cfg.MaxKeysPerShard {
				evictOneSketchSampled(s.sketches)
			}
		}
		sb = &sketchBucket{
			expiresAt: now.Add(window),
		}
		s.sketches[ck] = sb
	} else if now.After(sb.expiresAt) {
		sb.sketch.Reset()
		sb.expiresAt = now.Add(window)
	}

	sb.sketch.Add(entityHash)
	return sb.sketch.Count(), nil
}

// GetAccountStats retrieves a read-only snapshot of an account's EWMA and Markov state.
func (m *MemoryStore) GetAccountStats(ctx context.Context, tenantID, accountID string) (markov.AccountStats, bool, error) {
	if err := m.checkReady(ctx); err != nil {
		return markov.AccountStats{}, false, err
	}
	if accountID == "" {
		return markov.AccountStats{}, false, nil
	}

	ck := scopedKey(tenantID, accountID)
	s := m.shardFor(ck)
	now := m.nowFn()

	s.mu.RLock()
	entry, ok := s.accounts[ck]
	if !ok || now.After(entry.expiresAt) {
		s.mu.RUnlock()
		return markov.AccountStats{}, false, nil
	}
	stats := entry.stats
	s.mu.RUnlock()

	return stats, true, nil
}

// UpdateAccountStats atomically reads, transforms, and persists an account's rolling
// EWMA and Markov state under the shard write lock—preventing lost updates under burst traffic.
func (m *MemoryStore) UpdateAccountStats(
	ctx context.Context,
	tenantID, accountID string,
	updateFn func(current markov.AccountStats, exists bool) markov.AccountStats,
) (markov.AccountStats, error) {
	if err := m.checkReady(ctx); err != nil {
		return markov.AccountStats{}, err
	}
	if accountID == "" || updateFn == nil {
		return markov.AccountStats{}, nil
	}

	ck := scopedKey(tenantID, accountID)
	s := m.shardFor(ck)
	now := m.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.accounts[ck]
	var current markov.AccountStats
	exists := false
	if ok && !now.After(entry.expiresAt) {
		current = entry.stats
		exists = true
	}

	updated := updateFn(current, exists)
	if !ok {
		if len(s.accounts) >= m.cfg.MaxKeysPerShard {
			evictExpiredAccounts(s.accounts, now)
			if len(s.accounts) >= m.cfg.MaxKeysPerShard {
				evictOneAccountSampled(s.accounts)
			}
		}
		entry = &accountEntry{}
		s.accounts[ck] = entry
	}
	entry.stats = updated
	entry.expiresAt = now.Add(m.cfg.AccountTTL)

	return updated, nil
}

// Close stops the background sweeper goroutine and releases store resources.
// Safe to call multiple times or on a nil receiver.
func (m *MemoryStore) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		close(m.stopCh)
		m.wg.Wait()
	})
	return nil
}

func (m *MemoryStore) sweepLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(m.cfg.SweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			m.sweepAll(m.nowFn())
		case <-m.stopCh:
			return
		}
	}
}

func (m *MemoryStore) sweepAll(now time.Time) {
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		evictExpiredWindows(s.windows, now)
		evictExpiredSketches(s.sketches, now)
		evictExpiredAccounts(s.accounts, now)
		s.mu.Unlock()
	}
}

func evictExpiredWindows(m map[string]*windowBucket, now time.Time) {
	for k, v := range m {
		if now.After(v.expiresAt) {
			delete(m, k)
		}
	}
}

func evictExpiredSketches(m map[string]*sketchBucket, now time.Time) {
	for k, v := range m {
		if now.After(v.expiresAt) {
			delete(m, k)
		}
	}
}

func evictExpiredAccounts(m map[string]*accountEntry, now time.Time) {
	for k, v := range m {
		if now.After(v.expiresAt) {
			delete(m, k)
		}
	}
}

func evictOneWindowSampled(m map[string]*windowBucket) {
	var victim string
	var earliest time.Time
	sampled := 0
	for k, v := range m {
		if sampled == 0 || v.expiresAt.Before(earliest) {
			victim = k
			earliest = v.expiresAt
		}
		sampled++
		if sampled >= evictionSampleSize {
			break
		}
	}
	if victim != "" {
		delete(m, victim)
	}
}

func evictOneSketchSampled(m map[string]*sketchBucket) {
	var victim string
	var earliest time.Time
	sampled := 0
	for k, v := range m {
		if sampled == 0 || v.expiresAt.Before(earliest) {
			victim = k
			earliest = v.expiresAt
		}
		sampled++
		if sampled >= evictionSampleSize {
			break
		}
	}
	if victim != "" {
		delete(m, victim)
	}
}

func evictOneAccountSampled(m map[string]*accountEntry) {
	var victim string
	var earliest time.Time
	sampled := 0
	for k, v := range m {
		if sampled == 0 || v.expiresAt.Before(earliest) {
			victim = k
			earliest = v.expiresAt
		}
		sampled++
		if sampled >= evictionSampleSize {
			break
		}
	}
	if victim != "" {
		delete(m, victim)
	}
}
