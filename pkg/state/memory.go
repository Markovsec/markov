package state

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"
)

var _ Store = (*MemoryStore)(nil)

type distinctEntry struct {
	members map[string]time.Time
}

type lockEntry struct {
	token     string
	expiresAt time.Time
}

// MemoryStore is a race-safe in-memory Store for zero-config local dev
// and single-instance deployments.
type MemoryStore struct {
	mu       sync.Mutex
	closed   bool
	windows  map[string][]time.Time
	distinct map[string]*distinctEntry
	locks    map[string]lockEntry
	stopCh   chan struct{}
	wg       sync.WaitGroup

	opsTotal           atomic.Uint64
	errorsTotal        atomic.Uint64
	lockContendedTotal atomic.Uint64
}

// NewMemoryStore initializes an in-memory store with periodic background GC.
func NewMemoryStore(gcInterval time.Duration) *MemoryStore {
	if gcInterval <= 0 {
		gcInterval = 30 * time.Second
	}
	m := &MemoryStore{
		windows:  make(map[string][]time.Time),
		distinct: make(map[string]*distinctEntry),
		locks:    make(map[string]lockEntry),
		stopCh:   make(chan struct{}),
	}
	m.wg.Add(1)
	go m.gcLoop(gcInterval)
	return m
}

func (m *MemoryStore) IncrWindow(ctx context.Context, key string, window time.Duration) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := ValidateKey(key); err != nil {
		m.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateWindow(window); err != nil {
		m.errorsTotal.Add(1)
		return 0, err
	}

	m.opsTotal.Add(1)
	now := time.Now().UTC()
	cutoff := now.Add(-window)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return 0, ErrStoreClosed
	}

	ts := pruneTimestamps(m.windows[key], cutoff)
	ts = append(ts, now)
	m.windows[key] = ts
	return int64(len(ts)), nil
}

func (m *MemoryStore) CountWindow(ctx context.Context, key string, window time.Duration) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := ValidateKey(key); err != nil {
		m.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateWindow(window); err != nil {
		m.errorsTotal.Add(1)
		return 0, err
	}

	m.opsTotal.Add(1)
	cutoff := time.Now().UTC().Add(-window)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return 0, ErrStoreClosed
	}

	ts := pruneTimestamps(m.windows[key], cutoff)
	if len(ts) == 0 {
		delete(m.windows, key)
		return 0, nil
	}
	m.windows[key] = ts
	return int64(len(ts)), nil
}

func (m *MemoryStore) AddDistinct(ctx context.Context, key, member string, window time.Duration) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := ValidateKey(key); err != nil {
		m.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateMember(member); err != nil {
		m.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateWindow(window); err != nil {
		m.errorsTotal.Add(1)
		return 0, err
	}

	m.opsTotal.Add(1)
	now := time.Now().UTC()
	cutoff := now.Add(-window)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return 0, ErrStoreClosed
	}

	entry := m.distinct[key]
	if entry == nil {
		entry = &distinctEntry{members: make(map[string]time.Time)}
		m.distinct[key] = entry
	}
	for k, seenAt := range entry.members {
		if seenAt.Before(cutoff) {
			delete(entry.members, k)
		}
	}
	entry.members[member] = now
	return int64(len(entry.members)), nil
}

func (m *MemoryStore) AcquireLock(ctx context.Context, key string, ttl time.Duration) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if err := ValidateKey(key); err != nil {
		m.errorsTotal.Add(1)
		return "", false, err
	}
	if err := ValidateTTL(ttl); err != nil {
		m.errorsTotal.Add(1)
		return "", false, err
	}

	m.opsTotal.Add(1)
	now := time.Now().UTC()
	token := newLockToken()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return "", false, ErrStoreClosed
	}

	if existing, exists := m.locks[key]; exists && now.Before(existing.expiresAt) {
		m.lockContendedTotal.Add(1)
		return "", false, nil
	}

	m.locks[key] = lockEntry{
		token:     token,
		expiresAt: now.Add(ttl),
	}
	return token, true, nil
}

func (m *MemoryStore) ReleaseLock(ctx context.Context, key, token string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateKey(key); err != nil {
		m.errorsTotal.Add(1)
		return err
	}
	if token == "" {
		return nil
	}

	m.opsTotal.Add(1)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrStoreClosed
	}

	existing, exists := m.locks[key]
	if !exists {
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(existing.token), []byte(token)) == 1 {
		delete(m.locks, key)
	}
	return nil
}

func (m *MemoryStore) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return ErrStoreClosed
	}
	return nil
}

func (m *MemoryStore) Stats() Stats {
	return Stats{
		Backend:            "memory",
		OpsTotal:           m.opsTotal.Load(),
		ErrorsTotal:        m.errorsTotal.Load(),
		LockContendedTotal: m.lockContendedTotal.Load(),
	}
}

func (m *MemoryStore) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	close(m.stopCh)
	m.mu.Unlock()

	m.wg.Wait()
	return nil
}

func (m *MemoryStore) gcLoop(interval time.Duration) {
	defer m.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case now := <-ticker.C:
			m.mu.Lock()
			for k, entry := range m.locks {
				if !now.Before(entry.expiresAt) {
					delete(m.locks, k)
				}
			}
			for k, d := range m.distinct {
				if len(d.members) == 0 {
					delete(m.distinct, k)
				}
			}
			for k, ts := range m.windows {
				if len(ts) == 0 {
					delete(m.windows, k)
				}
			}
			m.mu.Unlock()
		}
	}
}

func pruneTimestamps(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	remaining := ts[idx:]
	if idx > len(remaining) {
		cp := make([]time.Time, len(remaining))
		copy(cp, remaining)
		return cp
	}
	return remaining
}

func newLockToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
