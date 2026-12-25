package state

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// DefaultRedisTimeout is Markov's hard fail-open ceiling for Redis calls.
	DefaultRedisTimeout = 15 * time.Millisecond

	// Input bounds enforced consistently across MemoryStore and RedisStore.
	MaxKeyLength    = 256
	MaxMemberLength = 256
	MinWindow       = 100 * time.Millisecond
	MaxWindow       = 30 * 24 * time.Hour
	MinLockTTL      = 50 * time.Millisecond
	MaxLockTTL      = 24 * time.Hour
)

var (
	// ErrInvalidKey is returned when a key is empty, too long, or contains whitespace/control chars.
	ErrInvalidKey = errors.New("state: invalid key")

	// ErrInvalidMember is returned when a distinct member is empty, too long, or contains control chars.
	ErrInvalidMember = errors.New("state: invalid member")

	// ErrInvalidWindow is returned when a sliding window duration is out of bounds.
	ErrInvalidWindow = errors.New("state: invalid window duration")

	// ErrInvalidTTL is returned when a lock TTL is out of bounds.
	ErrInvalidTTL = errors.New("state: invalid lock ttl")

	// ErrStoreClosed is returned when an operation is attempted after Close().
	ErrStoreClosed = errors.New("state: store closed")
)

// Store provides atomic sliding-window counters, distinct cardinality tracking,
// and owner-verified idempotency locks for the Markov risk engine.
//
// Implementations MUST be safe for concurrent use by multiple goroutines and
// honor ctx cancellation / deadlines.
type Store interface {
	// IncrWindow records an event in a sliding window and returns the updated count.
	IncrWindow(ctx context.Context, key string, window time.Duration) (int64, error)

	// CountWindow returns the current sliding-window count without recording a new event.
	CountWindow(ctx context.Context, key string, window time.Duration) (int64, error)

	// AddDistinct records a unique member (e.g., tokenized phone or device hash)
	// in a sliding window and returns the distinct cardinality within that window.
	AddDistinct(ctx context.Context, key, member string, window time.Duration) (int64, error)

	// AcquireLock atomically claims an idempotency key for ttl.
	// If acquired is true, token is a unique owner identifier required by ReleaseLock.
	AcquireLock(ctx context.Context, key string, ttl time.Duration) (token string, acquired bool, err error)

	// ReleaseLock atomically releases key only if the stored value still matches token
	// (preventing a slow worker from deleting another worker's lock after TTL expiry).
	// Releasing an expired or already-released lock is a no-op and returns nil.
	ReleaseLock(ctx context.Context, key, token string) error

	// Ping verifies backend reachability for /readyz probes without mutating state.
	Ping(ctx context.Context) error

	// Stats returns a point-in-time snapshot of lock-free operational counters.
	Stats() Stats

	// Close releases background goroutines or network pools. Safe to call multiple times.
	Close() error
}

// Stats holds lock-free operational metrics for health checks and telemetry.
type Stats struct {
	Backend            string `json:"backend"` // "memory" | "redis"
	OpsTotal           uint64 `json:"ops_total"`
	ErrorsTotal        uint64 `json:"errors_total"`
	TimeoutsTotal      uint64 `json:"timeouts_total"`
	FailOpenTotal      uint64 `json:"fail_open_total"`
	LockContendedTotal uint64 `json:"lock_contended_total"`
}

// ValidateKey enforces safe, bounded keys across all Store implementations.
func ValidateKey(key string) error {
	if len(key) == 0 || len(key) > MaxKeyLength {
		return fmt.Errorf("%w: length must be 1..%d", ErrInvalidKey, MaxKeyLength)
	}
	if strings.ContainsAny(key, " \t\r\n\x00") {
		return fmt.Errorf("%w: whitespace or control characters not allowed", ErrInvalidKey)
	}
	return nil
}

// ValidateMember enforces safe, bounded distinct members.
func ValidateMember(member string) error {
	if len(member) == 0 || len(member) > MaxMemberLength {
		return fmt.Errorf("%w: length must be 1..%d", ErrInvalidMember, MaxMemberLength)
	}
	if strings.ContainsAny(member, "\r\n\x00") {
		return fmt.Errorf("%w: control characters not allowed", ErrInvalidMember)
	}
	return nil
}

// ValidateWindow enforces sane sliding-window bounds.
func ValidateWindow(window time.Duration) error {
	if window < MinWindow || window > MaxWindow {
		return fmt.Errorf("%w: must be between %s and %s", ErrInvalidWindow, MinWindow, MaxWindow)
	}
	return nil
}

// ValidateTTL enforces sane distributed lock TTL bounds.
func ValidateTTL(ttl time.Duration) error {
	if ttl < MinLockTTL || ttl > MaxLockTTL {
		return fmt.Errorf("%w: must be between %s and %s", ErrInvalidTTL, MinLockTTL, MaxLockTTL)
	}
	return nil
}
