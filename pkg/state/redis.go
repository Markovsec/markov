package state

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

var _ Store = (*RedisStore)(nil)

// Atomic sliding-window ZSET increment/distinct script.
var slidingWindowScript = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local member = ARGV[3]
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
redis.call('ZADD', key, now, member)
local count = redis.call('ZCARD', key)
redis.call('PEXPIRE', key, window)
return count
`)

// Read-only sliding-window count script (prunes expired entries without adding a new event).
var countWindowScript = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
return redis.call('ZCARD', key)
`)

// Owner-verified lock release script: deletes the key only if its value matches the caller's token.
var releaseLockScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
	return redis.call('DEL', KEYS[1])
end
return 0
`)

// RedisConfig configures the Redis 7+ StateStore.
type RedisConfig struct {
	URL       string        // e.g. redis://:pass@127.0.0.1:6379/0
	KeyPrefix string        // Defaults to "mkv:"
	Timeout   time.Duration // Defaults to 15ms
	FailOpen  bool          // If true, Redis errors/timeouts return safe defaults instead of blocking
	Logger    *slog.Logger
}

// RedisStore implements Store backed by Redis 7+ with strict 15ms fail-open protection.
type RedisStore struct {
	client   *redis.Client
	prefix   string
	timeout  time.Duration
	failOpen bool
	logger   *slog.Logger

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error

	opsTotal           atomic.Uint64
	errorsTotal        atomic.Uint64
	timeoutsTotal      atomic.Uint64
	failOpenTotal      atomic.Uint64
	lockContendedTotal atomic.Uint64
}

// NewRedisStore parses the Redis URL and configures tight socket timeouts with zero retries.
func NewRedisStore(cfg RedisConfig) (*RedisStore, error) {
	if cfg.URL == "" {
		return nil, errors.New("state: redis URL is required")
	}
	opts, err := redis.ParseURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("state: parse redis URL: %w", err)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultRedisTimeout
	}
	prefix := cfg.KeyPrefix
	if prefix == "" {
		prefix = "mkv:"
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	opts.DialTimeout = 250 * time.Millisecond
	opts.ReadTimeout = timeout
	opts.WriteTimeout = timeout
	opts.MaxRetries = 0
	opts.PoolSize = 64

	return &RedisStore{
		client:   redis.NewClient(opts),
		prefix:   prefix,
		timeout:  timeout,
		failOpen: cfg.FailOpen,
		logger:   logger,
	}, nil
}

func (r *RedisStore) IncrWindow(ctx context.Context, key string, window time.Duration) (int64, error) {
	if r.closed.Load() {
		return 0, ErrStoreClosed
	}
	if err := ValidateKey(key); err != nil {
		r.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateWindow(window); err != nil {
		r.errorsTotal.Add(1)
		return 0, err
	}

	r.opsTotal.Add(1)
	nowMs := time.Now().UnixMilli()
	member := strconv.FormatInt(nowMs, 10) + ":" + randomNonce()
	return r.runSlidingWindow(ctx, "win:"+key, nowMs, window.Milliseconds(), member)
}

func (r *RedisStore) CountWindow(ctx context.Context, key string, window time.Duration) (int64, error) {
	if r.closed.Load() {
		return 0, ErrStoreClosed
	}
	if err := ValidateKey(key); err != nil {
		r.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateWindow(window); err != nil {
		r.errorsTotal.Add(1)
		return 0, err
	}

	r.opsTotal.Add(1)
	nowMs := time.Now().UnixMilli()

	opCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	res, err := countWindowScript.Run(opCtx, r.client, []string{r.prefix + "win:" + key}, nowMs, window.Milliseconds()).Int64()
	if err != nil {
		return 0, r.handleError("count_window", err)
	}
	return res, nil
}

func (r *RedisStore) AddDistinct(ctx context.Context, key, member string, window time.Duration) (int64, error) {
	if r.closed.Load() {
		return 0, ErrStoreClosed
	}
	if err := ValidateKey(key); err != nil {
		r.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateMember(member); err != nil {
		r.errorsTotal.Add(1)
		return 0, err
	}
	if err := ValidateWindow(window); err != nil {
		r.errorsTotal.Add(1)
		return 0, err
	}

	r.opsTotal.Add(1)
	nowMs := time.Now().UnixMilli()
	return r.runSlidingWindow(ctx, "dst:"+key, nowMs, window.Milliseconds(), member)
}

func (r *RedisStore) AcquireLock(ctx context.Context, key string, ttl time.Duration) (string, bool, error) {
	if r.closed.Load() {
		return "", false, ErrStoreClosed
	}
	if err := ValidateKey(key); err != nil {
		r.errorsTotal.Add(1)
		return "", false, err
	}
	if err := ValidateTTL(ttl); err != nil {
		r.errorsTotal.Add(1)
		return "", false, err
	}

	r.opsTotal.Add(1)
	token := newLockToken()

	opCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	acquired, err := r.client.SetNX(opCtx, r.prefix+"lock:"+key, token, ttl).Result()
	if err != nil {
		if failErr := r.handleError("acquire_lock", err); failErr == nil {
			// Fail-open: return empty token so ReleaseLock is a safe no-op.
			return "", true, nil
		} else {
			return "", false, failErr
		}
	}
	if !acquired {
		r.lockContendedTotal.Add(1)
		return "", false, nil
	}
	return token, true, nil
}

func (r *RedisStore) ReleaseLock(ctx context.Context, key, token string) error {
	if r.closed.Load() {
		return ErrStoreClosed
	}
	if err := ValidateKey(key); err != nil {
		r.errorsTotal.Add(1)
		return err
	}
	if token == "" {
		return nil
	}

	r.opsTotal.Add(1)
	opCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	if err := releaseLockScript.Run(opCtx, r.client, []string{r.prefix + "lock:" + key}, token).Err(); err != nil {
		return r.handleError("release_lock", err)
	}
	return nil
}

// Ping verifies Redis reachability for /readyz probes. It never fails open.
func (r *RedisStore) Ping(ctx context.Context) error {
	if r.closed.Load() {
		return ErrStoreClosed
	}
	opCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	return r.client.Ping(opCtx).Err()
}

func (r *RedisStore) Stats() Stats {
	return Stats{
		Backend:            "redis",
		OpsTotal:           r.opsTotal.Load(),
		ErrorsTotal:        r.errorsTotal.Load(),
		TimeoutsTotal:      r.timeoutsTotal.Load(),
		FailOpenTotal:      r.failOpenTotal.Load(),
		LockContendedTotal: r.lockContendedTotal.Load(),
	}
}

func (r *RedisStore) Close() error {
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		r.closeErr = r.client.Close()
	})
	return r.closeErr
}

func (r *RedisStore) runSlidingWindow(ctx context.Context, subKey string, nowMs, windowMs int64, member string) (int64, error) {
	opCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	res, err := slidingWindowScript.Run(opCtx, r.client, []string{r.prefix + subKey}, nowMs, windowMs, member).Int64()
	if err != nil {
		return 0, r.handleError("sliding_window", err)
	}
	return res, nil
}

func (r *RedisStore) handleError(op string, err error) error {
	r.errorsTotal.Add(1)
	if errors.Is(err, context.DeadlineExceeded) {
		r.timeoutsTotal.Add(1)
	}
	if r.failOpen {
		r.failOpenTotal.Add(1)
		r.logger.Warn("redis state store fail-open",
			"op", op,
			"timeout_ms", r.timeout.Milliseconds(),
			"error", err.Error(),
		)
		return nil
	}
	return err
}

func randomNonce() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
