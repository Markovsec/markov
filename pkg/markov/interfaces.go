package markov

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"time"
)

// HealthChecker is implemented by backing stores, threat feeds, and audit sinks
// to support /healthz and /readyz probes in Docker and Kubernetes.
type HealthChecker interface {
	Ping(ctx context.Context) error
}

// Evaluator executes the core privacy -> rules -> mathcore scoring pipeline.
// Implemented by internal/engine and injected into pkg/markov.Engine.
type Evaluator interface {
	Evaluate(ctx context.Context, req *Request) (Decision, error)
}

// Store manages tenant-isolated sliding velocity windows, O(1) account baselines,
// and fixed-memory probabilistic sketches.
// Defaults to internal/store.MemoryStore in OSS; swappable for Redis/Cluster in markov-cloud.
type Store interface {
	HealthChecker
	io.Closer

	// IncrementWindow atomically increments a tenant-scoped sliding-window counter
	// and returns the updated count within the window.
	IncrementWindow(ctx context.Context, tenantID, key string, window time.Duration) (int64, error)

	// AddUniqueEntity tracks distinct hashed entities per bucket in fixed memory (e.g., HyperLogLog).
	// Used for both CGNAT /24 subnet probes (unique NINs per subnet) and mule-sink
	// detection (unique senders paying into the same DestinationAccount hash).
	AddUniqueEntity(ctx context.Context, tenantID, bucketKey, entityHash string, window time.Duration) (int64, error)

	// GetAccountStats retrieves a read-only snapshot of an account's EWMA and Markov state.
	GetAccountStats(ctx context.Context, tenantID, accountID string) (AccountStats, bool, error)

	// UpdateAccountStats atomically reads, transforms, and persists an account's rolling
	// EWMA and Markov state—preventing lost updates under concurrent burst traffic.
	UpdateAccountStats(
		ctx context.Context,
		tenantID, accountID string,
		updateFn func(current AccountStats, exists bool) AccountStats,
	) (AccountStats, error)
}

// ThreatFeed checks and shares salted HMAC-SHA256 hashes across participating apps.
// Zero raw PII ever crosses this boundary.
type ThreatFeed interface {
	HealthChecker
	io.Closer

	// LookupBatch checks multiple salted hashes (e.g., phone, device, destination account, media)
	// in a single round-trip to stay strictly within the 15ms latency budget.
	// Returns a map containing only matched hashes.
	LookupBatch(ctx context.Context, saltedHashes []string) (map[string]ThreatSignal, error)

	// ReportAsync enqueues a salted hash and reason code for non-blocking background reporting.
	// Implementations must drop rather than block if the internal queue is full.
	ReportAsync(saltedHash string, reason string)
}

// AuditSink persists PII-scrubbed decisions for CBN compliance and dispute evidence packs.
// Defaults to local JSONL in OSS; swappable for cloud warehouses in markov-cloud.
type AuditSink interface {
	HealthChecker
	io.Closer

	Write(ctx context.Context, decision Decision) error
}

// UpstreamRouter resolves the target backend URL for the sidecar reverse proxy.
// Enables wholesale SMS/KYC routing and failover in markov-cloud.
type UpstreamRouter interface {
	Resolve(req *http.Request) (*url.URL, error)
}
