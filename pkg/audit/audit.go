package audit

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	// GenesisHash seeds sequence #1 of a brand-new audit chain.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

	// hashDomainPrefix provides domain separation for v2 hash-chained audit entries.
	hashDomainPrefix = "markov-audit-v2|"

	// CanonicalTimeLayout matches PostgreSQL TIMESTAMPTZ microsecond precision
	// so JSONL and Postgres records produce identical SHA-256 hashes.
	CanonicalTimeLayout = "2006-01-02T15:04:05.000000Z"

	maxIDLen     = 128
	maxReasonLen = 128
	maxReasons   = 32
)

var (
	// ErrSinkClosed is returned when Write is called after Close().
	ErrSinkClosed = errors.New("audit: sink closed")

	// ErrInvalidRecord is returned when a DecisionRecord fails validation.
	ErrInvalidRecord = errors.New("audit: invalid decision record")

	// ErrInvalidHash is returned when a SHA-256 hex digest is malformed.
	ErrInvalidHash = errors.New("audit: invalid sha256 hex hash")

	// ErrSequenceGap is returned during verification when seq != expectedSeq.
	ErrSequenceGap = errors.New("audit: sequence gap detected")

	// ErrPrevHashMismatch is returned during verification when prev_hash breaks the chain.
	ErrPrevHashMismatch = errors.New("audit: prev_hash mismatch")

	// ErrHashMismatch is returned during verification when entry_hash does not match recomputed digest.
	ErrHashMismatch = errors.New("audit: entry_hash tampered or corrupted")
)

// DecisionRecord is the PII-free payload stored inside each hash-chained audit envelope.
type DecisionRecord struct {
	RuleVersion     string   `json:"rule_version"`
	Mode            string   `json:"mode"`
	RequestID       string   `json:"request_id"`
	RouteID         string   `json:"route_id,omitempty"`
	AccountToken    string   `json:"account_token,omitempty"`
	Score           int      `json:"score"`
	Action          string   `json:"action"`
	EffectiveAction string   `json:"effective_action"`
	EstCostMinor    int64    `json:"est_cost_minor,omitempty"`
	Currency        string   `json:"currency,omitempty"`
	LatencyMs       float64  `json:"latency_ms"`
	Reasons         []string `json:"reasons,omitempty"`
}

// Envelope wraps a DecisionRecord in a tamper-evident SHA-256 hash chain.
type Envelope struct {
	Seq       uint64         `json:"seq"`
	WrittenAt time.Time      `json:"written_at"`
	PrevHash  string         `json:"prev_hash"`
	EntryHash string         `json:"entry_hash"`
	Decision  DecisionRecord `json:"decision"`
}

// Stats holds lock-free operational metrics for health checks and telemetry.
type Stats struct {
	Backend      string `json:"backend"` // "jsonl" | "postgres"
	WrittenTotal uint64 `json:"written_total"`
	DroppedTotal uint64 `json:"dropped_total"`
	ErrorsTotal  uint64 `json:"errors_total"`
	QueueDepth   int    `json:"queue_depth"`
	LastSeq      uint64 `json:"last_seq"`
}

// Sink persists tamper-evident audit records without stalling the evaluation hot path.
// Implementations MUST be safe for concurrent use by multiple goroutines.
type Sink interface {
	// Write enqueues or persists a DecisionRecord into the hash chain.
	Write(ctx context.Context, decision DecisionRecord) error

	// Ping verifies sink health for /readyz probes without mutating the chain.
	Ping(ctx context.Context) error

	// Stats returns a point-in-time snapshot of sink counters.
	Stats() Stats

	// Close flushes buffered records and releases resources. Safe to call multiple times.
	Close() error
}

// ValidateDecision enforces structural integrity and prevents json.Marshal panics/errors
// (such as NaN/Inf floats or control characters) before sealing.
func ValidateDecision(dec *DecisionRecord) error {
	if dec == nil {
		return fmt.Errorf("%w: nil record", ErrInvalidRecord)
	}
	if err := validateToken("request_id", dec.RequestID, true); err != nil {
		return err
	}
	if err := validateToken("route_id", dec.RouteID, false); err != nil {
		return err
	}
	if err := validateToken("account_token", dec.AccountToken, false); err != nil {
		return err
	}
	if dec.EstCostMinor < 0 {
		return fmt.Errorf("%w: est_cost_minor cannot be negative", ErrInvalidRecord)
	}
	if dec.Currency != "" {
		c := strings.ToUpper(strings.TrimSpace(dec.Currency))
		if len(c) != 3 || !isASCIIUpper(c) {
			return fmt.Errorf("%w: currency must be a 3-letter ISO code", ErrInvalidRecord)
		}
		dec.Currency = c
	}
	if math.IsNaN(dec.LatencyMs) || math.IsInf(dec.LatencyMs, 0) || dec.LatencyMs < 0 {
		return fmt.Errorf("%w: latency_ms must be a finite non-negative number", ErrInvalidRecord)
	}
	if len(dec.Reasons) > maxReasons {
		return fmt.Errorf("%w: too many reasons (max %d)", ErrInvalidRecord, maxReasons)
	}
	for _, r := range dec.Reasons {
		if len(r) > maxReasonLen || strings.ContainsAny(r, "\r\n\x00") {
			return fmt.Errorf("%w: invalid reason entry", ErrInvalidRecord)
		}
	}
	return nil
}

// IsValidSHA256Hex reports whether s is a 64-character lowercase hex SHA-256 digest.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ComputeEntryHash deterministically hashes (domain | seq | written_at_utc_us | prev_hash | decision_json).
func ComputeEntryHash(seq uint64, writtenAt time.Time, prevHash string, decisionJSON []byte) string {
	h := sha256.New()
	canonicalTS := writtenAt.UTC().Truncate(time.Microsecond).Format(CanonicalTimeLayout)
	fmt.Fprintf(h, "%s%d|%s|%s|", hashDomainPrefix, seq, canonicalTS, prevHash)
	h.Write(decisionJSON)
	return hex.EncodeToString(h.Sum(nil))
}

// SealEnvelope builds the next hash-chained envelope using the current UTC time
// truncated to microsecond precision for PostgreSQL TIMESTAMPTZ parity.
func SealEnvelope(seq uint64, prevHash string, dec DecisionRecord) (Envelope, []byte, error) {
	return SealEnvelopeAt(seq, prevHash, dec, time.Now().UTC())
}

// SealEnvelopeAt builds a deterministic hash-chained envelope at an explicit timestamp.
func SealEnvelopeAt(seq uint64, prevHash string, dec DecisionRecord, writtenAt time.Time) (Envelope, []byte, error) {
	if seq == 0 {
		return Envelope{}, nil, fmt.Errorf("%w: seq must be >= 1", ErrInvalidRecord)
	}
	if !IsValidSHA256Hex(prevHash) {
		return Envelope{}, nil, fmt.Errorf("%w: prev_hash", ErrInvalidHash)
	}
	if err := ValidateDecision(&dec); err != nil {
		return Envelope{}, nil, err
	}

	decBytes, err := json.Marshal(dec)
	if err != nil {
		return Envelope{}, nil, fmt.Errorf("audit: marshal decision: %w", err)
	}

	ts := writtenAt.UTC().Truncate(time.Microsecond)
	env := Envelope{
		Seq:       seq,
		WrittenAt: ts,
		PrevHash:  prevHash,
		EntryHash: ComputeEntryHash(seq, ts, prevHash, decBytes),
		Decision:  dec,
	}
	return env, decBytes, nil
}

// VerifyEnvelope validates sequence continuity, prev_hash linkage, and constant-time
// SHA-256 entry_hash integrity for a single audit envelope.
func VerifyEnvelope(env Envelope, expectedSeq uint64, expectedPrevHash string) error {
	if env.Seq != expectedSeq {
		return fmt.Errorf("%w: expected %d, got %d", ErrSequenceGap, expectedSeq, env.Seq)
	}
	if !IsValidSHA256Hex(env.PrevHash) || !IsValidSHA256Hex(env.EntryHash) {
		return ErrInvalidHash
	}
	if subtle.ConstantTimeCompare([]byte(env.PrevHash), []byte(expectedPrevHash)) != 1 {
		return fmt.Errorf("%w: at seq %d", ErrPrevHashMismatch, env.Seq)
	}

	decBytes, err := json.Marshal(env.Decision)
	if err != nil {
		return fmt.Errorf("audit: marshal decision for verify: %w", err)
	}
	expectedHash := ComputeEntryHash(env.Seq, env.WrittenAt, env.PrevHash, decBytes)
	if subtle.ConstantTimeCompare([]byte(env.EntryHash), []byte(expectedHash)) != 1 {
		return fmt.Errorf("%w: at seq %d", ErrHashMismatch, env.Seq)
	}
	return nil
}

func validateToken(field, val string, required bool) error {
	if val == "" {
		if required {
			return fmt.Errorf("%w: %s is required", ErrInvalidRecord, field)
		}
		return nil
	}
	if len(val) > maxIDLen {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidRecord, field, maxIDLen)
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("%w: %s contains control characters", ErrInvalidRecord, field)
	}
	return nil
}

func isASCIIUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}
