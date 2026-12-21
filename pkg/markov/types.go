package markov

import (
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// RedactedString prevents raw PII (NIN, BVN, Phone, Email, Account Numbers) from
// accidentally leaking into stdout, panic traces, or structured logs while still
// allowing normal JSON unmarshaling from incoming API requests.
type RedactedString string

const redactedPlaceholder = "[REDACTED]"

func (r RedactedString) String() string {
	if r == "" {
		return ""
	}
	return redactedPlaceholder
}

func (r RedactedString) GoString() string {
	if r == "" {
		return `""`
	}
	return redactedPlaceholder
}

func (r RedactedString) LogValue() slog.Value {
	if r == "" {
		return slog.StringValue("")
	}
	return slog.StringValue(redactedPlaceholder)
}

// Raw returns the underlying string. Call this strictly inside internal/privacy
// for in-memory normalization and HMAC-SHA256 tokenization.
func (r RedactedString) Raw() string {
	return string(r)
}

// Action represents the risk decision returned by Markov.
type Action string

const (
	ActionAllow          Action = "ALLOW"
	ActionStepUp         Action = "STEP_UP"
	ActionStepUpLiveness Action = "STEP_UP_LIVENESS"
	ActionBlock          Action = "BLOCK"
	ActionFailOpen       Action = "FAIL_OPEN"
)

// Mode controls whether Markov enforces blocks or observes silently.
type Mode string

const (
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

// SignalFamily groups correlated signals to prevent double-counting in Bayesian log-odds.
type SignalFamily string

const (
	FamilyIdentity      SignalFamily = "identity"
	FamilyVelocity      SignalFamily = "velocity"
	FamilyDeviceNetwork SignalFamily = "device_network"
	FamilySequence      SignalFamily = "sequence"
)

// EventState represents high-signal behavioral states for the state-compressed Markov chain.
type EventState string

const (
	StateUnknown    EventState = ""
	StateDormant    EventState = "DORMANT"
	StateLogin      EventState = "LOGIN"
	StateAuthChange EventState = "AUTH_CHANGE"
	StateNewDevice  EventState = "NEW_DEVICE"
	StateDeposit    EventState = "DEPOSIT"
	StateCashout    EventState = "CASHOUT"
	StateLimitUp    EventState = "LIMIT_UP"
	StateKYCStep    EventState = "KYC_STEP"
)

// RiskLevel classifies the severity of a salted hash match from a ThreatFeed.
type RiskLevel string

const (
	RiskLow      RiskLevel = "LOW"
	RiskMedium   RiskLevel = "MEDIUM"
	RiskHigh     RiskLevel = "HIGH"
	RiskCritical RiskLevel = "CRITICAL"
)

// Signal represents a single auditable risk factor fired during evaluation.
type Signal struct {
	Code         string       `json:"code"`
	Family       SignalFamily `json:"family"`
	LogOddsDelta float64      `json:"log_odds_delta"`
	Description  string       `json:"description"`
}

// Request is the normalized input passed to the Markov engine.
// Raw PII fields use RedactedString and are tokenized in-memory before persistence.
type Request struct {
	RequestID string    `json:"request_id"`
	TenantID  string    `json:"tenant_id,omitempty"` // Multi-tenant anchor for markov-cloud & OEMs
	Timestamp time.Time `json:"timestamp"`
	Route     string    `json:"route"`
	Method    string    `json:"method"`

	AccountID   string     `json:"account_id"`
	DeviceHash  string     `json:"device_hash,omitempty"`
	IPSubnet    string     `json:"ip_subnet,omitempty"`    // CGNAT-safe /24 subnet
	AmountMinor int64      `json:"amount_minor,omitempty"` // Minor currency units (kobo, pesewas, cents)
	Currency    string     `json:"currency,omitempty"`     // ISO 4217 (e.g., "NGN", "GHS", "KES", "USD")
	EventState  EventState `json:"event_state,omitempty"`

	// Counterparty / Mule-Sink fields
	DestinationAccount  RedactedString `json:"destination_account,omitempty"`
	DestinationBankCode string         `json:"destination_bank_code,omitempty"` // e.g., NIP institution code

	// PII fields (auto-redacted in logs)
	Phone        RedactedString `json:"phone,omitempty"`
	Email        RedactedString `json:"email,omitempty"`
	NIN          RedactedString `json:"nin,omitempty"`
	BVN          RedactedString `json:"bvn,omitempty"`
	DeclaredName RedactedString `json:"declared_name,omitempty"`
	AccountName  RedactedString `json:"account_name,omitempty"`

	MediaHash string            `json:"media_hash,omitempty"` // SHA-256 of verification selfie/media
	Metadata  map[string]string `json:"metadata,omitempty"`
}

const (
	maxMetadataEntries = 32
	maxMetadataKeyLen  = 64
	maxMetadataValLen  = 256
)

var (
	ErrNegativeAmount    = errors.New("markov: amount_minor cannot be negative")
	ErrMetadataTooLarge  = errors.New("markov: metadata exceeds maximum allowed entries or length")
	ErrMissingRouteState = errors.New("markov: request must specify a route or event_state")
)

// Validate enforces structural guardrails before the request enters the scoring pipeline.
func (r *Request) Validate() error {
	if r == nil {
		return errors.New("markov: nil request")
	}
	if r.Route == "" && r.EventState == StateUnknown {
		return ErrMissingRouteState
	}
	if r.AmountMinor < 0 {
		return ErrNegativeAmount
	}
	if len(r.Metadata) > maxMetadataEntries {
		return ErrMetadataTooLarge
	}
	for k, v := range r.Metadata {
		if len(k) > maxMetadataKeyLen || len(v) > maxMetadataValLen {
			return ErrMetadataTooLarge
		}
	}
	return nil
}

// LogValue ensures structured logs (log/slog) never emit raw PII from Request.
func (r Request) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("request_id", r.RequestID),
		slog.String("tenant_id", r.TenantID),
		slog.String("route", r.Route),
		slog.String("method", r.Method),
		slog.String("account_id", r.AccountID),
		slog.String("device_hash", r.DeviceHash),
		slog.String("ip_subnet", r.IPSubnet),
		slog.Int64("amount_minor", r.AmountMinor),
		slog.String("currency", r.Currency),
		slog.String("event_state", string(r.EventState)),
		slog.String("destination_bank_code", r.DestinationBankCode),
		slog.Any("destination_account", r.DestinationAccount),
		slog.Any("phone", r.Phone),
		slog.Any("email", r.Email),
		slog.Any("nin", r.NIN),
		slog.Any("bvn", r.BVN),
	)
}

// String provides a safe, PII-free summary if Request is printed with fmt.Printf.
func (r Request) String() string {
	return fmt.Sprintf(
		"Request{id=%s tenant=%s route=%s account=%s state=%s amount=%d %s dest_bank=%s}",
		r.RequestID, r.TenantID, r.Route, r.AccountID, r.EventState, r.AmountMinor, r.Currency, r.DestinationBankCode,
	)
}

// Decision is the deterministic, CBN-auditable output of an evaluation.
type Decision struct {
	RequestID        string    `json:"request_id"`
	TenantID         string    `json:"tenant_id,omitempty"`
	RuleVersion      string    `json:"rule_version"`     // Policy version/hash for CBN audit replay
	Action           Action    `json:"action"`           // Recommended action from rules + mathcore
	EffectiveAction  Action    `json:"effective_action"` // Actual action applied (ALLOW in shadow mode)
	Score            int       `json:"score"`            // 0-100 scaled risk score
	FraudProbability float64   `json:"fraud_probability"`
	Mode             Mode      `json:"mode"`
	Shadowed         bool      `json:"shadowed"`
	Reasons          []string  `json:"reasons"`
	Signals          []Signal  `json:"signals,omitempty"`
	LatencyMs        float64   `json:"latency_ms"`
	Timestamp        time.Time `json:"timestamp"`
}

// ThreatSignal represents a salted hash match from the community or commercial threat feed.
type ThreatSignal struct {
	Hash      string    `json:"hash"`
	RiskLevel RiskLevel `json:"risk_level"`
	Source    string    `json:"source"`
	Hits      int64     `json:"hits"`
	FirstSeen time.Time `json:"first_seen"`
}

// AccountStats holds O(1) rolling statistical baselines per account.
type AccountStats struct {
	Count     int64      `json:"count"`
	EWMA      float64    `json:"ewma"`     // Log-transformed EWMA of transaction amounts
	Variance  float64    `json:"variance"` // Rolling variance for Z-score
	LastState EventState `json:"last_state"`
	LastSeen  time.Time  `json:"last_seen"`
}
