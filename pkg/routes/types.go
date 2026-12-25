package routes

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Production defaults applied when optional YAML fields are omitted.
const (
	ManifestSchemaVersion = "2.0"

	DefaultMaxBodyBytes        int64 = 64 * 1024 // 64 KiB cap prevents JSON memory-exhaustion DoS
	MaxAllowedBodyBytes        int64 = 1024 * 1024
	DefaultOnBlockStatus       int   = http.StatusForbidden            // 403
	DefaultOnStepUpStatus      int   = http.StatusPreconditionRequired // 428
	DefaultMiddlewareTimeoutMs int   = 150
	DefaultIPv4TruncateBits    int   = 24
	DefaultIPv6TruncateBits    int   = 48
)

// Sentinel errors for programmatic handling via errors.Is.
var (
	ErrInvalidConfig        = errors.New("routes: invalid configuration")
	ErrDuplicateRoute       = errors.New("routes: duplicate route pattern")
	ErrRouteNotFound        = errors.New("routes: route not guarded")
	ErrBodyTooLarge         = errors.New("routes: request body exceeds max_body_bytes")
	ErrInvalidBody          = errors.New("routes: invalid JSON request body")
	ErrMissingRequiredField = errors.New("routes: missing required mapped field")
	ErrInvalidFieldValue    = errors.New("routes: invalid mapped field value")
)

// Mode controls whether decisions actively block traffic or log passively.
type Mode string

const (
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

// IsValid reports whether m is a recognized execution mode.
func (m Mode) IsValid() bool {
	return m == ModeShadow || m == ModeEnforce
}

// FieldSource identifies where a mapped field is extracted from on an HTTP request.
type FieldSource string

const (
	SourceBody    FieldSource = "body"
	SourceHeaders FieldSource = "headers"
	SourceQuery   FieldSource = "query"
	SourceParams  FieldSource = "params"
)

// IsValid reports whether s is a supported extraction source.
func (s FieldSource) IsValid() bool {
	switch s {
	case SourceBody, SourceHeaders, SourceQuery, SourceParams:
		return true
	default:
		return false
	}
}

// TargetField is a strongly typed destination field on EvaluateRequest.
type TargetField string

const (
	FieldRequestID           TargetField = "request_id"
	FieldTenantID            TargetField = "tenant_id"
	FieldAccountID           TargetField = "account_id"
	FieldAmountMinor         TargetField = "amount_minor"
	FieldEstCostMinor        TargetField = "est_cost_minor"
	FieldCurrency            TargetField = "currency"
	FieldEmail               TargetField = "email"
	FieldPhone               TargetField = "phone"
	FieldBVN                 TargetField = "bvn"
	FieldNIN                 TargetField = "nin"
	FieldMediaHash           TargetField = "media_hash"
	FieldDeclaredName        TargetField = "declared_name"
	FieldAccountName         TargetField = "account_name"
	FieldDestinationAccount  TargetField = "destination_account"
	FieldDestinationBankCode TargetField = "destination_bank_code"
	FieldDeviceHash          TargetField = "device_hash"
	FieldIPSubnet            TargetField = "ip_subnet"
	FieldReferralCode        TargetField = "referral_code"
	FieldIdempotencyKey      TargetField = "idempotency_key"
)

// IsValid reports whether f is a supported EvaluateRequest mapping target.
func (f TargetField) IsValid() bool {
	switch f {
	case FieldRequestID, FieldTenantID, FieldAccountID, FieldAmountMinor,
		FieldEstCostMinor, FieldCurrency, FieldEmail, FieldPhone, FieldBVN,
		FieldNIN, FieldMediaHash, FieldDeclaredName, FieldAccountName,
		FieldDestinationAccount, FieldDestinationBankCode, FieldDeviceHash,
		FieldIPSubnet, FieldReferralCode, FieldIdempotencyKey:
		return true
	default:
		return false
	}
}

// IsPII reports whether f carries raw personal or financial identifiers that
// must never be emitted in plaintext logs, metrics, or error messages.
func (f TargetField) IsPII() bool {
	switch f {
	case FieldEmail, FieldPhone, FieldBVN, FieldNIN,
		FieldDeclaredName, FieldAccountName, FieldDestinationAccount:
		return true
	default:
		return false
	}
}

// IsInt64 reports whether f expects a whole-integer minor-unit value.
func (f TargetField) IsInt64() bool {
	return f == FieldAmountMinor || f == FieldEstCostMinor
}

// FileConfig models the subset of markov.yaml consumed by pkg/routes.
// Unrelated top-level YAML sections (rules, state, audit, observability) are ignored.
type FileConfig struct {
	SchemaVersion string        `yaml:"schema_version"`
	Mode          Mode          `yaml:"mode"` // Shorthand fallback if server.mode is unset
	Server        ServerBlock   `yaml:"server"`
	Privacy       PrivacyConfig `yaml:"privacy"`
	RouteDefaults RouteDefaults `yaml:"route_defaults"`
	Routes        []RouteConfig `yaml:"routes"`
}

// ServerBlock captures server-scoped settings from markov.yaml.
type ServerBlock struct {
	Mode Mode `yaml:"mode"`
}

// PrivacyConfig controls IP subnet truncation during extraction.
type PrivacyConfig struct {
	IPv4TruncateBits int      `yaml:"ip_truncate_cidr"`   // Default 24
	IPv6TruncateBits int      `yaml:"ipv6_truncate_cidr"` // Default 48
	TrustedProxies   []string `yaml:"trusted_proxies"`    // Optional CIDR allowlist for X-Forwarded-For
}

// RouteDefaults supplies fallback limits and status codes for routes that omit them.
type RouteDefaults struct {
	OnBlockStatus       int   `yaml:"on_block_status"`
	OnStepUpStatus      int   `yaml:"on_step_up_status"`
	MaxBodyBytes        int64 `yaml:"max_body_bytes"`
	MiddlewareTimeoutMs int   `yaml:"middleware_timeout_ms"`
}

// EffectiveMode resolves server.mode first, then top-level mode, defaulting to ModeShadow.
func (fc FileConfig) EffectiveMode() Mode {
	if fc.Server.Mode != "" {
		return fc.Server.Mode
	}
	if fc.Mode != "" {
		return fc.Mode
	}
	return ModeShadow
}

// RouteConfig is the declarative YAML definition for a single guarded endpoint.
type RouteConfig struct {
	ID             string            `yaml:"id"`                // Optional stable slug for metrics/audit (auto-derived if empty)
	Enabled        *bool             `yaml:"enabled"`           // Nil defaults to true; set false to disable without deleting
	Match          string            `yaml:"match"`             // e.g. "POST /api/v1/otp/send"
	EventState     string            `yaml:"event_state"`       // e.g. "otp.requested"
	Mode           Mode              `yaml:"mode"`              // Optional per-route override: "shadow" | "enforce"
	EstCostMinor   int64             `yaml:"est_cost_minor"`    // e.g. 630 (6.30 NGN in kobo)
	Currency       string            `yaml:"currency"`          // ISO 4217 code, e.g. "NGN"
	OnBlockStatus  int               `yaml:"on_block_status"`   // Default 403 (or 429 for OTP/rate endpoints)
	OnStepUpStatus int               `yaml:"on_step_up_status"` // Default 428
	MaxBodyBytes   int64             `yaml:"max_body_bytes"`    // Default 64 KiB
	RequiredFields []string          `yaml:"required_fields"`   // Fields that must be present & non-empty after extraction
	Tags           []string          `yaml:"tags"`              // Optional labels e.g. ["front_door", "spend_firewall"]
	Fields         map[string]string `yaml:"fields"`            // target_field -> "body.x" | "headers.x" | "query.x" | "params.x"
}

// IsEnabled returns true unless Enabled was explicitly set to false.
func (rc RouteConfig) IsEnabled() bool {
	return rc.Enabled == nil || *rc.Enabled
}

// FieldSpec is a validated, pre-parsed field mapping expression.
type FieldSpec struct {
	Source FieldSource
	Path   []string // Dot-split body path, canonical header key, query key, or path param name
	Raw    string   // Original YAML expression (e.g., "body.user.phone")
}

// CompiledRoute is an immutable, validated route stored inside an atomic Registry snapshot.
// All reference collections (maps/slices) are unexported to prevent concurrent mutation.
type CompiledRoute struct {
	ID             string
	Method         string
	Pattern        string
	EventState     string
	Mode           Mode // Resolved effective mode (route override or global mode)
	EstCostMinor   int64
	Currency       string
	OnBlockStatus  int
	OnStepUpStatus int
	MaxBodyBytes   int64

	// Hot-path optimization flags to avoid parsing unused request parts.
	NeedsBody    bool
	NeedsHeaders bool
	NeedsQuery   bool
	NeedsParams  bool

	fields         map[TargetField]FieldSpec
	rawFields      map[string]string
	requiredFields []TargetField
	requiredSet    map[TargetField]struct{}
	tags           []string
	segments       []pathSegment
	hasParam       bool
}

type pathSegment struct {
	literal string
	param   string
	isParam bool
}

// Field returns the compiled FieldSpec for a target field.
func (cr *CompiledRoute) Field(target TargetField) (FieldSpec, bool) {
	spec, ok := cr.fields[target]
	if !ok {
		return FieldSpec{}, false
	}
	spec.Path = slices.Clone(spec.Path)
	return spec, true
}

// RawFieldsCopy returns a defensive copy of the route's raw field mappings.
func (cr *CompiledRoute) RawFieldsCopy() map[string]string {
	out := make(map[string]string, len(cr.rawFields))
	for k, v := range cr.rawFields {
		out[k] = v
	}
	return out
}

// RequiredFieldsCopy returns a defensive copy of the required target fields.
func (cr *CompiledRoute) RequiredFieldsCopy() []TargetField {
	return slices.Clone(cr.requiredFields)
}

// IsRequired reports whether target must be present and non-empty during extraction.
func (cr *CompiledRoute) IsRequired(target TargetField) bool {
	_, ok := cr.requiredSet[target]
	return ok
}

// TagsCopy returns a defensive copy of the route's metric/reporting tags.
func (cr *CompiledRoute) TagsCopy() []string {
	return slices.Clone(cr.tags)
}

// Manifest is served by GET /v1/routes/manifest so thin client middlewares know
// which endpoints to intercept, what fields to forward, and what timeouts to enforce.
type Manifest struct {
	SchemaVersion       string          `json:"schema_version"`
	Mode                Mode            `json:"mode"`
	Checksum            string          `json:"checksum"`
	GeneratedAt         time.Time       `json:"generated_at"`
	RouteCount          int             `json:"route_count"`
	DefaultTimeoutMs    int             `json:"default_timeout_ms"`
	DefaultMaxBodyBytes int64           `json:"default_max_body_bytes"`
	Routes              []ManifestRoute `json:"routes"`
}

// ManifestRoute is the minimal, read-only client projection of a CompiledRoute.
type ManifestRoute struct {
	ID             string            `json:"id"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	EventState     string            `json:"event_state"`
	Mode           Mode              `json:"mode"`
	EstCostMinor   int64             `json:"est_cost_minor,omitempty"`
	Currency       string            `json:"currency,omitempty"`
	OnBlockStatus  int               `json:"on_block_status"`
	OnStepUpStatus int               `json:"on_step_up_status"`
	MaxBodyBytes   int64             `json:"max_body_bytes"`
	RequiredFields []string          `json:"required_fields,omitempty"`
	Tags           []string          `json:"tags,omitempty"`
	Fields         map[string]string `json:"fields"`
}

// RawInput carries incoming HTTP request components into Registry.Extract.
// Uses stdlib http.Header and url.Values to avoid extra map allocations on the hot path.
type RawInput struct {
	RequestID         string
	TenantID          string // Optional multi-tenant anchor for Markov Cloud / OEMs
	Method            string
	Path              string
	Headers           http.Header    // Canonicalized headers (supports multi-value X-Forwarded-For)
	Query             url.Values     // Parsed query parameters
	BodyBytes         []byte         // Raw JSON bytes (capped by route.MaxBodyBytes)
	BodyMap           map[string]any // Optional pre-decoded body (takes precedence over BodyBytes if non-nil)
	ClientIP          string         // Explicit client IP; falls back to Headers if empty
	FallbackAccountID string         // Used only if no account_id field was mapped or found
	Timestamp         time.Time      // Defaults to time.Now().UTC() if zero
}

// EvaluateRequest mirrors Markov's POST /v1/evaluate contract.
// If pkg/engine defines this struct centrally, replace this definition with a type alias.
//
// SECURITY: This struct holds transient raw PII in memory prior to HMAC-SHA256
// tokenization. Its LogValue and String methods strictly redact all PII fields.
type EvaluateRequest struct {
	RequestID           string    `json:"request_id,omitempty"`
	TenantID            string    `json:"tenant_id,omitempty"`
	RouteID             string    `json:"route_id,omitempty"`
	Route               string    `json:"route"`
	Method              string    `json:"method"`
	AccountID           string    `json:"account_id,omitempty"`
	EventState          string    `json:"event_state"`
	AmountMinor         int64     `json:"amount_minor,omitempty"`
	EstCostMinor        int64     `json:"est_cost_minor,omitempty"`
	Currency            string    `json:"currency,omitempty"`
	Email               string    `json:"email,omitempty"`
	Phone               string    `json:"phone,omitempty"`
	BVN                 string    `json:"bvn,omitempty"`
	NIN                 string    `json:"nin,omitempty"`
	MediaHash           string    `json:"media_hash,omitempty"`
	DeclaredName        string    `json:"declared_name,omitempty"`
	AccountName         string    `json:"account_name,omitempty"`
	DestinationAccount  string    `json:"destination_account,omitempty"`
	DestinationBankCode string    `json:"destination_bank_code,omitempty"`
	DeviceHash          string    `json:"device_hash,omitempty"`
	IPSubnet            string    `json:"ip_subnet,omitempty"`
	ReferralCode        string    `json:"referral_code,omitempty"`
	IdempotencyKey      string    `json:"idempotency_key,omitempty"`
	Timestamp           time.Time `json:"timestamp"`
}

// LogValue implements slog.LogValuer so structured logs never leak raw PII.
func (r EvaluateRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("request_id", r.RequestID),
		slog.String("tenant_id", r.TenantID),
		slog.String("route_id", r.RouteID),
		slog.String("route", r.Route),
		slog.String("method", r.Method),
		slog.String("event_state", r.EventState),
		slog.String("account_id", r.AccountID),
		slog.Int64("amount_minor", r.AmountMinor),
		slog.Int64("est_cost_minor", r.EstCostMinor),
		slog.String("currency", r.Currency),
		slog.String("ip_subnet", r.IPSubnet),
		slog.Bool("has_email", r.Email != ""),
		slog.Bool("has_phone", r.Phone != ""),
		slog.Bool("has_bvn", r.BVN != ""),
		slog.Bool("has_nin", r.NIN != ""),
		slog.Bool("has_destination_account", r.DestinationAccount != ""),
		slog.Time("timestamp", r.Timestamp),
	)
}

// String implements fmt.Stringer with strict PII redaction.
func (r EvaluateRequest) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "EvaluateRequest{request_id=%q route=%q method=%q event_state=%q account_id=%q amount_minor=%d est_cost_minor=%d currency=%q ip_subnet=%q pii_redacted=true}",
		r.RequestID, r.Route, r.Method, r.EventState, r.AccountID,
		r.AmountMinor, r.EstCostMinor, r.Currency, r.IPSubnet)
	return b.String()
}

// ValidationError provides structured startup and SIGHUP config diagnostics
// (used by `markov doctor` and config reload logs).
type ValidationError struct {
	RouteIndex int
	Match      string
	Field      string
	Reason     string
	Err        error
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString("routes")
	if e.RouteIndex >= 0 {
		fmt.Fprintf(&b, "[%d]", e.RouteIndex)
	}
	if e.Match != "" {
		fmt.Fprintf(&b, " (%q)", e.Match)
	}
	if e.Field != "" {
		fmt.Fprintf(&b, " field %q", e.Field)
	}
	b.WriteString(": ")
	if e.Reason != "" {
		b.WriteString(e.Reason)
	} else if e.Err != nil {
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

func (e *ValidationError) Unwrap() error {
	if e.Err != nil {
		return e.Err
	}
	return ErrInvalidConfig
}

// ExtractionError identifies runtime request-mapping failures without ever
// echoing raw PII field values into error strings.
type ExtractionError struct {
	RouteID string
	Method  string
	Pattern string
	Field   TargetField
	Reason  string
	Err     error
}

func (e *ExtractionError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "routes: extract %s %s", e.Method, e.Pattern)
	if e.Field != "" {
		fmt.Fprintf(&b, " field %q", e.Field)
	}
	b.WriteString(": ")
	if e.Reason != "" {
		b.WriteString(e.Reason)
	} else if e.Err != nil {
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

func (e *ExtractionError) Unwrap() error {
	return e.Err
}
