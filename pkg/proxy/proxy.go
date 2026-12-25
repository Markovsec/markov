package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Markovsec/markov/pkg/routes"
)

const (
	// DefaultEvalTimeout is Markov's hard fail-open ceiling for the scoring engine.
	DefaultEvalTimeout = 15 * time.Millisecond

	headerRequestID     = "X-Request-Id"
	headerMarkovAction  = "X-Markov-Action"
	headerMarkovRouteID = "X-Markov-Route-Id"
	headerMarkovMode    = "X-Markov-Mode"
	headerMarkovFailOpn = "X-Markov-Fail-Open"
)

var (
	errJSONBadGate = []byte(`{"error":"upstream unavailable","code":"bad_gateway"}`)
)

type decisionErrorBody struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	RequestID string `json:"request_id"`
}

// Decision is the minimal verdict contract returned by Markov's scoring engine.
type Decision struct {
	Action          string   `json:"action"`           // ALLOW | STEP_UP | BLOCK
	EffectiveAction string   `json:"effective_action"` // Mode-adjusted action (shadow -> ALLOW)
	Score           int      `json:"score"`
	RuleVersion     string   `json:"rule_version,omitempty"`
	Reasons         []string `json:"reasons,omitempty"`
}

// Evaluator decouples pkg/proxy from the concrete scoring engine so it can be
// wired directly in-process (zero network hop) or mocked cleanly in tests.
type Evaluator interface {
	Evaluate(ctx context.Context, req *routes.EvaluateRequest) (Decision, error)
}

// EvaluatorFunc adapts an ordinary function into an Evaluator.
type EvaluatorFunc func(ctx context.Context, req *routes.EvaluateRequest) (Decision, error)

func (f EvaluatorFunc) Evaluate(ctx context.Context, req *routes.EvaluateRequest) (Decision, error) {
	return f(ctx, req)
}

// Stats holds lock-free operational counters for observability and health checks.
type Stats struct {
	RequestsTotal      uint64 `json:"requests_total"`
	GuardedTotal       uint64 `json:"guarded_total"`
	AllowedTotal       uint64 `json:"allowed_total"`
	BlockedTotal       uint64 `json:"blocked_total"`
	StepUpTotal        uint64 `json:"step_up_total"`
	FailOpenTotal      uint64 `json:"fail_open_total"`
	UpstreamErrorTotal uint64 `json:"upstream_error_total"`
}

// Config configures the zero-code reverse proxy.
type Config struct {
	UpstreamURL    string
	Routes         *routes.Registry
	Evaluator      Evaluator
	EvalTimeout    time.Duration     // Defaults to 15ms
	FlushInterval  time.Duration     // Optional; set to -1 for immediate SSE/streaming flush
	PreserveHost   bool              // If true, forwards original Host header instead of upstream Host
	Transport      http.RoundTripper // Optional; defaults to tuned pooling transport
	Logger         *slog.Logger
	OnBlock        func(w http.ResponseWriter, r *http.Request, d Decision, route *routes.CompiledRoute)
	OnStepUp       func(w http.ResponseWriter, r *http.Request, d Decision, route *routes.CompiledRoute)
	GetFallbackUID func(r *http.Request) string // Optional (e.g. decode sub from JWT)
	GetTenantID    func(r *http.Request) string
}

type proxyMetaKey struct{}

type proxyMeta struct {
	requestID string
	routeID   string
	mode      string
	action    string
	failOpen  bool
}

// Handler is a production-ready reverse proxy guarded by pkg/routes.
type Handler struct {
	upstream    *url.URL
	routes      *routes.Registry
	evaluator   Evaluator
	evalTimeout time.Duration
	rp          *httputil.ReverseProxy
	logger      *slog.Logger
	onBlock     func(w http.ResponseWriter, r *http.Request, d Decision, route *routes.CompiledRoute)
	onStepUp    func(w http.ResponseWriter, r *http.Request, d Decision, route *routes.CompiledRoute)
	fallbackUID func(r *http.Request) string
	tenantID    func(r *http.Request) string

	requestsTotal      atomic.Uint64
	guardedTotal       atomic.Uint64
	allowedTotal       atomic.Uint64
	blockedTotal       atomic.Uint64
	stepUpTotal        atomic.Uint64
	failOpenTotal      atomic.Uint64
	upstreamErrorTotal atomic.Uint64
}

// New parses and validates UPSTREAM_URL and constructs a reverse proxy handler.
func New(cfg Config) (*Handler, error) {
	rawUpstream := strings.TrimSpace(cfg.UpstreamURL)
	if rawUpstream == "" {
		return nil, errors.New("proxy: upstream URL is required")
	}
	u, err := url.Parse(rawUpstream)
	if err != nil {
		return nil, fmt.Errorf("proxy: invalid upstream URL %q: %w", rawUpstream, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("proxy: upstream scheme must be http or https (got %q)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy: upstream URL %q missing host", rawUpstream)
	}
	if cfg.Routes == nil {
		return nil, errors.New("proxy: routes registry is required")
	}
	if cfg.Evaluator == nil {
		return nil, errors.New("proxy: evaluator is required")
	}

	timeout := cfg.EvalTimeout
	if timeout <= 0 {
		timeout = DefaultEvalTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	transport := cfg.Transport
	if transport == nil {
		transport = defaultTransport()
	}

	h := &Handler{
		upstream:    u,
		routes:      cfg.Routes,
		evaluator:   cfg.Evaluator,
		evalTimeout: timeout,
		logger:      logger,
		onBlock:     cfg.OnBlock,
		onStepUp:    cfg.OnStepUp,
		fallbackUID: cfg.GetFallbackUID,
		tenantID:    cfg.GetTenantID,
	}

	preserveHost := cfg.PreserveHost

	h.rp = &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: cfg.FlushInterval,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.SetXForwarded()
			if preserveHost && pr.In.Host != "" {
				pr.Out.Host = pr.In.Host
			} else {
				pr.Out.Host = u.Host
			}

			// Always strip client-supplied Markov headers to prevent header spoofing.
			stripMarkovHeaders(pr.Out.Header)

			// Inject authentic headers computed by ServeHTTP for guarded routes.
			if meta, ok := pr.In.Context().Value(proxyMetaKey{}).(proxyMeta); ok {
				pr.Out.Header.Set(headerRequestID, meta.requestID)
				pr.Out.Header.Set(headerMarkovRouteID, meta.routeID)
				pr.Out.Header.Set(headerMarkovMode, meta.mode)
				pr.Out.Header.Set(headerMarkovAction, meta.action)
				pr.Out.Header.Set(headerMarkovFailOpn, strconv.FormatBool(meta.failOpen))
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			h.upstreamErrorTotal.Add(1)
			logger.Warn("proxy upstream error",
				"method", r.Method,
				"path", r.URL.Path,
				"upstream", u.Host,
				"error", err.Error(),
			)
			writeJSON(w, http.StatusBadGateway, errJSONBadGate)
		},
	}

	return h, nil
}

// Stats returns a point-in-time snapshot of proxy counters.
func (h *Handler) Stats() Stats {
	return Stats{
		RequestsTotal:      h.requestsTotal.Load(),
		GuardedTotal:       h.guardedTotal.Load(),
		AllowedTotal:       h.allowedTotal.Load(),
		BlockedTotal:       h.blockedTotal.Load(),
		StepUpTotal:        h.stepUpTotal.Load(),
		FailOpenTotal:      h.failOpenTotal.Load(),
		UpstreamErrorTotal: h.upstreamErrorTotal.Load(),
	}
}

// ServeHTTP routes unguarded requests directly through httputil.ReverseProxy
// with zero body buffering, and evaluates guarded routes under a strict fail-open timeout.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.requestsTotal.Add(1)

	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}

	// Fast path: unguarded routes stream zero-copy directly to upstream.
	route, _, matched := h.routes.Match(r.Method, rawPath)
	if !matched {
		h.rp.ServeHTTP(w, r)
		return
	}

	h.guardedTotal.Add(1)
	requestID := resolveRequestID(r)

	// Buffer body only if the route extracts body.* fields, bounded by route.MaxBodyBytes.
	var bodyBytes []byte
	if route.NeedsBody && r.Body != nil && r.Body != http.NoBody {
		limit := route.MaxBodyBytes
		if limit <= 0 {
			limit = routes.DefaultMaxBodyBytes
		}

		// Zero-read fast path: if Content-Length already exceeds limit, stream straight upstream.
		if r.ContentLength > limit {
			h.failOpen(w, r, route, requestID, "body_exceeds_max_body_bytes", routes.ErrBodyTooLarge)
			return
		}

		buf, overflow, err := readAndRestoreBody(r, limit)
		if err != nil {
			if r.Context().Err() != nil {
				return // Client disconnected mid-body; do not forward broken request.
			}
			h.failOpen(w, r, route, requestID, "body_read_error", err)
			return
		}
		if overflow {
			h.failOpen(w, r, route, requestID, "body_exceeds_max_body_bytes", routes.ErrBodyTooLarge)
			return
		}
		bodyBytes = buf
	}

	rawInput := routes.RawInput{
		RequestID: requestID,
		Method:    r.Method,
		Path:      r.URL.RequestURI(),
		Headers:   r.Header,
		BodyBytes: bodyBytes,
		ClientIP:  clientIPFromRemoteAddr(r.RemoteAddr),
		Timestamp: time.Now().UTC(),
	}
	if route.NeedsQuery {
		rawInput.Query = r.URL.Query()
	}
	if h.fallbackUID != nil {
		rawInput.FallbackAccountID = h.fallbackUID(r)
	}
	if h.tenantID != nil {
		rawInput.TenantID = h.tenantID(r)
	}

	evalReq, activeRoute, stillMatched, err := h.routes.Extract(rawInput)
	if !stillMatched {
		// Route was removed by a concurrent SIGHUP reload; pass through cleanly.
		h.rp.ServeHTTP(w, r)
		return
	}
	if err != nil {
		// ExtractionError is already PII-redacted by pkg/routes.
		h.failOpen(w, r, activeRoute, requestID, "extract_error", err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.evalTimeout)
	defer cancel()

	start := time.Now()
	decision, err := h.safeEvaluate(ctx, evalReq)
	latencyMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		if r.Context().Err() != nil {
			return // Client canceled while evaluating; abort cleanly.
		}
		reason := "evaluator_error"
		if errors.Is(err, context.DeadlineExceeded) {
			reason = "evaluator_timeout"
		}
		h.failOpen(w, r, activeRoute, requestID, reason, err)
		return
	}

	action := strings.ToUpper(strings.TrimSpace(decision.EffectiveAction))
	if action == "" {
		action = strings.ToUpper(strings.TrimSpace(decision.Action))
	}
	if action == "" {
		action = "ALLOW"
	}

	// Defense-in-depth: never block or interrupt traffic on a route in shadow mode.
	if activeRoute.Mode == routes.ModeShadow {
		h.allowedTotal.Add(1)
		h.forwardWithMeta(w, r, proxyMeta{
			requestID: requestID,
			routeID:   activeRoute.ID,
			mode:      string(activeRoute.Mode),
			action:    action,
			failOpen:  false,
		})
		return
	}

	switch action {
	case "BLOCK":
		h.blockedTotal.Add(1)
		h.logger.Info("proxy blocked request",
			"request_id", requestID,
			"route_id", activeRoute.ID,
			"score", decision.Score,
			"latency_ms", latencyMs,
			"status", activeRoute.OnBlockStatus,
		)
		if h.onBlock != nil {
			h.onBlock(w, r, decision, activeRoute)
			return
		}
		writeDecisionError(w, activeRoute.OnBlockStatus, requestID, "markov_blocked", "request temporarily restricted by risk policy")
		return

	case "STEP_UP":
		h.stepUpTotal.Add(1)
		h.logger.Info("proxy step-up required",
			"request_id", requestID,
			"route_id", activeRoute.ID,
			"score", decision.Score,
			"latency_ms", latencyMs,
			"status", activeRoute.OnStepUpStatus,
		)
		if h.onStepUp != nil {
			h.onStepUp(w, r, decision, activeRoute)
			return
		}
		writeDecisionError(w, activeRoute.OnStepUpStatus, requestID, "markov_step_up_required", "additional verification required")
		return

	default:
		h.allowedTotal.Add(1)
		h.forwardWithMeta(w, r, proxyMeta{
			requestID: requestID,
			routeID:   activeRoute.ID,
			mode:      string(activeRoute.Mode),
			action:    action,
			failOpen:  false,
		})
	}
}

func (h *Handler) safeEvaluate(ctx context.Context, req *routes.EvaluateRequest) (dec Decision, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("evaluator panic: %v", rec)
		}
	}()
	return h.evaluator.Evaluate(ctx, req)
}

func (h *Handler) failOpen(
	w http.ResponseWriter,
	r *http.Request,
	route *routes.CompiledRoute,
	requestID string,
	reason string,
	err error,
) {
	h.failOpenTotal.Add(1)
	h.logger.Warn("proxy fail-open",
		"request_id", requestID,
		"route_id", route.ID,
		"reason", reason,
		"error", err.Error(),
	)
	h.forwardWithMeta(w, r, proxyMeta{
		requestID: requestID,
		routeID:   route.ID,
		mode:      string(route.Mode),
		action:    "ALLOW",
		failOpen:  true,
	})
}

func (h *Handler) forwardWithMeta(w http.ResponseWriter, r *http.Request, meta proxyMeta) {
	ctx := context.WithValue(r.Context(), proxyMetaKey{}, meta)
	h.rp.ServeHTTP(w, r.WithContext(ctx))
}

func stripMarkovHeaders(h http.Header) {
	h.Del(headerMarkovAction)
	h.Del(headerMarkovRouteID)
	h.Del(headerMarkovMode)
	h.Del(headerMarkovFailOpn)
}

// readAndRestoreBody reads up to maxBytes+1 to detect oversized payloads without
// unbounded memory allocation, then restores r.Body seamlessly for upstream forwarding.
func readAndRestoreBody(r *http.Request, maxBytes int64) ([]byte, bool, error) {
	origBody := r.Body
	limited := io.LimitReader(origBody, maxBytes+1)
	buf, err := io.ReadAll(limited)
	if err != nil {
		return nil, false, err
	}

	if int64(len(buf)) > maxBytes {
		prefix := bytes.NewReader(buf)
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(prefix, origBody),
			Closer: origBody,
		}
		return nil, true, nil
	}

	_ = origBody.Close()
	r.Body = io.NopCloser(bytes.NewReader(buf))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf)), nil
	}
	return buf, false, nil
}

func defaultTransport() http.RoundTripper {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func resolveRequestID(r *http.Request) string {
	if existing := strings.TrimSpace(r.Header.Get(headerRequestID)); existing != "" {
		if len(existing) <= 128 && !strings.ContainsAny(existing, "\r\n\x00") {
			return existing
		}
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

func clientIPFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func writeJSON(w http.ResponseWriter, status int, payload []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(payload)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func writeDecisionError(w http.ResponseWriter, status int, requestID, code, msg string) {
	payload, err := json.Marshal(decisionErrorBody{
		Error:     msg,
		Code:      code,
		RequestID: requestID,
	})
	if err != nil {
		writeJSON(w, status, []byte(`{"error":"request restricted","code":"markov_blocked"}`))
		return
	}
	w.Header().Set(headerRequestID, requestID)
	writeJSON(w, status, payload)
}
